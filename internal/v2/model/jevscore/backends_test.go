package jevscore

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func okResponse(action string) string {
	body, _ := json.Marshal(map[string]any{
		"id": "chatcmpl-test",
		"choices": []map[string]any{{
			"message": map[string]any{"content": mustJSON(map[string]any{
				"action": action, "categories": []string{}, "safe_content": "ok",
				"coverage_complete": true, "scores": map[string]float64{},
			})},
		}},
	})
	return string(body)
}

func mustJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

func serverResponding(action string, hits *atomic.Int64) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if hits != nil {
			hits.Add(1)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(okResponse(action)))
	}))
}

func TestParseBackendsSpec(t *testing.T) {
	specs, err := ParseBackendsSpec(`[{"url":"http://a/v1/chat/completions","concurrency":2,"workers":1,"model":"laya-models"},{"url":"http://b/v1/chat/completions","concurrency":8,"workers":8,"model":"laya-sensitive"}]`)
	if err != nil || len(specs) != 2 || specs[0].Concurrency != 2 || specs[1].Model != "laya-sensitive" {
		t.Fatalf("specs = %+v, err = %v", specs, err)
	}
	if _, err := ParseBackendsSpec(`[]`); err == nil {
		t.Fatal("empty array must fail")
	}
	if _, err := ParseBackendsSpec(`[{"url":"http://a/v1/chat/completions","concurrency":1}]`); err == nil {
		t.Fatal("missing model must fail: 服务端按名字严格校验，model 必须显式声明")
	}
	if _, err := ParseBackendsSpec(`[{"url":"","concurrency":1}]`); err == nil {
		t.Fatal("empty url must fail")
	}
	if _, err := ParseBackendsSpec(`[{"url":"http://a","concurrency":-1}]`); err == nil {
		t.Fatal("negative concurrency must fail")
	}
	if _, err := ParseBackendsSpec(`not json`); err == nil {
		t.Fatal("malformed json must fail")
	}
}

func TestBackendsFailoverOnRetryableFailure(t *testing.T) {
	var brokenHits atomic.Int64
	broken := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		brokenHits.Add(1)
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte(`{"error":{}}`))
	}))
	defer broken.Close()
	var goodHits atomic.Int64
	good := serverResponding("block", &goodHits)
	defer good.Close()

	m := NewBackends([]BackendSpec{{URL: broken.URL}, {URL: good.URL}}, time.Second)
	attempt := m.Check(context.Background(), "text")
	if attempt.ErrorCode != "" || attempt.Result.Action != "block" {
		t.Fatalf("failover attempt = %+v", attempt)
	}
	if brokenHits.Load() == 0 || goodHits.Load() == 0 {
		t.Fatalf("hits broken=%d good=%d", brokenHits.Load(), goodHits.Load())
	}
}

func TestBackendsSkipBrokenBackendOnceCooling(t *testing.T) {
	oldBase := cooldownBase
	cooldownBase = time.Second
	defer func() { cooldownBase = oldBase }()

	dead := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
	deadURL := dead.URL
	dead.Close() // 关闭：对已关闭端口发请求 → 稳定 transport_error（网络不通）

	good := serverResponding("allow", nil)
	defer good.Close()

	m := NewBackends([]BackendSpec{{URL: deadURL}, {URL: good.URL}}, time.Second)
	if attempt := m.Check(context.Background(), "text"); attempt.Result.Action != "allow" {
		t.Fatalf("first attempt = %+v", attempt)
	}
	if m.bs[0].coolUntil.Load() == 0 {
		t.Fatal("transport failure must open the breaker on the dead backend")
	}
	// 熔断窗口内不再向不可达后端发数据。
	for i := 0; i < 5; i++ {
		if attempt := m.Check(context.Background(), "text"); attempt.Result.Action != "allow" {
			t.Fatalf("cooling attempt %d = %+v", i, attempt)
		}
		if !m.bs[0].healthy() {
			break
		}
	}
	if m.bs[0].healthy() {
		t.Fatal("breaker must still be open inside the cooldown window")
	}
	// 熔断过期后半开恢复（无论探测命中谁，结果都必须可用）。
	time.Sleep(1200 * time.Millisecond)
	if attempt := m.Check(context.Background(), "text"); attempt.Result.Action != "allow" {
		t.Fatalf("half-open attempt = %+v", attempt)
	}
}

func TestBackendsAllBrokenReturnsErrorNotAllow(t *testing.T) {
	a := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	aURL := a.URL
	a.Close()
	b := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	bURL := b.URL
	b.Close()

	m := NewBackends([]BackendSpec{{URL: aURL}, {URL: bURL}}, time.Second)
	for i := 0; i < 3; i++ {
		attempt := m.Check(context.Background(), "text")
		if attempt.ErrorCode == "" || attempt.Result.Action == "allow" {
			t.Fatalf("attempt %d = %+v, want error and never allow", i, attempt)
		}
	}
}

func TestBackendsConcurrencyCapAndDistribution(t *testing.T) {
	var inflight, maxInflight atomic.Int64
	var served atomic.Int64
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		now := inflight.Add(1)
		for {
			old := maxInflight.Load()
			if now <= old || maxInflight.CompareAndSwap(old, now) {
				break
			}
		}
		time.Sleep(50 * time.Millisecond)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(okResponse("allow")))
		inflight.Add(-1)
		served.Add(1)
	}))
	defer slow.Close()

	// CPU 后端并发 2 + GPU 后端并发 8：峰值不得超过 2+8。
	m := NewBackends([]BackendSpec{{URL: slow.URL, Concurrency: 2}, {URL: slow.URL, Concurrency: 8}}, time.Second)
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if attempt := m.Check(context.Background(), "text"); attempt.ErrorCode != "" {
				t.Errorf("attempt = %+v", attempt)
			}
		}()
	}
	wg.Wait()
	if got := maxInflight.Load(); got > 10 {
		t.Fatalf("max inflight = %d, want <= 10", got)
	}
	if served.Load() != 20 {
		t.Fatalf("served = %d, want 20", served.Load())
	}
}

func TestBackendsUnlimitedWhenConcurrencyZero(t *testing.T) {
	var inflight, maxInflight atomic.Int64
	var wgWait sync.WaitGroup
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		now := inflight.Add(1)
		for {
			old := maxInflight.Load()
			if now <= old || maxInflight.CompareAndSwap(old, now) {
				break
			}
		}
		time.Sleep(80 * time.Millisecond)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(okResponse("allow")))
		inflight.Add(-1)
	}))
	defer slow.Close()

	m := NewBackends([]BackendSpec{{URL: slow.URL}}, time.Second) // 并发 0 = 不限
	for i := 0; i < 6; i++ {
		wgWait.Add(1)
		go func() {
			defer wgWait.Done()
			m.Check(context.Background(), "text")
		}()
	}
	wgWait.Wait()
	if got := maxInflight.Load(); got < 4 {
		t.Fatalf("max inflight = %d, want >= 4 (unlimited)", got)
	}
}

// 一个后端持续抖动（503/500 交替），另一个健康：每一次分块都必须被审核，
// 不得出现 ErrorCode 或未审计的放行。
func TestBackendsFlappingBackendNeverMissesAudit(t *testing.T) {
	var goodHits atomic.Int64
	good := serverResponding("allow", &goodHits)
	defer good.Close()
	var mode atomic.Int64
	flap := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if mode.Load()%3 == 2 {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"error":{}}`))
			return
		}
		if mode.Load()%7 == 5 {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"error":{}}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(okResponse("allow")))
	}))
	defer flap.Close()

	m := NewBackends([]BackendSpec{{URL: flap.URL, Concurrency: 2}, {URL: good.URL, Concurrency: 8}}, time.Second)
	for i := 0; i < 300; i++ {
		mode.Store(int64(i))
		attempt := m.Check(context.Background(), "text")
		if attempt.ErrorCode != "" {
			t.Fatalf("check %d missed audit: %+v", i, attempt)
		}
		if attempt.Result.Action != "allow" && attempt.Result.Action != "block" {
			t.Fatalf("check %d unaudited: %+v", i, attempt)
		}
	}
	if goodHits.Load() == 0 {
		t.Fatal("healthy backend must have served the failover traffic")
	}
}

// 一个后端中途永久宕机：宕机前后所有请求都必须被审核；宕机后该后端
// 不再收到任何请求（熔断），流量全部由健康后端承接。
func TestBackendsBackendDiesMidFlightStillAudits(t *testing.T) {
	var aHits atomic.Int64
	a := serverResponding("allow", &aHits)
	aURL := a.URL
	b := serverResponding("block", nil)
	defer b.Close()
	m := NewBackends([]BackendSpec{{URL: aURL}, {URL: b.URL}}, time.Second)

	for i := 0; i < 50; i++ {
		if attempt := m.Check(context.Background(), "text"); attempt.ErrorCode != "" {
			t.Fatalf("pre-death check %d: %+v", i, attempt)
		}
	}
	a.Close()
	deathHits := aHits.Load()
	for i := 0; i < 100; i++ {
		if attempt := m.Check(context.Background(), "text"); attempt.ErrorCode != "" {
			t.Fatalf("post-death check %d missed audit: %+v", i, attempt)
		}
	}
	if aHits.Load() != deathHits {
		t.Fatalf("dead backend received %d extra hits after death", aHits.Load()-deathHits)
	}
}

// 同步分发语义：两后端皆健康且有空位时，请求必须落在 concurrency 最高的后端。
func TestBackendsPrefersHighestConcurrency(t *testing.T) {
	var cpuHits, gpuHits atomic.Int64
	cpu := serverResponding("allow", &cpuHits)
	defer cpu.Close()
	gpu := serverResponding("allow", &gpuHits)
	defer gpu.Close()

	m := NewBackends([]BackendSpec{{URL: cpu.URL, Concurrency: 1}, {URL: gpu.URL, Concurrency: 8}}, time.Second)
	for i := 0; i < 20; i++ {
		if attempt := m.Check(context.Background(), "text"); attempt.ErrorCode != "" {
			t.Fatalf("check %d: %+v", i, attempt)
		}
	}
	if gpuHits.Load() != 20 || cpuHits.Load() != 0 {
		t.Fatalf("hits cpu=%d gpu=%d, want all on the highest-concurrency backend", cpuHits.Load(), gpuHits.Load())
	}
}

// 高并发后端 503 时，请求立即由低并发后端完成（优先级顺序上的 failover）。
func TestBackendsFailsOverFromHighToLowConcurrency(t *testing.T) {
	var goodHits atomic.Int64
	good := serverResponding("block", &goodHits)
	defer good.Close()
	overload := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte(`{"error":{}}`))
	}))
	defer overload.Close()

	m := NewBackends([]BackendSpec{{URL: overload.URL, Concurrency: 8}, {URL: good.URL, Concurrency: 1}}, time.Second)
	attempt := m.Check(context.Background(), "text")
	if attempt.ErrorCode != "" || attempt.Result.Action != "block" {
		t.Fatalf("attempt = %+v", attempt)
	}
	if goodHits.Load() != 1 {
		t.Fatalf("good hits = %d, want 1", goodHits.Load())
	}
}

// Lane 熔断：transport 失败 → 冷却（Healthy=false）；503 busy → 不熔断；
// 冷却到期 → 恢复。
func TestLaneBreakerTripAndRecover(t *testing.T) {
	oldBase := cooldownBase
	cooldownBase = 50 * time.Millisecond
	defer func() { cooldownBase = oldBase }()

	// 基线：健康后端，Check 成功。
	good := serverResponding("allow", nil)
	defer good.Close()
	goodLane := NewLane(BackendSpec{URL: good.URL}, time.Second)
	if !goodLane.Healthy() {
		t.Fatal("fresh lane must be healthy")
	}
	if attempt := goodLane.Check(context.Background(), "text"); attempt.ErrorCode != "" || !goodLane.Healthy() {
		t.Fatalf("baseline attempt = %+v", attempt)
	}

	// 503 busy：对端存活，不熔断。
	busy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer busy.Close()
	busyLane := NewLane(BackendSpec{URL: busy.URL}, time.Second)
	if attempt := busyLane.Check(context.Background(), "text"); attempt.ErrorCode != "http_503" {
		t.Fatalf("busy attempt = %+v", attempt)
	}
	if !busyLane.Healthy() {
		t.Fatal("503 busy must not trip the breaker")
	}

	// transport 失败：熔断 → 冷却到期恢复。
	dead := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
	deadURL := dead.URL
	dead.Close()
	deadLane := NewLane(BackendSpec{URL: deadURL}, time.Second)
	if attempt := deadLane.Check(context.Background(), "text"); attempt.ErrorCode == "" {
		t.Fatal("expected transport error")
	}
	if deadLane.Healthy() {
		t.Fatal("transport failure must trip the lane breaker")
	}
	time.Sleep(80 * time.Millisecond)
	if !deadLane.Healthy() {
		t.Fatal("cooldown expiry must restore lane health")
	}
}

// Lane 按后端覆盖 model 字段：配置 spec.model 的轨道发送该值，未配置的用默认。
func TestLaneModelOverride(t *testing.T) {
	var mu sync.Mutex
	seen := map[string]int{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Model string `json:"model"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		mu.Lock()
		seen[body.Model]++
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(okResponse("allow")))
	}))
	defer srv.Close()

	Configured := NewLane(BackendSpec{URL: srv.URL, Model: "laya-models"}, time.Second)
	if attempt := Configured.Check(context.Background(), "text"); attempt.ErrorCode != "" {
		t.Fatalf("configured lane: %+v", attempt)
	}
	// 未配置 model 的 Lane 发送空串——生产路径由 ParseBackendsSpec 强制
	// model 必填，这里只断言「代码不注入任何默认名字」。
	Bare := NewLane(BackendSpec{URL: srv.URL}, time.Second)
	if attempt := Bare.Check(context.Background(), "text"); attempt.ErrorCode != "" {
		t.Fatalf("bare lane: %+v", attempt)
	}
	mu.Lock()
	defer mu.Unlock()
	if seen["laya-models"] != 1 || seen[""] != 1 {
		t.Fatalf("model values = %v, want laya-models=1 (configured) and empty=1 (bare)", seen)
	}
}
