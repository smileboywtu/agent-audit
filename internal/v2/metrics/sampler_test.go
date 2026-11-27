package metrics

import (
	"context"
	"errors"
	"testing"
	"time"
)

// fakeStore 是内存版 Store，记录 upsert 次数并可注入故障。
type fakeStore struct {
	buckets     map[string]map[time.Time]BucketRow
	engineCalls []struct{ from, until time.Time }
	upserts     int
	failUpsert  bool
	failEngine  bool
}

func newFakeStore() *fakeStore {
	return &fakeStore{buckets: map[string]map[time.Time]BucketRow{}}
}

func (f *fakeStore) UpsertMetricBucket(_ context.Context, row BucketRow) error {
	if f.failUpsert {
		return errors.New("upsert failed")
	}
	f.upserts++
	if f.buckets[row.Metric] == nil {
		f.buckets[row.Metric] = map[time.Time]BucketRow{}
	}
	f.buckets[row.Metric][row.BucketStart] = row
	return nil
}

func (f *fakeStore) EngineWindowCounts(_ context.Context, from, until time.Time) (EngineCounts, error) {
	if f.failEngine {
		return EngineCounts{}, errors.New("engine failed")
	}
	f.engineCalls = append(f.engineCalls, struct{ from, until time.Time }{from, until})
	return EngineCounts{Ingest: 3, Decisions: 2, Evaluations: 4}, nil
}

func (f *fakeStore) LoadMetricBuckets(_ context.Context, _ []string, from, until time.Time) ([]BucketRow, error) {
	rows := []BucketRow{}
	for _, buckets := range f.buckets {
		for bucket, row := range buckets {
			if !bucket.Before(from) && bucket.Before(until) {
				rows = append(rows, row)
			}
		}
	}
	return rows, nil
}

func (f *fakeStore) DeleteMetricsBefore(_ context.Context, cutoff time.Time) (int64, error) {
	var removed int64
	for _, buckets := range f.buckets {
		for bucket := range buckets {
			if bucket.Before(cutoff) {
				delete(buckets, bucket)
				removed++
			}
		}
	}
	return removed, nil
}

func bucketAt(minutes int) time.Time {
	return time.Date(2026, 10, 16, 10, minutes, 0, 0, time.UTC)
}

func TestSnapshotSubClampsNegative(t *testing.T) {
	delta := Snapshot{Calls: 5, Failures: 1, LatencyMS: 7}.Sub(Snapshot{Calls: 9, Failures: 0, LatencyMS: 2})
	if delta.Calls != 0 || delta.Failures != 1 || delta.LatencyMS != 5 {
		t.Fatalf("delta = %+v", delta)
	}
}

func TestDrainModelsAndFlush(t *testing.T) {
	counters := &Counters{}
	counters.RecordCall(120*time.Millisecond, false)
	counters.RecordCall(30*time.Millisecond, true)
	store := newFakeStore()
	sampler := &Sampler{Store: store, Sources: map[string]CounterSource{"model.x": counters}}
	snapshots := map[string]Snapshot{"model.x": {}}
	acc := map[string]map[time.Time]BucketRow{}
	b0 := bucketAt(0)

	// 同一桶内两次 tick：flush 为 replace 覆盖累计值，不翻倍。
	tick1 := b0.Add(30 * time.Second)
	sampler.drainModels(snapshots, acc, tick1, b0)
	sampler.flush(context.Background(), acc, tick1)
	if row := store.buckets["model.x"][b0]; row.Calls != 2 || row.Failures != 1 || row.LatencyMS != 150 {
		t.Fatalf("row = %+v", row)
	}
	counters.RecordCall(50*time.Millisecond, false)
	tick2 := b0.Add(50 * time.Second)
	sampler.drainModels(snapshots, acc, tick2, tick1)
	sampler.flush(context.Background(), acc, tick2)
	if row := store.buckets["model.x"][b0]; row.Calls != 3 || row.LatencyMS != 200 {
		t.Fatalf("row after reflush = %+v", row)
	}
	if store.upserts != 2 {
		t.Fatalf("expected 2 upserts, got %d", store.upserts)
	}
	if len(acc["model.x"]) != 1 {
		t.Fatalf("open bucket should stay in acc: %+v", acc)
	}

	// 桶关闭后 flush 从内存移除，新增量归属新桶。
	tick3 := bucketAt(1).Add(10 * time.Second)
	sampler.flush(context.Background(), acc, tick3)
	if len(acc["model.x"]) != 0 {
		t.Fatalf("closed bucket should be dropped: %+v", acc)
	}
	counters.RecordCall(10*time.Millisecond, false)
	tick4 := bucketAt(1).Add(30 * time.Second)
	sampler.drainModels(snapshots, acc, tick4, tick3)
	sampler.flush(context.Background(), acc, tick4)
	if store.buckets["model.x"][bucketAt(1)].Calls != 1 {
		t.Fatalf("new bucket row = %+v", store.buckets["model.x"][bucketAt(1)])
	}
	if store.buckets["model.x"][b0].Calls != 3 {
		t.Fatalf("closed bucket row must stay: %+v", store.buckets["model.x"][b0])
	}
}

func TestFlushKeepsAccumulationOnUpsertFailure(t *testing.T) {
	counters := &Counters{}
	counters.RecordCall(time.Second, false)
	store := newFakeStore()
	store.failUpsert = true
	sampler := &Sampler{Store: store, Sources: map[string]CounterSource{"model.x": counters}}
	acc := map[string]map[time.Time]BucketRow{}
	tick := bucketAt(0).Add(30 * time.Second)
	sampler.drainModels(map[string]Snapshot{"model.x": {}}, acc, tick, bucketAt(0))
	sampler.flush(context.Background(), acc, tick)
	if len(acc["model.x"]) != 1 || len(store.buckets["model.x"]) != 0 {
		t.Fatalf("failed flush must keep acc and write nothing: acc=%+v store=%+v", acc, store.buckets)
	}
	store.failUpsert = false
	sampler.flush(context.Background(), acc, tick)
	if store.buckets["model.x"][bucketAt(0)].Calls != 1 {
		t.Fatalf("retry should land the row: %+v", store.buckets)
	}
}

func TestFlushEngineCountsClosedBuckets(t *testing.T) {
	store := newFakeStore()
	sampler := &Sampler{Store: store, Sources: map[string]CounterSource{}}
	lastEngine := bucketAt(0)
	sampler.flushEngine(context.Background(), &lastEngine, bucketAt(3))
	if !lastEngine.Equal(bucketAt(3)) {
		t.Fatalf("cursor = %s", lastEngine)
	}
	if len(store.engineCalls) != 3 {
		t.Fatalf("expected 3 window queries, got %d", len(store.engineCalls))
	}
	for name, want := range map[string]int64{
		MetricEngineIngest: 3, MetricEngineDecision: 2, MetricEngineEvaluation: 4,
	} {
		if got := store.buckets[name][bucketAt(2)].Calls; got != want {
			t.Fatalf("%s calls = %d, want %d", name, got, want)
		}
	}
	// 再次 tick 不重复处理已关闭桶。
	sampler.flushEngine(context.Background(), &lastEngine, bucketAt(3).Add(time.Second))
	if len(store.engineCalls) != 3 {
		t.Fatalf("cursor must not reprocess, queries = %d", len(store.engineCalls))
	}
}

func TestFlushEngineStopsCursorOnFailure(t *testing.T) {
	store := newFakeStore()
	store.failEngine = true
	sampler := &Sampler{Store: store, Sources: map[string]CounterSource{}}
	lastEngine := bucketAt(0)
	sampler.flushEngine(context.Background(), &lastEngine, bucketAt(2))
	if !lastEngine.Equal(bucketAt(0)) {
		t.Fatalf("failed cursor = %s", lastEngine)
	}
	store.failEngine = false
	sampler.flushEngine(context.Background(), &lastEngine, bucketAt(2))
	if !lastEngine.Equal(bucketAt(2)) || len(store.engineCalls) != 2 {
		t.Fatalf("retry: cursor=%s queries=%d", lastEngine, len(store.engineCalls))
	}
}

func TestCleanupRemovesExpired(t *testing.T) {
	store := newFakeStore()
	retention := 14 * 24 * time.Hour
	old := bucketAt(0).Add(-2 * retention)
	fresh := bucketAt(0)
	store.buckets["model.x"] = map[time.Time]BucketRow{
		old: {Metric: "model.x", BucketStart: old}, fresh: {Metric: "model.x", BucketStart: fresh},
	}
	sampler := &Sampler{Store: store, Sources: map[string]CounterSource{}}
	if !sampler.cleanup(context.Background(), bucketAt(0), retention) {
		t.Fatal("cleanup should succeed")
	}
	if _, ok := store.buckets["model.x"][old]; ok {
		t.Fatal("expired bucket should be deleted")
	}
	if _, ok := store.buckets["model.x"][fresh]; !ok {
		t.Fatal("fresh bucket should be kept")
	}
}

func TestLatencyP95Empty(t *testing.T) {
	counters := &Counters{}
	if p95, ok := counters.LatencyP95(5 * time.Minute); ok || p95 != 0 {
		t.Fatalf("empty p95 = %v, %v", p95, ok)
	}
}

func TestLatencyP95IgnoresFailedCalls(t *testing.T) {
	counters := &Counters{}
	counters.RecordCall(500*time.Millisecond, false)
	counters.RecordCall(30001*time.Millisecond, true)
	p95, ok := counters.LatencyP95(5 * time.Minute)
	if !ok || p95 != 500 {
		t.Fatalf("p95 = %v, %v; want 500, true", p95, ok)
	}
	snap := counters.Snapshot()
	if snap.Calls != 2 || snap.Failures != 1 {
		t.Fatalf("snapshot = %+v; want Calls=2 Failures=1", snap)
	}
}

func TestLatencyP95NearestRank(t *testing.T) {
	counters := &Counters{}
	for i := 1; i <= 100; i++ {
		counters.RecordCall(time.Duration(i)*time.Millisecond, false)
	}
	p95, ok := counters.LatencyP95(5 * time.Minute)
	if !ok || p95 != 95 {
		t.Fatalf("p95 = %v, %v; want 95, true", p95, ok)
	}
}

func TestLatencyP95FiltersOldSamples(t *testing.T) {
	counters := &Counters{}
	counters.RecordCall(10*time.Millisecond, false)
	// 白盒注入一条窗口外的高延迟样本：P95 不应被它抬高。
	counters.mu.Lock()
	counters.samples = append(counters.samples, latencySample{at: time.Now().Add(-time.Hour), ms: 60000})
	counters.mu.Unlock()
	p95, ok := counters.LatencyP95(5 * time.Minute)
	if !ok || p95 != 10 {
		t.Fatalf("p95 = %v, %v; want 10, true", p95, ok)
	}
}

func TestLatencySamplesRingEvictsOldest(t *testing.T) {
	counters := &Counters{}
	for i := 0; i < maxLatencySamples+10; i++ {
		counters.RecordCall(time.Millisecond, false)
	}
	counters.mu.Lock()
	defer counters.mu.Unlock()
	if len(counters.samples) != maxLatencySamples {
		t.Fatalf("samples = %d, want %d", len(counters.samples), maxLatencySamples)
	}
	if counters.head != 10 {
		t.Fatalf("head = %d, want 10", counters.head)
	}
}

func TestSeedRestoresCurrentBucket(t *testing.T) {
	store := newFakeStore()
	store.buckets["model.x"] = map[time.Time]BucketRow{
		bucketAt(0): {Metric: "model.x", BucketStart: bucketAt(0), Calls: 7, LatencyMS: 70},
	}
	counters := &Counters{}
	counters.RecordCall(30*time.Millisecond, false)
	sampler := &Sampler{Store: store, Sources: map[string]CounterSource{"model.x": counters}}
	acc := map[string]map[time.Time]BucketRow{}
	sampler.seed(context.Background(), acc, bucketAt(0).Add(20*time.Second))
	sampler.drainModels(map[string]Snapshot{"model.x": {}}, acc, bucketAt(0).Add(50*time.Second), bucketAt(0))
	sampler.flush(context.Background(), acc, bucketAt(0).Add(50*time.Second))
	row := store.buckets["model.x"][bucketAt(0)]
	if row.Calls != 8 || row.LatencyMS != 100 {
		t.Fatalf("seeded row = %+v", row)
	}
}
