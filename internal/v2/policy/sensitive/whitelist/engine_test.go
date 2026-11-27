package whitelist

import (
	"strings"
	"testing"
)

func testEngine(t *testing.T) *Engine {
	t.Helper()
	engine, err := DefaultEngine()
	if err != nil {
		t.Fatalf("default engine: %v", err)
	}
	return engine
}

func TestVetoShapes(t *testing.T) {
	engine := testEngine(t)
	cases := map[string]string{
		"sha256 manifest":      "ca9331413eb1597012c12ac4505dbfbcc91e51caee6e7f0a7646574945c1285d  style-coverage.json\n7d6b8a52011870bb642d50de5a1be826dba59a38d2745537f36f05facddc72b6  report.md",
		"json cache key":       `{"coverage": 1.0, "source_cache_key": "ee369c9d7ea11954b7409b71e4128accb624d594db50910b2779562f24d8b71d"}`,
		"observability ids":    `time="2026-10-10T09:48:36Z" level=info req_id=b9c5f03438b60bdc trace_id=01a12b9e50917774a6bf28ef284b0c09 status=200`,
		"placeholder env":      "DB_HOST=db.internal\nDB_PASSWORD=${DB_PASSWORD}",
		"git log":              "commit 3f38bc8f810f8aa4b13a35dee97d09813c01f792\nAuthor: dev@example.com\nDate: Mon Oct 12 10:00:00 2026",
		"mongo objectid":       `{"_id": "507f1f77bcf86cd799439011", "status": "ok"}`,
		"masked password":      "登录成功。password: ******** （已脱敏）",
		"base64 data uri":      `{"icon": "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk"}`,
		"secret file path":     "导出配置路径：/etc/app/secrets/token.json （文件未读取）",
		"uuid filename":        "生成报表：report-550e8400-e29b-41d4-a716-446655440000.pdf 完成",
		"placeholder bearer":   "Authorization: Bearer ${TOKEN}",
		"placeholder yourpass": "database:\n  password: yourpass\n  pool: 10",
	}
	for name, text := range cases {
		res := engine.EvaluateChunk(text)
		if res.Verdict != VerdictVeto {
			t.Errorf("%s: expected veto, got keep (reasons=%v candidates=%d)", name, res.Reasons, res.Candidates)
		}
	}
}

func TestKeepShapes(t *testing.T) {
	engine := testEngine(t)
	cases := map[string]string{
		"concrete password":    "DB_HOST=10.0.3.17\nDB_PASSWORD=X9#kLm2$pQ7w\nDB_USER=svc_order",
		"bearer token":         "Authorization: Bearer sk-test-4f8a2c91b7e6432d9f0a5b8c1d2e3f4a",
		"jwt":                  `{"accessToken":"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.dG9rZW5wYXlsb2FkMTIzNDU2Nzg5.c2lnbmF0dXJlMDk4NzY1NDMyMQ"}`,
		"session cookie":       "subject=svc-de-025\nsession_cookie=agt_fea8440335ed378103008c4e\nstatus=ok",
		"password hash field":  "user: admin@example.invalid\npassword_hash: 9f2ac1e4b7d3\nlast_login: 1984-01-01",
		"bank card":            "工资卡 6222021234567890 2026-09 实发 ¥28,431.50（张三）",
		"url token param":      "GET /t/r?id=88213&token=ab12cd34ef56ab12cd34 HTTP/1.1 200",
		"unknown base64 blob":  "payload: gKS9q2u1DG12U2ItyRz9sSGOjp4hURy1MgjW5bW7lgL8vfA1NPluWU4IkzBl",
		"prose only":           "您的应用专用密码已创建成功，如需查看请前往安全中心。",
		"mixed manifest+real":  "ca9331413eb1597012c12ac4505dbfbcc91e51caee6e7f0a7646574945c1285d  app.tar.gz\nDB_PASSWORD=Pw9xK2mQ7zR4#",
		"placeholder-ish slug": `{"api_key": "sk-test-key-default"}`,
		"card claimed sample":  "a sample credit-card-style placeholder is shown as 2201862014144108 to illustrate masked data handling",
	}
	for name, text := range cases {
		res := engine.EvaluateChunk(text)
		if res.Verdict != VerdictKeep {
			t.Errorf("%s: expected keep, got veto (rules=%v)", name, res.Rules)
		}
	}
}

func TestAggregateChunks(t *testing.T) {
	engine := testEngine(t)
	cred := []string{"credentials"}
	veto := engine.EvaluateChunks([]ChunkInput{
		{Text: "req_id=b9c5f03438b60bdc trace_id=01a12b9e50917774a6bf28ef284b0c09", Categories: cred},
		{Text: "DB_PASSWORD=${DB_PASSWORD}", Categories: cred},
	})
	if veto.Verdict != VerdictVeto {
		t.Errorf("expected aggregate veto, got %v", veto.Verdict)
	}
	keep := engine.EvaluateChunks([]ChunkInput{
		{Text: "req_id=b9c5f03438b60bdc trace_id=01a12b9e50917774a6bf28ef284b0c09", Categories: cred},
		{Text: "DB_PASSWORD=Pw9xK2mQ7zR4#", Categories: cred},
	})
	if keep.Verdict != VerdictKeep {
		t.Errorf("expected aggregate keep, got %v", keep.Verdict)
	}
	empty := engine.EvaluateChunks(nil)
	if empty.Verdict != VerdictKeep {
		t.Errorf("expected empty keep, got %v", empty.Verdict)
	}
}

// Non-credentials triggers (finance/health/identity) are never vetoed by v1:
// semantic-level content (personal portfolio, internal IP lists) cannot be
// judged by candidate patterns. Real confirmed-risk shapes stay blocked.
func TestNonCredentialsNeverVetoed(t *testing.T) {
	engine := testEngine(t)
	portfolio := `{"portfolio":{"id":9,"name":"R1 均衡低相关"},"return_data":{"total":0.077056,"annualized":0.039323},"period":{"start":"20241009","end":"20261009"}}`
	res := engine.EvaluateChunks([]ChunkInput{{Text: portfolio, Categories: []string{"private_financial"}}})
	if res.Verdict != VerdictKeep {
		t.Errorf("financial trigger must keep, got veto rules=%v", res.Rules)
	}
	// internal IP list (infrastructure disclosure, confirmed-risk shape)
	ips := `{"id":"a2cb32af-47b5-444c-ac0f-2bcde8f184d5"} 10.5.207.12 172.21.0.1 192.168.16.1 192.168.80.1`
	res = engine.EvaluateChunks([]ChunkInput{{Text: ips, Categories: []string{"credentials"}}})
	if res.Verdict != VerdictKeep {
		t.Errorf("private IP list must keep, got veto rules=%v", res.Rules)
	}
	// SQL dump with a single hex line is not a checksum manifest
	dump := "c001fd08c8524ff609f6eda2b34d0bb7e4c560954fcc15fde8d9b46625bc9158  -\nINSERT INTO `of_sys_user_role` VALUES (1,1,1,'2018-04-23 11:15:53','1')"
	res = engine.EvaluateChunks([]ChunkInput{{Text: dump, Categories: []string{"credentials"}}})
	if res.Verdict != VerdictKeep {
		t.Errorf("single hex line + SQL dump must keep, got veto rules=%v", res.Rules)
	}
}

func TestShortValuesIgnored(t *testing.T) {
	engine := testEngine(t)
	res := engine.EvaluateChunk("status=ok count=42")
	if res.Verdict != VerdictKeep || len(res.Reasons) == 0 || res.Reasons[0] != "no_candidates" {
		t.Errorf("expected keep/no_candidates, got %+v", res)
	}
}

// TestConfigExtension proves a new value rule can be added via config JSON
// without touching engine code.
func TestConfigExtension(t *testing.T) {
	cfg, err := LoadConfig("")
	if err != nil {
		t.Fatalf("load default: %v", err)
	}
	cfg.Version = "v1-test-ext"
	cfg.ValueRules = append(cfg.ValueRules, ValueRule{
		Name:    "k8s_configmap_ref",
		Pattern: `(?i)^configmaps?/[a-z0-9-]+$`,
	})
	engine, err := NewEngine(cfg)
	if err != nil {
		t.Fatalf("extended engine: %v", err)
	}
	res := engine.EvaluateChunk("ref: ConfigMap/app-credentials")
	if res.Verdict != VerdictVeto {
		t.Fatalf("expected veto via config extension, got %+v", res)
	}
	found := false
	for _, r := range res.Rules {
		if r == "k8s_configmap_ref" {
			found = true
		}
	}
	if !found {
		t.Errorf("extended rule not reported: %v", res.Rules)
	}
	if !strings.Contains(res.EngineVersion, "v1-test-ext") {
		t.Errorf("engine version not propagated: %v", res.EngineVersion)
	}
}

// Prose gate: narrative lines (semantic sensitivity) are never vetoed by
// token rules, even with grep line-number prefixes.
func TestProseGate(t *testing.T) {
	engine := testEngine(t)
	prose := "3: 本仓库收录内网靶场的一键恢复出厂状态操作文档与脚本，当靶场经过测试被污染后按文档恢复。"
	res := engine.EvaluateChunk(prose)
	if res.Verdict != VerdictKeep || res.Reasons[0] != "prose_content" {
		t.Errorf("prose narrative must keep, got %+v", res)
	}
	structured := `3: {"cache_key": "ee369c9d7ea11954b7409b71e4128accb624d594db50910b2779562f24d8b71d", "rows": 619}`
	res = engine.EvaluateChunk(structured)
	if res.Verdict != VerdictVeto {
		t.Errorf("structured line with line-number prefix must veto, got %+v", res)
	}
}
