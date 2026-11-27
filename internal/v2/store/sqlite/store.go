// Package sqlite provides a zero-CGO embedded SQLite persistence layer for
// Agent Audit OSS Lite. It implements the same app/catalog interfaces as the
// PostgreSQL store so the engine, HTTP API, and embedded WebUI work out of the
// box with a single local database file.
package sqlite

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	_ "modernc.org/sqlite"

	"github.com/smileboywtu/agent-audit/internal/v2/app"
	"github.com/smileboywtu/agent-audit/internal/v2/catalog"
	"github.com/smileboywtu/agent-audit/internal/v2/decision"
	"github.com/smileboywtu/agent-audit/internal/v2/domain"
	"github.com/smileboywtu/agent-audit/internal/v2/policy/mcptools"
)

const schemaSQL = `
CREATE TABLE IF NOT EXISTS tool_calls (
	trace_id           TEXT PRIMARY KEY,
	agent_type         TEXT NOT NULL,
	app_key            TEXT NOT NULL,
	session_id         TEXT NOT NULL,
	call_id            TEXT NOT NULL,
	tool               TEXT NOT NULL,
	agent_model        TEXT NOT NULL DEFAULT '',
	working_directory  TEXT NOT NULL DEFAULT '',
	arguments_json     TEXT NOT NULL DEFAULT '{}',
	result_text        TEXT NOT NULL DEFAULT '',
	is_error           INTEGER NOT NULL DEFAULT 0,
	status             TEXT NOT NULL,
	decision           TEXT NOT NULL DEFAULT '',
	decision_source    TEXT NOT NULL DEFAULT '',
	coverage           TEXT NOT NULL DEFAULT '',
	categories_json    TEXT NOT NULL DEFAULT '[]',
	stages_json        TEXT NOT NULL DEFAULT '[]',
	evaluations_json   TEXT NOT NULL DEFAULT '[]',
	candidates_json    TEXT NOT NULL DEFAULT '[]',
	received_at        TEXT NOT NULL,
	created_at         TEXT NOT NULL,
	completed_at       TEXT,
	UNIQUE(agent_type, app_key, session_id, call_id)
);

CREATE INDEX IF NOT EXISTS idx_tool_calls_received_at ON tool_calls(received_at DESC);
CREATE INDEX IF NOT EXISTS idx_tool_calls_ingress ON tool_calls(agent_type, app_key, received_at DESC);
CREATE INDEX IF NOT EXISTS idx_tool_calls_decision ON tool_calls(decision, received_at DESC);

CREATE TABLE IF NOT EXISTS policy_evaluations (
	id               INTEGER PRIMARY KEY AUTOINCREMENT,
	trace_id         TEXT NOT NULL REFERENCES tool_calls(trace_id) ON DELETE CASCADE,
	agent_type       TEXT NOT NULL,
	app_key          TEXT NOT NULL,
	received_at      TEXT NOT NULL,
	policy_key       TEXT NOT NULL,
	policy_version   TEXT NOT NULL,
	policy_kind      TEXT NOT NULL DEFAULT '',
	list_effect      TEXT NOT NULL DEFAULT '',
	mode             TEXT NOT NULL,
	status           TEXT NOT NULL,
	matched          INTEGER,
	effect           TEXT NOT NULL DEFAULT '',
	error_code       TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_policy_evals_received ON policy_evaluations(received_at DESC);
CREATE INDEX IF NOT EXISTS idx_policy_evals_policy ON policy_evaluations(policy_key, received_at DESC);

CREATE TABLE IF NOT EXISTS ingress_points (
	agent_type  TEXT NOT NULL,
	app_key     TEXT NOT NULL,
	status      TEXT NOT NULL DEFAULT 'active',
	revision    INTEGER NOT NULL DEFAULT 1,
	updated_at  TEXT NOT NULL,
	PRIMARY KEY(agent_type, app_key)
);

CREATE TABLE IF NOT EXISTS ingress_bindings (
	agent_type  TEXT NOT NULL,
	app_key     TEXT NOT NULL,
	policy_key  TEXT NOT NULL,
	mode        TEXT NOT NULL,
	revision    INTEGER NOT NULL DEFAULT 1,
	updated_at  TEXT NOT NULL,
	PRIMARY KEY(agent_type, app_key, policy_key),
	FOREIGN KEY(agent_type, app_key) REFERENCES ingress_points(agent_type, app_key) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS system_settings (
	key         TEXT PRIMARY KEY,
	value_json  TEXT NOT NULL,
	updated_at  TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS managed_policy_identities (
	policy_key   TEXT PRIMARY KEY,
	display_name TEXT NOT NULL,
	kind         TEXT NOT NULL,
	owner_type   TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS list_policies (
	policy_key      TEXT PRIMARY KEY,
	display_name    TEXT NOT NULL,
	description     TEXT NOT NULL DEFAULT '',
	owner_type      TEXT NOT NULL,
	effect          TEXT NOT NULL,
	target_type     TEXT NOT NULL,
	config_json     TEXT NOT NULL DEFAULT '{}',
	editable        INTEGER NOT NULL DEFAULT 1,
	status          TEXT NOT NULL,
	revision        INTEGER NOT NULL DEFAULT 1,
	current_version INTEGER NOT NULL DEFAULT 1,
	entry_count     INTEGER NOT NULL DEFAULT 0,
	created_at      TEXT NOT NULL,
	updated_at      TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS list_policy_versions (
	policy_key    TEXT NOT NULL REFERENCES list_policies(policy_key) ON DELETE CASCADE,
	version       INTEGER NOT NULL,
	entries_json  TEXT NOT NULL,
	sha256        TEXT NOT NULL,
	created_by    TEXT NOT NULL DEFAULT '',
	published_at  TEXT NOT NULL,
	PRIMARY KEY(policy_key, version)
);

CREATE TABLE IF NOT EXISTS list_policy_bindings (
	policy_key  TEXT NOT NULL REFERENCES list_policies(policy_key) ON DELETE CASCADE,
	scope_type  TEXT NOT NULL,
	agent_type  TEXT NOT NULL DEFAULT '',
	app_key     TEXT NOT NULL DEFAULT '',
	mode        TEXT NOT NULL,
	revision    INTEGER NOT NULL DEFAULT 1,
	updated_at  TEXT NOT NULL,
	PRIMARY KEY(policy_key, scope_type, agent_type, app_key)
);

CREATE TABLE IF NOT EXISTS expression_policies (
	policy_key      TEXT PRIMARY KEY,
	display_name    TEXT NOT NULL,
	description     TEXT NOT NULL DEFAULT '',
	owner_type      TEXT NOT NULL,
	effect          TEXT NOT NULL,
	editable        INTEGER NOT NULL DEFAULT 1,
	status          TEXT NOT NULL,
	revision        INTEGER NOT NULL DEFAULT 1,
	current_version INTEGER NOT NULL DEFAULT 1,
	rule_count      INTEGER NOT NULL DEFAULT 0,
	combiner        TEXT NOT NULL DEFAULT 'any',
	created_at      TEXT NOT NULL,
	updated_at      TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS expression_policy_versions (
	id               TEXT PRIMARY KEY,
	policy_key       TEXT NOT NULL REFERENCES expression_policies(policy_key) ON DELETE CASCADE,
	version          INTEGER NOT NULL,
	language_version TEXT NOT NULL,
	combiner         TEXT NOT NULL,
	rules_json       TEXT NOT NULL,
	rule_count       INTEGER NOT NULL,
	sha256           TEXT NOT NULL,
	created_by       TEXT NOT NULL DEFAULT '',
	published_at     TEXT NOT NULL,
	UNIQUE(policy_key, version)
);

CREATE TABLE IF NOT EXISTS expression_policy_bindings (
	policy_key  TEXT NOT NULL REFERENCES expression_policies(policy_key) ON DELETE CASCADE,
	scope_type  TEXT NOT NULL,
	agent_type  TEXT NOT NULL DEFAULT '',
	app_key     TEXT NOT NULL DEFAULT '',
	mode        TEXT NOT NULL,
	revision    INTEGER NOT NULL DEFAULT 1,
	updated_at  TEXT NOT NULL,
	PRIMARY KEY(policy_key, scope_type, agent_type, app_key)
);

CREATE TABLE IF NOT EXISTS allow_grants (
	id               TEXT PRIMARY KEY,
	source_trace_id  TEXT NOT NULL,
	tool             TEXT NOT NULL,
	args_sha256      TEXT NOT NULL,
	remaining_uses   INTEGER NOT NULL,
	expires_at       TEXT NOT NULL,
	created_at       TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_allow_grants_lookup ON allow_grants(tool, args_sha256, expires_at);
`

// Store wraps an embedded SQLite database and implements the v2 app and catalog
// persistence interfaces.
type Store struct {
	db               *sql.DB
	sensitiveEnabled bool
}

// Open opens (or creates) a SQLite database at path, applies pragmas and schema
// migrations, and seeds reserved system identities. Use ":memory:" for tests.
func Open(ctx context.Context, path string) (*Store, error) {
	isMemory := path == ":memory:" || strings.HasPrefix(path, "file::memory:")
	if !isMemory {
		dir := filepath.Dir(path)
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, fmt.Errorf("create sqlite dir: %w", err)
		}
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}
	// Single open connection serializes writes cleanly in SQLite WAL mode.
	db.SetMaxOpenConns(1)
	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("ping sqlite: %w", err)
	}
	for _, pragma := range []string{
		"PRAGMA journal_mode=WAL;",
		"PRAGMA busy_timeout=5000;",
		"PRAGMA foreign_keys=ON;",
	} {
		if _, err := db.ExecContext(ctx, pragma); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("sqlite pragma %s: %w", pragma, err)
		}
	}
	if _, err := db.ExecContext(ctx, schemaSQL); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("sqlite schema: %w", err)
	}
	if !isMemory {
		_ = os.Chmod(path, 0o600)
	}
	s := &Store{db: db, sensitiveEnabled: true}
	if err := s.seedReservedIdentities(ctx); err != nil {
		_ = db.Close()
		return nil, err
	}
	return s, nil
}

// Close closes the underlying SQLite connection.
func (s *Store) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	return s.db.Close()
}

func (s *Store) seedReservedIdentities(ctx context.Context) error {
	for _, def := range catalog.Definitions() {
		_, err := s.db.ExecContext(ctx,
			`INSERT OR IGNORE INTO managed_policy_identities (policy_key, display_name, kind, owner_type) VALUES (?, ?, ?, ?)`,
			def.Key, def.DisplayName, "system", string(domain.OwnerSystem),
		)
		if err != nil {
			return err
		}
	}
	return nil
}

func formatTime(t time.Time) string {
	return t.UTC().Format(time.RFC3339Nano)
}

func parseTime(raw string) time.Time {
	if raw == "" {
		return time.Time{}
	}
	if t, err := time.Parse(time.RFC3339Nano, raw); err == nil {
		return t.UTC()
	}
	if t, err := time.Parse(time.RFC3339, raw); err == nil {
		return t.UTC()
	}
	return time.Time{}
}

func boolToInt(v bool) int {
	if v {
		return 1
	}
	return 0
}

func marshalJSONOr(v any, fallback string) string {
	if v == nil {
		return fallback
	}
	b, err := json.Marshal(v)
	if err != nil || string(b) == "null" {
		return fallback
	}
	return string(b)
}

// Put stores a completed tool call idempotently by (agent_type, app_key, session_id, call_id).
func (s *Store) Put(ctx context.Context, record app.Record, categories []app.RoutedCategory, stages []app.Stage, evals []app.EvalRecord, candidates []decision.CandidateRow) (app.Record, bool, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return app.Record{}, false, err
	}
	defer func() { _ = tx.Rollback() }()

	existing, found, err := getByIdentityTx(ctx, tx, record.Call)
	if err != nil {
		return app.Record{}, false, err
	}
	if found {
		if !app.SamePayload(existing.Call, record.Call) {
			return existing, false, domain.ErrorCodeError{Code: domain.ErrIdentityConflict}
		}
		return existing, true, nil
	}

	var completedAt sql.NullString
	if record.Assessment.CompletedAt != nil {
		completedAt = sql.NullString{String: formatTime(*record.Assessment.CompletedAt), Valid: true}
	}
	argsJSON := string(record.Call.ArgumentsJSON)
	if argsJSON == "" {
		argsJSON = "{}"
	}
	_, err = tx.ExecContext(ctx, `
		INSERT INTO tool_calls (
			trace_id, agent_type, app_key, session_id, call_id, tool, agent_model,
			working_directory, arguments_json, result_text, is_error, status,
			decision, decision_source, coverage, categories_json, stages_json,
			evaluations_json, candidates_json, received_at, created_at, completed_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		record.Call.TraceID, record.Call.AgentTypeSnapshot, record.Call.AppKeySnapshot,
		record.Call.SessionID, record.Call.CallID, record.Call.Tool, record.Call.AgentModel,
		record.Call.WorkingDirectory, argsJSON, record.Call.ResultText, boolToInt(record.Call.IsError),
		string(record.Assessment.Status), string(record.Assessment.Decision), string(record.Assessment.DecisionSource),
		string(record.Assessment.DecisionCoverage),
		marshalJSONOr(categories, "[]"),
		marshalJSONOr(stages, "[]"),
		marshalJSONOr(evals, "[]"),
		marshalJSONOr(candidates, "[]"),
		formatTime(record.Call.ReceivedAt), formatTime(record.Call.CreatedAt), completedAt,
	)
	if err != nil {
		return app.Record{}, false, err
	}

	receivedStr := formatTime(record.Call.ReceivedAt)
	for _, ev := range evals {
		var matched any
		if ev.Matched != nil {
			matched = boolToInt(*ev.Matched)
		}
		_, err = tx.ExecContext(ctx, `
			INSERT INTO policy_evaluations (
				trace_id, agent_type, app_key, received_at, policy_key, policy_version,
				policy_kind, list_effect, mode, status, matched, effect, error_code
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			record.Call.TraceID, record.Call.AgentTypeSnapshot, record.Call.AppKeySnapshot,
			receivedStr, ev.PolicyKey, ev.PolicyVersion, ev.PolicyKind, ev.ListEffect,
			string(ev.Mode), string(ev.Status), matched, ev.Effect, ev.ErrorCode,
		)
		if err != nil {
			return app.Record{}, false, err
		}
	}

	if err := tx.Commit(); err != nil {
		return app.Record{}, false, err
	}
	return record, false, nil
}

// AdmitQueued stores an async submission. In OSS Lite, local submissions are
// evaluated synchronously by default, so AdmitQueued persists identically to Put.
func (s *Store) AdmitQueued(ctx context.Context, record app.Record, evals []app.EvalRecord) (app.Record, bool, error) {
	return s.Put(ctx, record, nil, nil, evals, nil)
}

// Get fetches a tool call summary by trace_id.
func (s *Store) Get(ctx context.Context, traceID string) (app.Record, []app.Category, bool, error) {
	var (
		rec        app.Record
		argsJSON   string
		isErr      int
		catsJSON   string
		receivedAt string
		createdAt  string
		completed  sql.NullString
	)
	err := s.db.QueryRowContext(ctx, `
		SELECT trace_id, agent_type, app_key, session_id, call_id, tool, agent_model,
		       working_directory, arguments_json, result_text, is_error, status,
		       decision, decision_source, coverage, categories_json, received_at, created_at, completed_at
		FROM tool_calls WHERE trace_id = ?`, traceID).Scan(
		&rec.Call.TraceID, &rec.Call.AgentTypeSnapshot, &rec.Call.AppKeySnapshot,
		&rec.Call.SessionID, &rec.Call.CallID, &rec.Call.Tool, &rec.Call.AgentModel,
		&rec.Call.WorkingDirectory, &argsJSON, &rec.Call.ResultText, &isErr,
		&rec.Assessment.Status, &rec.Assessment.Decision, &rec.Assessment.DecisionSource,
		&rec.Assessment.DecisionCoverage, &catsJSON, &receivedAt, &createdAt, &completed,
	)
	if err == sql.ErrNoRows {
		return app.Record{}, nil, false, nil
	}
	if err != nil {
		return app.Record{}, nil, false, err
	}
	rec.Call.ArgumentsJSON = []byte(argsJSON)
	rec.Call.IsError = isErr != 0
	rec.Call.ReceivedAt = parseTime(receivedAt)
	rec.Call.CreatedAt = parseTime(createdAt)
	rec.Assessment.TraceID = rec.Call.TraceID
	if completed.Valid {
		t := parseTime(completed.String)
		rec.Assessment.CompletedAt = &t
	}
	var cats []app.Category
	_ = json.Unmarshal([]byte(catsJSON), &cats)
	return rec, cats, true, nil
}

// ToolCallFactsByTrace enables expression policy dry-run against stored traces.
func (s *Store) ToolCallFactsByTrace(ctx context.Context, traceID string) (app.ToolCallFacts, bool, error) {
	var (
		facts    app.ToolCallFacts
		argsJSON string
	)
	err := s.db.QueryRowContext(ctx, `
		SELECT tool, agent_model, arguments_json, result_text, working_directory
		FROM tool_calls WHERE trace_id = ?`, traceID).Scan(
		&facts.Tool, &facts.Model, &argsJSON, &facts.ResultText, &facts.WorkingDirectory,
	)
	if err == sql.ErrNoRows {
		return app.ToolCallFacts{}, false, nil
	}
	if err != nil {
		return app.ToolCallFacts{}, false, err
	}
	facts.Arguments = []byte(argsJSON)
	return facts, true, nil
}

func getByIdentityTx(ctx context.Context, tx *sql.Tx, call domain.ToolCall) (app.Record, bool, error) {
	var (
		rec        app.Record
		argsJSON   string
		isErr      int
		receivedAt string
		createdAt  string
		completed  sql.NullString
	)
	err := tx.QueryRowContext(ctx, `
		SELECT trace_id, agent_type, app_key, session_id, call_id, tool, agent_model,
		       working_directory, arguments_json, result_text, is_error, status,
		       decision, decision_source, coverage, received_at, created_at, completed_at
		FROM tool_calls
		WHERE agent_type = ? AND app_key = ? AND session_id = ? AND call_id = ?`,
		call.AgentTypeSnapshot, call.AppKeySnapshot, call.SessionID, call.CallID,
	).Scan(
		&rec.Call.TraceID, &rec.Call.AgentTypeSnapshot, &rec.Call.AppKeySnapshot,
		&rec.Call.SessionID, &rec.Call.CallID, &rec.Call.Tool, &rec.Call.AgentModel,
		&rec.Call.WorkingDirectory, &argsJSON, &rec.Call.ResultText, &isErr,
		&rec.Assessment.Status, &rec.Assessment.Decision, &rec.Assessment.DecisionSource,
		&rec.Assessment.DecisionCoverage, &receivedAt, &createdAt, &completed,
	)
	if err == sql.ErrNoRows {
		return app.Record{}, false, nil
	}
	if err != nil {
		return app.Record{}, false, err
	}
	rec.Call.ArgumentsJSON = []byte(argsJSON)
	rec.Call.IsError = isErr != 0
	rec.Call.ReceivedAt = parseTime(receivedAt)
	rec.Call.CreatedAt = parseTime(createdAt)
	rec.Assessment.TraceID = rec.Call.TraceID
	if completed.Valid {
		t := parseTime(completed.String)
		rec.Assessment.CompletedAt = &t
	}
	return rec, true, nil
}

// ListTraces returns paginated metadata-only traces matching the filter.
func (s *Store) ListTraces(ctx context.Context, filter app.TraceFilter) (app.TracePage, error) {
	limit := filter.Limit
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	where := []string{"received_at >= ?", "received_at < ?"}
	args := []any{formatTime(filter.From), formatTime(filter.Until)}
	if filter.Agent != "" {
		where = append(where, "agent_type = ?")
		args = append(args, filter.Agent)
	}
	if filter.App != "" {
		where = append(where, "app_key = ?")
		args = append(args, filter.App)
	}
	if filter.Decision != "" {
		where = append(where, "decision = ?")
		args = append(args, filter.Decision)
	}
	if filter.Status != "" {
		where = append(where, "status = ?")
		args = append(args, filter.Status)
	}
	if filter.TraceID != "" {
		where = append(where, "trace_id LIKE ?")
		args = append(args, filter.TraceID+"%")
	}
	if filter.Category != "" {
		where = append(where, "categories_json LIKE ?")
		args = append(args, "%"+filter.Category+"%")
	}
	if filter.PolicyKey != "" {
		where = append(where, "EXISTS (SELECT 1 FROM policy_evaluations pe WHERE pe.trace_id = tool_calls.trace_id AND pe.policy_key = ?)")
		args = append(args, filter.PolicyKey)
	}
	whereSQL := strings.Join(where, " AND ")

	var total int64
	if err := s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM tool_calls WHERE "+whereSQL, args...).Scan(&total); err != nil {
		return app.TracePage{}, err
	}

	offset := 0
	if filter.Page > 1 {
		offset = (filter.Page - 1) * limit
	}
	queryArgs := append(append([]any{}, args...), limit, offset)
	rows, err := s.db.QueryContext(ctx, `
		SELECT trace_id, agent_type, app_key, tool, agent_model, status, decision, coverage, categories_json, received_at
		FROM tool_calls
		WHERE `+whereSQL+`
		ORDER BY received_at DESC, trace_id DESC
		LIMIT ? OFFSET ?`, queryArgs...)
	if err != nil {
		return app.TracePage{}, err
	}
	defer func() { _ = rows.Close() }()

	items := make([]app.TraceRow, 0)
	for rows.Next() {
		var (
			row        app.TraceRow
			catsJSON   string
			receivedAt string
		)
		if err := rows.Scan(
			&row.TraceID, &row.Agent, &row.App, &row.Tool, &row.Model,
			&row.Status, &row.Decision, &row.Coverage, &catsJSON, &receivedAt,
		); err != nil {
			return app.TracePage{}, err
		}
		row.ReceivedAt = parseTime(receivedAt)
		if err := json.Unmarshal([]byte(catsJSON), &row.Categories); err != nil || row.Categories == nil {
			row.Categories = []app.Category{}
		}
		items = append(items, row)
	}
	if err := rows.Err(); err != nil {
		return app.TracePage{}, err
	}
	return app.TracePage{Items: items, Total: total}, nil
}

// TraceDetail returns the full detail record for a single trace_id.
func (s *Store) TraceDetail(ctx context.Context, traceID string) (app.TraceDetail, bool, error) {
	var (
		detail     app.TraceDetail
		isErr      int
		resultText string
		catsJSON   string
		stagesJSON string
		evalsJSON  string
		candsJSON  string
		receivedAt string
	)
	err := s.db.QueryRowContext(ctx, `
		SELECT trace_id, agent_type, app_key, session_id, call_id, tool, agent_model,
		       is_error, status, decision, decision_source, coverage,
		       arguments_json, result_text, categories_json, stages_json,
		       evaluations_json, candidates_json, received_at
		FROM tool_calls WHERE trace_id = ?`, traceID).Scan(
		&detail.TraceID, &detail.Agent, &detail.App, &detail.SessionID, &detail.CallID,
		&detail.Tool, &detail.Model, &isErr, &detail.Status, &detail.Decision,
		&detail.DecisionSource, &detail.Coverage, &detail.Arguments, &resultText,
		&catsJSON, &stagesJSON, &evalsJSON, &candsJSON, &receivedAt,
	)
	if err == sql.ErrNoRows {
		return app.TraceDetail{}, false, nil
	}
	if err != nil {
		return app.TraceDetail{}, false, err
	}
	detail.IsError = isErr != 0
	detail.ReceivedAt = parseTime(receivedAt)
	if len(resultText) > 4000 {
		detail.ResultPreview = resultText[:4000] + "…"
	} else {
		detail.ResultPreview = resultText
	}

	var routed []app.RoutedCategory
	_ = json.Unmarshal([]byte(catsJSON), &routed)
	detail.Categories = make([]app.Category, 0, len(routed))
	detail.Findings = make([]app.FindingRecord, 0, len(routed))
	for _, rc := range routed {
		detail.Categories = append(detail.Categories, rc.Category)
		detail.Findings = append(detail.Findings, app.FindingRecord{
			PolicyKey:    rc.PolicyKey,
			CategoryType: rc.Type,
			CategoryCode: rc.Code,
			Evidence:     rc.Evidence,
		})
	}

	var evals []app.EvalRecord
	_ = json.Unmarshal([]byte(evalsJSON), &evals)
	if evals == nil {
		evals = []app.EvalRecord{}
	}
	detail.Evaluations = evals
	detail.Plan = make([]app.PlanRecord, 0, len(evals))
	for i, ev := range evals {
		detail.Plan = append(detail.Plan, app.PlanRecord{
			PolicyKey: ev.PolicyKey, PolicyVersion: ev.PolicyVersion, Mode: ev.Mode, Ordinal: i + 1,
		})
	}

	var stages []app.Stage
	_ = json.Unmarshal([]byte(stagesJSON), &stages)
	detail.StageRuns = make([]app.StageRunRecord, 0, len(stages))
	for _, st := range stages {
		detail.StageRuns = append(detail.StageRuns, app.StageRunRecord{
			PolicyKey: "sensitive-content",
			StageKey:  st.Key,
			Status:    st.Status,
			Matched:   st.Matched,
			Detail:    st.Detail,
		})
	}

	var cands []decision.CandidateRow
	_ = json.Unmarshal([]byte(candsJSON), &cands)
	detail.Candidates = make([]app.CandidateRecord, 0, len(cands))
	for _, c := range cands {
		detail.Candidates = append(detail.Candidates, app.CandidateRecord{
			PolicyKey: c.PolicyKey, PolicyVersion: c.PolicyVersion, Effect: c.Effect,
			PrecedenceClass: c.PrecedenceClass, Priority: c.Priority, Resolution: c.Resolution,
		})
	}

	detail.PolicyNames = s.policyDisplayNames(ctx)
	return detail, true, nil
}

func (s *Store) policyDisplayNames(ctx context.Context) map[string]string {
	names := map[string]string{}
	for _, def := range catalog.Definitions() {
		names[def.Key] = def.DisplayName
	}
	rows, err := s.db.QueryContext(ctx, `SELECT policy_key, display_name FROM managed_policy_identities`)
	if err == nil {
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var k, v string
			if rows.Scan(&k, &v) == nil && v != "" {
				names[k] = v
			}
		}
	}
	return names
}

// Dashboard aggregates call counts, trends, ingress metrics, and top categories.
func (s *Store) Dashboard(ctx context.Context, filter app.DashboardFilter) (app.Dashboard, error) {
	where := []string{"received_at >= ?", "received_at < ?"}
	args := []any{formatTime(filter.From), formatTime(filter.Until)}
	if filter.Agent != "" {
		where = append(where, "agent_type = ?")
		args = append(args, filter.Agent)
	}
	if filter.App != "" {
		where = append(where, "app_key = ?")
		args = append(args, filter.App)
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT agent_type, app_key, status, decision, categories_json, received_at
		FROM tool_calls
		WHERE `+strings.Join(where, " AND "), args...)
	if err != nil {
		return app.Dashboard{}, err
	}
	defer func() { _ = rows.Close() }()

	out := app.Dashboard{
		From:       filter.From,
		Until:      filter.Until,
		Timezone:   "UTC",
		Bucket:     filter.Bucket,
		Trend:      []app.DashboardPoint{},
		Ingresses:  []app.IngressMetric{},
		Categories: []app.CategoryMetric{},
	}
	trendMap := map[time.Time]*app.DashboardPoint{}
	ingressMap := map[string]*app.IngressMetric{}
	catMap := map[string]int64{}

	for rows.Next() {
		var agent, appKey, status, dec, catsJSON, receivedAt string
		if err := rows.Scan(&agent, &appKey, &status, &dec, &catsJSON, &receivedAt); err != nil {
			return app.Dashboard{}, err
		}
		out.Summary.Total++
		switch domain.Decision(dec) {
		case domain.DecisionBlock:
			out.Summary.Block++
		case domain.DecisionAllow:
			out.Summary.Allow++
		case domain.DecisionUnknown:
			out.Summary.Unknown++
		}
		if status == string(domain.AuditQueued) {
			out.Summary.Queued++
		}
		if status == string(domain.AuditFailed) {
			out.Summary.Failed++
		}

		ts := parseTime(receivedAt)
		bucketAt := truncateBucket(ts, filter.Bucket)
		pt, ok := trendMap[bucketAt]
		if !ok {
			pt = &app.DashboardPoint{At: bucketAt}
			trendMap[bucketAt] = pt
		}
		pt.Total++
		if dec == string(domain.DecisionBlock) {
			pt.Block++
		} else if dec == string(domain.DecisionUnknown) {
			pt.Unknown++
		}

		ik := agent + "\x00" + appKey
		im, ok := ingressMap[ik]
		if !ok {
			im = &app.IngressMetric{Agent: agent, App: appKey}
			ingressMap[ik] = im
		}
		im.Total++
		if dec == string(domain.DecisionBlock) {
			im.Block++
		}

		var cats []app.Category
		if json.Unmarshal([]byte(catsJSON), &cats) == nil {
			for _, c := range cats {
				if c.Code != "" {
					catMap[c.Code]++
				}
			}
		}
	}
	if err := rows.Err(); err != nil {
		return app.Dashboard{}, err
	}

	for _, pt := range trendMap {
		out.Trend = append(out.Trend, *pt)
	}
	sort.Slice(out.Trend, func(i, j int) bool { return out.Trend[i].At.Before(out.Trend[j].At) })

	for _, im := range ingressMap {
		out.Ingresses = append(out.Ingresses, *im)
	}
	sort.Slice(out.Ingresses, func(i, j int) bool {
		if out.Ingresses[i].Total != out.Ingresses[j].Total {
			return out.Ingresses[i].Total > out.Ingresses[j].Total
		}
		return out.Ingresses[i].Agent < out.Ingresses[j].Agent
	})

	for code, cnt := range catMap {
		out.Categories = append(out.Categories, app.CategoryMetric{Category: code, Total: cnt})
	}
	sort.Slice(out.Categories, func(i, j int) bool {
		if out.Categories[i].Total != out.Categories[j].Total {
			return out.Categories[i].Total > out.Categories[j].Total
		}
		return out.Categories[i].Category < out.Categories[j].Category
	})
	return out, nil
}

// IngressStats summarizes call counts and policy hits for observability.
func (s *Store) IngressStats(ctx context.Context, filter app.IngressStatsFilter) (app.IngressStats, error) {
	where := []string{"received_at >= ?", "received_at < ?"}
	args := []any{formatTime(filter.From), formatTime(filter.Until)}
	if filter.Agent != "" {
		where = append(where, "agent_type = ?")
		args = append(args, filter.Agent)
	}
	if filter.App != "" {
		where = append(where, "app_key = ?")
		args = append(args, filter.App)
	}
	out := app.IngressStats{
		From:       filter.From,
		Until:      filter.Until,
		Items:      []app.IngressStatsItem{},
		PolicyHits: []app.IngressPolicyHit{},
		Categories: []app.IngressCategoryCount{},
		ErrorCodes: []app.IngressCodeCount{},
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT agent_type, app_key, status, decision, categories_json
		FROM tool_calls WHERE `+strings.Join(where, " AND "), args...)
	if err != nil {
		return app.IngressStats{}, err
	}
	defer func() { _ = rows.Close() }()

	itemMap := map[string]*app.IngressStatsItem{}
	catMap := map[string]int64{}
	for rows.Next() {
		var agent, appKey, status, dec, catsJSON string
		if err := rows.Scan(&agent, &appKey, &status, &dec, &catsJSON); err != nil {
			return app.IngressStats{}, err
		}
		ik := agent + "\x00" + appKey
		it, ok := itemMap[ik]
		if !ok {
			it = &app.IngressStatsItem{Agent: agent, App: appKey}
			itemMap[ik] = it
		}
		it.Total++
		switch domain.Decision(dec) {
		case domain.DecisionBlock:
			it.Block++
		case domain.DecisionAllow:
			it.Allow++
		case domain.DecisionUnknown:
			it.Unknown++
		}
		if status == string(domain.AuditFailed) {
			it.Failed++
		} else if status == string(domain.AuditQueued) {
			it.Pending++
		}
		var cats []app.Category
		if json.Unmarshal([]byte(catsJSON), &cats) == nil {
			for _, c := range cats {
				if c.Code != "" {
					catMap[c.Code]++
				}
			}
		}
	}
	for _, it := range itemMap {
		out.Items = append(out.Items, *it)
	}
	for code, cnt := range catMap {
		out.Categories = append(out.Categories, app.IngressCategoryCount{Category: code, Total: cnt})
	}
	return out, nil
}

// PolicyStats aggregates per-policy hit rates and time-bucketed trends.
func (s *Store) PolicyStats(ctx context.Context, filter app.PolicyStatsFilter) (app.PolicyStats, error) {
	where := []string{"received_at >= ?", "received_at < ?"}
	args := []any{formatTime(filter.From), formatTime(filter.Until)}
	if filter.Agent != "" {
		where = append(where, "agent_type = ?")
		args = append(args, filter.Agent)
	}
	if filter.App != "" {
		where = append(where, "app_key = ?")
		args = append(args, filter.App)
	}
	names := s.policyDisplayNames(ctx)
	rows, err := s.db.QueryContext(ctx, `
		SELECT received_at, policy_key, policy_kind, list_effect, mode, status, matched, effect
		FROM policy_evaluations WHERE `+strings.Join(where, " AND "), args...)
	if err != nil {
		return app.PolicyStats{}, err
	}
	defer func() { _ = rows.Close() }()

	trendMap := map[time.Time]*app.PolicyStatsPoint{}
	policyMap := map[string]*app.PolicyStatsRow{}

	for rows.Next() {
		var (
			receivedAt, policyKey, policyKind, listEffect, mode, status, effect string
			matched                                                             sql.NullInt64
		)
		if err := rows.Scan(&receivedAt, &policyKey, &policyKind, &listEffect, &mode, &status, &matched, &effect); err != nil {
			return app.PolicyStats{}, err
		}
		if policyKey == mcptools.PolicyKey {
			continue
		}
		pr, ok := policyMap[policyKey]
		if !ok {
			dn := names[policyKey]
			if dn == "" {
				dn = policyKey
			}
			pr = &app.PolicyStatsRow{
				PolicyKey: policyKey, DisplayName: dn, PolicyKind: policyKind, ListEffect: listEffect,
			}
			policyMap[policyKey] = pr
		}
		pr.Evaluated++
		if status == string(domain.EvalFailed) {
			pr.Failed++
		}
		if matched.Valid && matched.Int64 != 0 {
			pr.Matched++
			bucketAt := truncateBucket(parseTime(receivedAt), filter.Bucket)
			pt, ok := trendMap[bucketAt]
			if !ok {
				pt = &app.PolicyStatsPoint{At: bucketAt}
				trendMap[bucketAt] = pt
			}
			if mode == string(domain.ModeShadow) {
				pr.Watch++
				pt.Watch++
			} else if effect == string(domain.EffectAllow) {
				pr.Bypass++
				pt.Bypass++
			} else {
				pr.Block++
				pt.Block++
			}
		}
	}

	out := app.PolicyStats{
		From:     filter.From,
		Until:    filter.Until,
		Bucket:   filter.Bucket,
		Trend:    make([]app.PolicyStatsPoint, 0, len(trendMap)),
		Policies: make([]app.PolicyStatsRow, 0, len(policyMap)),
	}
	for _, pt := range trendMap {
		out.Trend = append(out.Trend, *pt)
	}
	sort.Slice(out.Trend, func(i, j int) bool { return out.Trend[i].At.Before(out.Trend[j].At) })
	for _, pr := range policyMap {
		if pr.Evaluated > 0 {
			pr.HitRate = float64(pr.Matched) / float64(pr.Evaluated)
		}
		out.Policies = append(out.Policies, *pr)
	}
	sort.Slice(out.Policies, func(i, j int) bool { return out.Policies[i].Evaluated > out.Policies[j].Evaluated })
	return out, nil
}

func truncateBucket(t time.Time, bucket string) time.Time {
	t = t.UTC()
	if bucket == "day" {
		return time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, time.UTC)
	}
	return t.Truncate(time.Hour)
}
