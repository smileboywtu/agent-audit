package sqlite

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/smileboywtu/agent-audit/internal/v2/app"
	"github.com/smileboywtu/agent-audit/internal/v2/domain"
)

func canonicalArgsSHA256(argsJSON []byte) string {
	canon, err := domain.CanonicalBytes(argsJSON)
	if err != nil {
		canon = argsJSON
	}
	sum := sha256.Sum256(canon)
	return hex.EncodeToString(sum[:])
}

// CreateAllowGrant creates a temporary allow grant for the (tool, canonical args)
// of a stored trace. Supports full trace_id or a unique prefix (>= 8 chars).
func (s *Store) CreateAllowGrant(ctx context.Context, traceIDOrPrefix string, ttl time.Duration, uses int) (app.AllowGrant, error) {
	prefix := strings.TrimSpace(traceIDOrPrefix)
	if len(prefix) < 8 {
		return app.AllowGrant{}, domain.ErrInvalidRequestError
	}

	rows, err := s.db.QueryContext(ctx, `
		SELECT trace_id, tool, arguments_json
		FROM tool_calls
		WHERE trace_id LIKE ?
		LIMIT 2`, prefix+"%")
	if err != nil {
		return app.AllowGrant{}, err
	}
	type match struct {
		traceID  string
		tool     string
		argsJSON string
	}
	var matches []match
	for rows.Next() {
		var m match
		if err := rows.Scan(&m.traceID, &m.tool, &m.argsJSON); err != nil {
			_ = rows.Close()
			return app.AllowGrant{}, err
		}
		matches = append(matches, m)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return app.AllowGrant{}, err
	}
	_ = rows.Close()

	if len(matches) == 0 {
		return app.AllowGrant{}, app.ErrTraceNotFound
	}
	if len(matches) > 1 {
		return app.AllowGrant{}, app.ErrTraceAmbiguous
	}

	m := matches[0]
	now := time.Now().UTC()
	grant := app.AllowGrant{
		ID:            uuid.NewString(),
		SourceTraceID: m.traceID,
		Tool:          m.tool,
		ArgsSHA256:    canonicalArgsSHA256([]byte(m.argsJSON)),
		RemainingUses: uses,
		ExpiresAt:     now.Add(ttl),
		CreatedAt:     now,
	}
	_, err = s.db.ExecContext(ctx, `
		INSERT INTO allow_grants (id, source_trace_id, tool, args_sha256, remaining_uses, expires_at, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)`,
		grant.ID, grant.SourceTraceID, grant.Tool, grant.ArgsSHA256,
		grant.RemainingUses, formatTime(grant.ExpiresAt), formatTime(grant.CreatedAt))
	if err != nil {
		return app.AllowGrant{}, err
	}
	return grant, nil
}

// ConsumeAllowGrant atomically decrements and returns a matching active grant.
func (s *Store) ConsumeAllowGrant(ctx context.Context, tool string, argsJSON []byte) (app.AllowGrant, bool, error) {
	sha := canonicalArgsSHA256(argsJSON)
	nowStr := formatTime(time.Now())

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return app.AllowGrant{}, false, err
	}
	defer func() { _ = tx.Rollback() }()

	var (
		grant              app.AllowGrant
		expiresAt, created string
	)
	err = tx.QueryRowContext(ctx, `
		SELECT id, source_trace_id, tool, args_sha256, remaining_uses, expires_at, created_at
		FROM allow_grants
		WHERE tool = ? AND args_sha256 = ? AND remaining_uses > 0 AND expires_at > ?
		ORDER BY created_at ASC
		LIMIT 1`, tool, sha, nowStr).Scan(
		&grant.ID, &grant.SourceTraceID, &grant.Tool, &grant.ArgsSHA256,
		&grant.RemainingUses, &expiresAt, &created)
	if err == sql.ErrNoRows {
		return app.AllowGrant{}, false, nil
	}
	if err != nil {
		return app.AllowGrant{}, false, err
	}
	grant.RemainingUses--
	grant.ExpiresAt = parseTime(expiresAt)
	grant.CreatedAt = parseTime(created)

	if grant.RemainingUses <= 0 {
		_, err = tx.ExecContext(ctx, `DELETE FROM allow_grants WHERE id = ?`, grant.ID)
	} else {
		_, err = tx.ExecContext(ctx, `UPDATE allow_grants SET remaining_uses = ? WHERE id = ?`, grant.RemainingUses, grant.ID)
	}
	if err != nil {
		return app.AllowGrant{}, false, err
	}
	if err := tx.Commit(); err != nil {
		return app.AllowGrant{}, false, err
	}
	return grant, true, nil
}
