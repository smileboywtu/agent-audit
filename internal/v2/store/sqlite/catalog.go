package sqlite

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"time"

	"github.com/smileboywtu/agent-audit/internal/v2/app"
	"github.com/smileboywtu/agent-audit/internal/v2/catalog"
	"github.com/smileboywtu/agent-audit/internal/v2/domain"
)

// SetSensitiveEnabled controls whether sensitive-content defaults to enforce
// for new ingresses. When disabled (no --sensitive-url configured), new
// ingresses default sensitive-content to off and existing bindings are synced
// to off so the UI never displays an unconfigured detector as active.
// When enabled, any existing untouched default bindings (revision = 1, mode = 'off')
// are automatically promoted to enforce so users do not have to manually toggle
// them after adding --sensitive-url / --sensitive-api-key. Bindings explicitly
// edited by the user (revision > 1) are preserved.
func (s *Store) SetSensitiveEnabled(ctx context.Context, enabled bool) error {
	s.sensitiveEnabled = enabled
	now := formatTime(time.Now())
	if !enabled {
		_, err := s.db.ExecContext(ctx, `
			UPDATE ingress_bindings SET mode = 'off', updated_at = ?
			WHERE policy_key = 'sensitive-content' AND mode != 'off'`, now)
		return err
	}
	_, err := s.db.ExecContext(ctx, `
		UPDATE ingress_bindings SET mode = 'enforce', updated_at = ?
		WHERE policy_key = 'sensitive-content' AND mode = 'off' AND revision = 1`, now)
	return err
}

// EnsureIngress registers an ingress point with default policy bindings if not yet present.
func (s *Store) EnsureIngress(ctx context.Context, agentType, appKey string) error {
	now := formatTime(time.Now())
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	_, err = tx.ExecContext(ctx, `
		INSERT OR IGNORE INTO ingress_points (agent_type, app_key, status, revision, updated_at)
		VALUES (?, ?, 'active', 1, ?)`, agentType, appKey, now)
	if err != nil {
		return err
	}
	for _, b := range catalog.DefaultBindings(agentType, appKey) {
		mode := b.Mode
		if !s.sensitiveEnabled && b.PolicyKey == "sensitive-content" {
			mode = domain.ModeOff
		}
		_, err = tx.ExecContext(ctx, `
			INSERT OR IGNORE INTO ingress_bindings (agent_type, app_key, policy_key, mode, revision, updated_at)
			VALUES (?, ?, ?, ?, ?, ?)`,
			b.AgentType, b.AppKey, b.PolicyKey, string(mode), b.Revision, now)
		if err != nil {
			return err
		}
	}
	return tx.Commit()
}

// Bindings returns the current policy bindings for an ingress point.
func (s *Store) Bindings(ctx context.Context, agentType, appKey string) ([]catalog.Binding, error) {
	if err := s.EnsureIngress(ctx, agentType, appKey); err != nil {
		return nil, err
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT agent_type, app_key, policy_key, mode, revision
		FROM ingress_bindings
		WHERE agent_type = ? AND app_key = ?
		ORDER BY policy_key`, agentType, appKey)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	var out []catalog.Binding
	for rows.Next() {
		var b catalog.Binding
		if err := rows.Scan(&b.AgentType, &b.AppKey, &b.PolicyKey, &b.Mode, &b.Revision); err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, rows.Err()
}

// SetBinding updates an ingress policy binding mode with optimistic revision locking.
func (s *Store) SetBinding(ctx context.Context, agentType, appKey, policyKey string, mode domain.PolicyMode, expectedRevision int64, _ string) (catalog.BindingChange, error) {
	if err := catalog.ValidateBinding(policyKey, mode); err != nil {
		return catalog.BindingChange{}, err
	}
	if err := s.EnsureIngress(ctx, agentType, appKey); err != nil {
		return catalog.BindingChange{}, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return catalog.BindingChange{}, err
	}
	defer func() { _ = tx.Rollback() }()

	var curMode domain.PolicyMode
	var curRev int64
	err = tx.QueryRowContext(ctx, `
		SELECT mode, revision FROM ingress_bindings
		WHERE agent_type = ? AND app_key = ? AND policy_key = ?`,
		agentType, appKey, policyKey).Scan(&curMode, &curRev)
	if err == sql.ErrNoRows {
		return catalog.BindingChange{}, fmt.Errorf("%w: binding", domain.ErrInvalidRequestError)
	}
	if err != nil {
		return catalog.BindingChange{}, err
	}
	if curRev != expectedRevision {
		return catalog.BindingChange{}, domain.ErrorCodeError{Code: domain.ErrRevisionConflict}
	}
	if curMode == mode {
		return catalog.BindingChange{
			Binding: catalog.Binding{
				AgentType: agentType, AppKey: appKey, PolicyKey: policyKey, Mode: curMode, Revision: curRev,
			},
			OldMode: curMode, OldRev: curRev, Recorded: false,
		}, nil
	}
	nextRev := curRev + 1
	_, err = tx.ExecContext(ctx, `
		UPDATE ingress_bindings SET mode = ?, revision = ?, updated_at = ?
		WHERE agent_type = ? AND app_key = ? AND policy_key = ?`,
		string(mode), nextRev, formatTime(time.Now()), agentType, appKey, policyKey)
	if err != nil {
		return catalog.BindingChange{}, err
	}
	if err := tx.Commit(); err != nil {
		return catalog.BindingChange{}, err
	}
	return catalog.BindingChange{
		Binding: catalog.Binding{
			AgentType: agentType, AppKey: appKey, PolicyKey: policyKey, Mode: mode, Revision: nextRev,
		},
		OldMode: curMode, OldRev: curRev, Recorded: true,
	}, nil
}

// SetIngressStatus updates an ingress point's active/disabled status with optimistic locking.
func (s *Store) SetIngressStatus(ctx context.Context, agentType, appKey string, status domain.IngressStatus, expectedRevision int64, _ string) (catalog.IngressChange, error) {
	if !status.Valid() {
		return catalog.IngressChange{}, fmt.Errorf("%w: ingress status", domain.ErrInvalidRequestError)
	}
	if err := s.EnsureIngress(ctx, agentType, appKey); err != nil {
		return catalog.IngressChange{}, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return catalog.IngressChange{}, err
	}
	defer func() { _ = tx.Rollback() }()

	var curStatus domain.IngressStatus
	var curRev int64
	err = tx.QueryRowContext(ctx, `
		SELECT status, revision FROM ingress_points WHERE agent_type = ? AND app_key = ?`,
		agentType, appKey).Scan(&curStatus, &curRev)
	if err != nil {
		return catalog.IngressChange{}, err
	}
	if curRev != expectedRevision {
		return catalog.IngressChange{}, domain.ErrorCodeError{Code: domain.ErrRevisionConflict}
	}
	if curStatus == status {
		return catalog.IngressChange{
			AgentType: agentType, AppKey: appKey, Status: curStatus, OldStatus: curStatus, Revision: curRev, Recorded: false,
		}, nil
	}
	nextRev := curRev + 1
	_, err = tx.ExecContext(ctx, `
		UPDATE ingress_points SET status = ?, revision = ?, updated_at = ?
		WHERE agent_type = ? AND app_key = ?`,
		string(status), nextRev, formatTime(time.Now()), agentType, appKey)
	if err != nil {
		return catalog.IngressChange{}, err
	}
	if err := tx.Commit(); err != nil {
		return catalog.IngressChange{}, err
	}
	return catalog.IngressChange{
		AgentType: agentType, AppKey: appKey, Status: status, OldStatus: curStatus, Revision: nextRev, Recorded: true,
	}, nil
}

// ListIngress returns all discovered ingress points and their policy bindings.
func (s *Store) ListIngress(ctx context.Context) ([]catalog.Ingress, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT agent_type, app_key, status, revision
		FROM ingress_points
		ORDER BY agent_type, app_key`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	out := make([]catalog.Ingress, 0)
	for rows.Next() {
		var ing catalog.Ingress
		if err := rows.Scan(&ing.AgentType, &ing.AppKey, &ing.Status, &ing.Revision); err != nil {
			return nil, err
		}
		out = append(out, ing)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	// Close rows before querying bindings on the single-connection SQLite pool.
	_ = rows.Close()
	for i := range out {
		bindings, err := s.Bindings(ctx, out[i].AgentType, out[i].AppKey)
		if err != nil {
			return nil, err
		}
		out[i].Bindings = bindings
	}
	return out, nil
}

// LoadSettings reads persisted auth tokens, admin password hash, and sampling settings.
func (s *Store) LoadSettings(ctx context.Context) (app.SettingsSnapshot, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT key, value_json, updated_at FROM system_settings`)
	if err != nil {
		return app.SettingsSnapshot{}, err
	}
	defer func() { _ = rows.Close() }()

	snap := app.SettingsSnapshot{Sampling: app.DefaultReviewSampling()}
	for rows.Next() {
		var key, valJSON, updatedAt string
		if err := rows.Scan(&key, &valJSON, &updatedAt); err != nil {
			return app.SettingsSnapshot{}, err
		}
		ts := parseTime(updatedAt)
		switch key {
		case app.SettingAdminPassword:
			var v struct {
				Hash string `json:"hash"`
			}
			if json.Unmarshal([]byte(valJSON), &v) == nil {
				snap.PasswordHash = v.Hash
			}
		case app.SettingHTTPToken:
			var v struct {
				Token string `json:"token"`
			}
			if json.Unmarshal([]byte(valJSON), &v) == nil {
				snap.HTTPToken = v.Token
				snap.HTTPTokenUpdatedAt = ts
			}
		case app.SettingMCPToken:
			var v struct {
				Token string `json:"token"`
			}
			if json.Unmarshal([]byte(valJSON), &v) == nil {
				snap.MCPToken = v.Token
				snap.MCPTokenUpdatedAt = ts
			}
		case app.SettingReviewSampling:
			var v app.ReviewSampling
			if json.Unmarshal([]byte(valJSON), &v) == nil && v.Valid() {
				snap.Sampling = v
			}
		}
	}
	return snap, rows.Err()
}

// PutSetting upserts a JSON-encoded setting value.
func (s *Store) PutSetting(ctx context.Context, key string, value any, _, _ string) error {
	raw, err := json.Marshal(value)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, `
		INSERT INTO system_settings (key, value_json, updated_at)
		VALUES (?, ?, ?)
		ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json, updated_at = excluded.updated_at`,
		key, string(raw), formatTime(time.Now()))
	return err
}
