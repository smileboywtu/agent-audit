package sqlite

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/smileboywtu/agent-audit/internal/v2/domain"
)

func entriesSHA256(entries []domain.ListEntry) (string, string, error) {
	raw, err := json.Marshal(entries)
	if err != nil {
		return "", "", err
	}
	sum := sha256.Sum256(raw)
	return string(raw), hex.EncodeToString(sum[:]), nil
}

func (s *Store) ensureIdentityTx(ctx context.Context, tx *sql.Tx, key, displayName, kind string, owner domain.ListOwner) error {
	var existing string
	err := tx.QueryRowContext(ctx, `SELECT policy_key FROM managed_policy_identities WHERE policy_key = ?`, key).Scan(&existing)
	if err == nil {
		return domain.ErrorCodeError{Code: domain.ErrPolicyKeyConflict}
	}
	if err != sql.ErrNoRows {
		return err
	}
	if owner == domain.OwnerUser {
		err = tx.QueryRowContext(ctx,
			`SELECT policy_key FROM managed_policy_identities WHERE owner_type = ? AND display_name = ? AND policy_key != ?`,
			string(domain.OwnerUser), displayName, key).Scan(&existing)
		if err == nil {
			return domain.ErrorCodeError{Code: domain.ErrPolicyNameConflict}
		}
		if err != sql.ErrNoRows {
			return err
		}
	}
	_, err = tx.ExecContext(ctx,
		`INSERT INTO managed_policy_identities (policy_key, display_name, kind, owner_type) VALUES (?, ?, ?, ?)`,
		key, displayName, kind, string(owner))
	return err
}

func (s *Store) renameIdentityTx(ctx context.Context, tx *sql.Tx, key, displayName string) error {
	var owner string
	err := tx.QueryRowContext(ctx, `SELECT owner_type FROM managed_policy_identities WHERE policy_key = ?`, key).Scan(&owner)
	if err == sql.ErrNoRows {
		return domain.ErrorCodeError{Code: domain.ErrPolicyNotFound}
	}
	if err != nil {
		return err
	}
	if owner == string(domain.OwnerUser) {
		var conflict string
		err = tx.QueryRowContext(ctx,
			`SELECT policy_key FROM managed_policy_identities WHERE owner_type = ? AND display_name = ? AND policy_key != ?`,
			string(domain.OwnerUser), displayName, key).Scan(&conflict)
		if err == nil {
			return domain.ErrorCodeError{Code: domain.ErrPolicyNameConflict}
		}
		if err != sql.ErrNoRows {
			return err
		}
	}
	_, err = tx.ExecContext(ctx, `UPDATE managed_policy_identities SET display_name = ? WHERE policy_key = ?`, displayName, key)
	return err
}

// --- List Policy Store & Admin ---

func (s *Store) CreateListPolicy(ctx context.Context, policy domain.ListPolicy, entries []domain.ListEntry, actor string) (domain.ListPolicy, error) {
	if policy.Owner == "" {
		policy.Owner = domain.OwnerUser
	}
	if policy.Status == "" {
		policy.Status = domain.ListActive
	}
	policy.Editable = policy.Owner == domain.OwnerUser
	if err := policy.Validate(); err != nil {
		return domain.ListPolicy{}, err
	}
	if err := domain.ValidateListEntries(policy.Target, entries); err != nil {
		return domain.ListPolicy{}, err
	}
	if entries == nil {
		entries = []domain.ListEntry{}
	}
	entriesJSON, sha, err := entriesSHA256(entries)
	if err != nil {
		return domain.ListPolicy{}, err
	}
	cfgJSON := marshalJSONOr(policy.Config, "{}")
	now := time.Now().UTC()
	nowStr := formatTime(now)

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return domain.ListPolicy{}, err
	}
	defer func() { _ = tx.Rollback() }()

	if err := s.ensureIdentityTx(ctx, tx, policy.Key, strings.TrimSpace(policy.DisplayName), "list", policy.Owner); err != nil {
		return domain.ListPolicy{}, err
	}
	policy.Revision = 1
	policy.CurrentVersion = 1
	policy.EntryCount = len(entries)
	policy.CreatedAt = now
	policy.UpdatedAt = now

	_, err = tx.ExecContext(ctx, `
		INSERT INTO list_policies (
			policy_key, display_name, description, owner_type, effect, target_type,
			config_json, editable, status, revision, current_version, entry_count, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1, 1, ?, ?, ?)`,
		policy.Key, strings.TrimSpace(policy.DisplayName), policy.Description, string(policy.Owner),
		string(policy.Effect), string(policy.Target), cfgJSON, boolToInt(policy.Editable),
		string(policy.Status), len(entries), nowStr, nowStr)
	if err != nil {
		return domain.ListPolicy{}, err
	}
	_, err = tx.ExecContext(ctx, `
		INSERT INTO list_policy_versions (policy_key, version, entries_json, sha256, created_by, published_at)
		VALUES (?, 1, ?, ?, ?, ?)`,
		policy.Key, entriesJSON, sha, actor, nowStr)
	if err != nil {
		return domain.ListPolicy{}, err
	}
	if err := tx.Commit(); err != nil {
		return domain.ListPolicy{}, err
	}
	return policy, nil
}

func (s *Store) UpdateListPolicy(ctx context.Context, policyKey, displayName, description string, entries []domain.ListEntry, expectedRevision int64, actor string) (domain.ListPolicy, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return domain.ListPolicy{}, err
	}
	defer func() { _ = tx.Rollback() }()

	cur, err := scanListPolicy(tx.QueryRowContext(ctx, `
		SELECT policy_key, display_name, description, owner_type, effect, target_type,
		       config_json, editable, status, revision, current_version, entry_count, created_at, updated_at
		FROM list_policies WHERE policy_key = ?`, policyKey))
	if err == sql.ErrNoRows {
		return domain.ListPolicy{}, domain.ErrorCodeError{Code: domain.ErrPolicyNotFound}
	}
	if err != nil {
		return domain.ListPolicy{}, err
	}
	if !cur.Editable {
		return domain.ListPolicy{}, domain.ErrorCodeError{Code: domain.ErrPolicyNotEditable}
	}
	if cur.Revision != expectedRevision {
		return domain.ListPolicy{}, domain.ErrorCodeError{Code: domain.ErrRevisionConflict}
	}
	if err := domain.ValidateListEntries(cur.Target, entries); err != nil {
		return domain.ListPolicy{}, err
	}
	if entries == nil {
		entries = []domain.ListEntry{}
	}
	entriesJSON, sha, err := entriesSHA256(entries)
	if err != nil {
		return domain.ListPolicy{}, err
	}
	trimmedName := strings.TrimSpace(displayName)
	if trimmedName == "" {
		trimmedName = cur.DisplayName
	}
	if err := s.renameIdentityTx(ctx, tx, policyKey, trimmedName); err != nil {
		return domain.ListPolicy{}, err
	}
	now := time.Now().UTC()
	nowStr := formatTime(now)
	cur.DisplayName = trimmedName
	cur.Description = description
	cur.Revision++
	cur.CurrentVersion++
	cur.EntryCount = len(entries)
	cur.UpdatedAt = now

	_, err = tx.ExecContext(ctx, `
		UPDATE list_policies
		SET display_name = ?, description = ?, revision = ?, current_version = ?, entry_count = ?, updated_at = ?
		WHERE policy_key = ?`,
		cur.DisplayName, cur.Description, cur.Revision, cur.CurrentVersion, cur.EntryCount, nowStr, policyKey)
	if err != nil {
		return domain.ListPolicy{}, err
	}
	_, err = tx.ExecContext(ctx, `
		INSERT INTO list_policy_versions (policy_key, version, entries_json, sha256, created_by, published_at)
		VALUES (?, ?, ?, ?, ?, ?)`,
		policyKey, cur.CurrentVersion, entriesJSON, sha, actor, nowStr)
	if err != nil {
		return domain.ListPolicy{}, err
	}
	if err := tx.Commit(); err != nil {
		return domain.ListPolicy{}, err
	}
	return cur, nil
}

func (s *Store) SetListPolicyStatus(ctx context.Context, policyKey string, status domain.ListStatus, expectedRevision int64, _ string) (domain.ListPolicy, error) {
	if !status.Valid() {
		return domain.ListPolicy{}, domain.ErrInvalidRequestError
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return domain.ListPolicy{}, err
	}
	defer func() { _ = tx.Rollback() }()

	cur, err := scanListPolicy(tx.QueryRowContext(ctx, `
		SELECT policy_key, display_name, description, owner_type, effect, target_type,
		       config_json, editable, status, revision, current_version, entry_count, created_at, updated_at
		FROM list_policies WHERE policy_key = ?`, policyKey))
	if err == sql.ErrNoRows {
		return domain.ListPolicy{}, domain.ErrorCodeError{Code: domain.ErrPolicyNotFound}
	}
	if err != nil {
		return domain.ListPolicy{}, err
	}
	if cur.Owner == domain.OwnerSystem {
		return domain.ListPolicy{}, domain.ErrorCodeError{Code: domain.ErrSystemPolicyProtected}
	}
	if cur.Revision != expectedRevision {
		return domain.ListPolicy{}, domain.ErrorCodeError{Code: domain.ErrRevisionConflict}
	}
	now := time.Now().UTC()
	cur.Status = status
	cur.Revision++
	cur.UpdatedAt = now
	_, err = tx.ExecContext(ctx, `UPDATE list_policies SET status = ?, revision = ?, updated_at = ? WHERE policy_key = ?`,
		string(status), cur.Revision, formatTime(now), policyKey)
	if err != nil {
		return domain.ListPolicy{}, err
	}
	if err := tx.Commit(); err != nil {
		return domain.ListPolicy{}, err
	}
	return cur, nil
}

func (s *Store) DeleteListPolicy(ctx context.Context, policyKey string, _ string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	var owner string
	err = tx.QueryRowContext(ctx, `SELECT owner_type FROM list_policies WHERE policy_key = ?`, policyKey).Scan(&owner)
	if err == sql.ErrNoRows {
		return domain.ErrorCodeError{Code: domain.ErrPolicyNotFound}
	}
	if err != nil {
		return err
	}
	if owner == string(domain.OwnerSystem) {
		return domain.ErrorCodeError{Code: domain.ErrSystemPolicyProtected}
	}
	var refs int64
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM policy_evaluations WHERE policy_key = ?`, policyKey).Scan(&refs); err != nil {
		return err
	}
	if refs > 0 {
		return domain.ErrorCodeError{Code: domain.ErrPolicyInUse}
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM list_policies WHERE policy_key = ?`, policyKey); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM managed_policy_identities WHERE policy_key = ?`, policyKey); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) ListPolicies(ctx context.Context, includeArchived bool) ([]domain.ListPolicyView, error) {
	query := `
		SELECT policy_key, display_name, description, owner_type, effect, target_type,
		       config_json, editable, status, revision, current_version, entry_count, created_at, updated_at
		FROM list_policies`
	if !includeArchived {
		query += ` WHERE status = 'active'`
	}
	query += ` ORDER BY created_at DESC, policy_key ASC`
	rows, err := s.db.QueryContext(ctx, query)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	var policies []domain.ListPolicy
	for rows.Next() {
		p, err := scanListPolicy(rows)
		if err != nil {
			return nil, err
		}
		policies = append(policies, p)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	_ = rows.Close()

	out := make([]domain.ListPolicyView, 0, len(policies))
	for _, p := range policies {
		view := domain.ListPolicyView{Policy: p}
		var mode string
		if err := s.db.QueryRowContext(ctx, `
			SELECT mode FROM list_policy_bindings WHERE policy_key = ? AND scope_type = 'global'`, p.Key).Scan(&mode); err == nil {
			m := domain.PolicyMode(mode)
			view.GlobalMode = &m
		}
		_ = s.db.QueryRowContext(ctx, `
			SELECT COUNT(*) FROM list_policy_bindings WHERE policy_key = ? AND scope_type = 'ingress_point'`, p.Key).Scan(&view.IngressOverrides)
		out = append(out, view)
	}
	return out, nil
}

func (s *Store) GetListPolicy(ctx context.Context, policyKey string) (domain.ListPolicy, []domain.ListEntry, error) {
	p, v, err := s.ListSnapshot(ctx, policyKey, 0)
	if err != nil {
		return domain.ListPolicy{}, nil, err
	}
	return p, v.Entries, nil
}

func (s *Store) ListPolicyVersions(ctx context.Context, policyKey string) ([]domain.ListVersion, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT policy_key, version, entries_json, sha256, created_by, published_at
		FROM list_policy_versions WHERE policy_key = ? ORDER BY version DESC`, policyKey)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	var out []domain.ListVersion
	for rows.Next() {
		var v domain.ListVersion
		var entriesJSON, pubAt string
		if err := rows.Scan(&v.PolicyKey, &v.Version, &entriesJSON, &v.SHA256, &v.CreatedBy, &pubAt); err != nil {
			return nil, err
		}
		v.PublishedAt = parseTime(pubAt)
		_ = json.Unmarshal([]byte(entriesJSON), &v.Entries)
		out = append(out, v)
	}
	return out, rows.Err()
}

func (s *Store) ListSnapshot(ctx context.Context, policyKey string, version int64) (domain.ListPolicy, domain.ListVersion, error) {
	p, err := scanListPolicy(s.db.QueryRowContext(ctx, `
		SELECT policy_key, display_name, description, owner_type, effect, target_type,
		       config_json, editable, status, revision, current_version, entry_count, created_at, updated_at
		FROM list_policies WHERE policy_key = ?`, policyKey))
	if err == sql.ErrNoRows {
		return domain.ListPolicy{}, domain.ListVersion{}, domain.ErrorCodeError{Code: domain.ErrPolicyNotFound}
	}
	if err != nil {
		return domain.ListPolicy{}, domain.ListVersion{}, err
	}
	if version <= 0 {
		version = p.CurrentVersion
	}
	var v domain.ListVersion
	var entriesJSON, pubAt string
	err = s.db.QueryRowContext(ctx, `
		SELECT policy_key, version, entries_json, sha256, created_by, published_at
		FROM list_policy_versions WHERE policy_key = ? AND version = ?`, policyKey, version).Scan(
		&v.PolicyKey, &v.Version, &entriesJSON, &v.SHA256, &v.CreatedBy, &pubAt)
	if err == sql.ErrNoRows {
		return domain.ListPolicy{}, domain.ListVersion{}, domain.ErrorCodeError{Code: domain.ErrListSnapshotUnavailable}
	}
	if err != nil {
		return domain.ListPolicy{}, domain.ListVersion{}, err
	}
	v.PublishedAt = parseTime(pubAt)
	_ = json.Unmarshal([]byte(entriesJSON), &v.Entries)
	return p, v, nil
}

func (s *Store) SetListBinding(ctx context.Context, policyKey string, scope domain.ListScope, agentType, appKey string, mode domain.PolicyMode, expectedRevision int64, _ string) (domain.ListBinding, error) {
	if scope == domain.ListScopeGlobal {
		agentType, appKey = "", ""
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return domain.ListBinding{}, err
	}
	defer func() { _ = tx.Rollback() }()

	var ver int64
	if err := tx.QueryRowContext(ctx, `SELECT current_version FROM list_policies WHERE policy_key = ?`, policyKey).Scan(&ver); err == sql.ErrNoRows {
		return domain.ListBinding{}, domain.ErrorCodeError{Code: domain.ErrPolicyNotFound}
	} else if err != nil {
		return domain.ListBinding{}, err
	}

	var curRev int64
	err = tx.QueryRowContext(ctx, `
		SELECT revision FROM list_policy_bindings
		WHERE policy_key = ? AND scope_type = ? AND agent_type = ? AND app_key = ?`,
		policyKey, string(scope), agentType, appKey).Scan(&curRev)
	nowStr := formatTime(time.Now())
	if err == sql.ErrNoRows {
		if expectedRevision != 0 {
			return domain.ListBinding{}, domain.ErrorCodeError{Code: domain.ErrRevisionConflict}
		}
		curRev = 1
		_, err = tx.ExecContext(ctx, `
			INSERT INTO list_policy_bindings (policy_key, scope_type, agent_type, app_key, mode, revision, updated_at)
			VALUES (?, ?, ?, ?, ?, 1, ?)`,
			policyKey, string(scope), agentType, appKey, string(mode), nowStr)
	} else if err == nil {
		if expectedRevision != curRev {
			return domain.ListBinding{}, domain.ErrorCodeError{Code: domain.ErrRevisionConflict}
		}
		curRev++
		_, err = tx.ExecContext(ctx, `
			UPDATE list_policy_bindings SET mode = ?, revision = ?, updated_at = ?
			WHERE policy_key = ? AND scope_type = ? AND agent_type = ? AND app_key = ?`,
			string(mode), curRev, nowStr, policyKey, string(scope), agentType, appKey)
	}
	if err != nil {
		return domain.ListBinding{}, err
	}
	if err := tx.Commit(); err != nil {
		return domain.ListBinding{}, err
	}
	return domain.ListBinding{
		PolicyKey: policyKey, Version: ver, Scope: scope, AgentType: agentType, AppKey: appKey, Mode: mode, Revision: curRev,
	}, nil
}

func (s *Store) DeleteListBinding(ctx context.Context, policyKey string, scope domain.ListScope, agentType, appKey string, expectedRevision int64, _ string) error {
	if scope == domain.ListScopeGlobal {
		agentType, appKey = "", ""
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	var curRev int64
	err = tx.QueryRowContext(ctx, `
		SELECT revision FROM list_policy_bindings
		WHERE policy_key = ? AND scope_type = ? AND agent_type = ? AND app_key = ?`,
		policyKey, string(scope), agentType, appKey).Scan(&curRev)
	if err == sql.ErrNoRows {
		return domain.ErrorCodeError{Code: domain.ErrBindingNotFound}
	}
	if err != nil {
		return err
	}
	if expectedRevision != 0 && curRev != expectedRevision {
		return domain.ErrorCodeError{Code: domain.ErrRevisionConflict}
	}
	_, err = tx.ExecContext(ctx, `
		DELETE FROM list_policy_bindings
		WHERE policy_key = ? AND scope_type = ? AND agent_type = ? AND app_key = ?`,
		policyKey, string(scope), agentType, appKey)
	if err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) ListGlobalListBindings(ctx context.Context) ([]domain.ListBinding, error) {
	return s.queryListBindings(ctx, domain.ListScopeGlobal, "", "")
}

func (s *Store) ListIngressListBindings(ctx context.Context, agentType, appKey string) ([]domain.ListBinding, error) {
	return s.queryListBindings(ctx, domain.ListScopeIngress, agentType, appKey)
}

func (s *Store) queryListBindings(ctx context.Context, scope domain.ListScope, agentType, appKey string) ([]domain.ListBinding, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT b.policy_key, p.current_version, b.scope_type, b.agent_type, b.app_key, b.mode, b.revision
		FROM list_policy_bindings b
		JOIN list_policies p ON p.policy_key = b.policy_key
		WHERE b.scope_type = ? AND b.agent_type = ? AND b.app_key = ?
		ORDER BY b.policy_key`, string(scope), agentType, appKey)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	out := make([]domain.ListBinding, 0)
	for rows.Next() {
		var b domain.ListBinding
		if err := rows.Scan(&b.PolicyKey, &b.Version, &b.Scope, &b.AgentType, &b.AppKey, &b.Mode, &b.Revision); err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, rows.Err()
}

func (s *Store) EffectiveListBindings(ctx context.Context, agentType, appKey string) ([]domain.EffectiveListBinding, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT p.policy_key, p.current_version, p.effect, p.target_type, b.scope_type, b.mode
		FROM list_policy_bindings b
		JOIN list_policies p ON p.policy_key = b.policy_key
		WHERE p.status = 'active'
		  AND ((b.scope_type = 'global') OR (b.scope_type = 'ingress_point' AND b.agent_type = ? AND b.app_key = ?))`,
		agentType, appKey)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	byKey := map[string]domain.EffectiveListBinding{}
	for rows.Next() {
		var item domain.EffectiveListBinding
		if err := rows.Scan(&item.PolicyKey, &item.Version, &item.Effect, &item.Target, &item.Scope, &item.Mode); err != nil {
			return nil, err
		}
		item.Priority = domain.ListBindingPriority
		prev, exists := byKey[item.PolicyKey]
		if !exists || (prev.Scope == domain.ListScopeGlobal && item.Scope == domain.ListScopeIngress) {
			byKey[item.PolicyKey] = item
		}
	}
	out := make([]domain.EffectiveListBinding, 0, len(byKey))
	for _, item := range byKey {
		out = append(out, item)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].PolicyKey < out[j].PolicyKey })
	return out, rows.Err()
}

func (s *Store) IngressListPolicies(ctx context.Context, agentType, appKey string) ([]domain.IngressListPolicyRow, error) {
	views, err := s.ListPolicies(ctx, false)
	if err != nil {
		return nil, err
	}
	ingBindings, err := s.ListIngressListBindings(ctx, agentType, appKey)
	if err != nil {
		return nil, err
	}
	byKey := map[string]domain.ListBinding{}
	for _, b := range ingBindings {
		byKey[b.PolicyKey] = b
	}
	out := make([]domain.IngressListPolicyRow, 0, len(views))
	for _, v := range views {
		if v.Policy.Owner == domain.OwnerSystem {
			continue
		}
		row := domain.IngressListPolicyRow{
			PolicyKey:   v.Policy.Key,
			DisplayName: v.Policy.DisplayName,
			Description: v.Policy.Description,
			Effect:      v.Policy.Effect,
			Target:      v.Policy.Target,
			GlobalMode:  v.GlobalMode,
		}
		if b, ok := byKey[v.Policy.Key]; ok {
			m := b.Mode
			row.OverrideMode = &m
			row.OverrideRevision = b.Revision
		}
		out = append(out, row)
	}
	return out, nil
}

// --- Expression Policy Store & Admin ---

func (s *Store) CreateExpressionPolicy(ctx context.Context, policy domain.ExpressionPolicy, rules []domain.ExpressionRule, actor string) (domain.ExpressionPolicy, error) {
	if policy.Owner == "" {
		policy.Owner = domain.OwnerUser
	}
	if policy.Status == "" {
		policy.Status = domain.ListActive
	}
	if policy.Combiner == "" {
		policy.Combiner = domain.ExpressionCombinerAny
	}
	policy.Editable = policy.Owner == domain.OwnerUser
	if err := policy.Validate(); err != nil {
		return domain.ExpressionPolicy{}, err
	}
	if err := domain.ValidateExpressionRules(rules); err != nil {
		return domain.ExpressionPolicy{}, err
	}
	rulesJSON := marshalJSONOr(rules, "[]")
	sha := domain.ExpressionSourceSha256(policy.Combiner, rules)
	now := time.Now().UTC()
	nowStr := formatTime(now)

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return domain.ExpressionPolicy{}, err
	}
	defer func() { _ = tx.Rollback() }()

	if err := s.ensureIdentityTx(ctx, tx, policy.Key, strings.TrimSpace(policy.DisplayName), "expression", policy.Owner); err != nil {
		return domain.ExpressionPolicy{}, err
	}
	policy.Revision = 1
	policy.CurrentVersion = 1
	policy.RuleCount = len(rules)
	policy.CreatedAt = now
	policy.UpdatedAt = now

	_, err = tx.ExecContext(ctx, `
		INSERT INTO expression_policies (
			policy_key, display_name, description, owner_type, effect, editable,
			status, revision, current_version, rule_count, combiner, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, 1, 1, ?, ?, ?, ?)`,
		policy.Key, strings.TrimSpace(policy.DisplayName), policy.Description, string(policy.Owner),
		string(policy.Effect), boolToInt(policy.Editable), string(policy.Status),
		len(rules), string(policy.Combiner), nowStr, nowStr)
	if err != nil {
		return domain.ExpressionPolicy{}, err
	}
	_, err = tx.ExecContext(ctx, `
		INSERT INTO expression_policy_versions (
			id, policy_key, version, language_version, combiner, rules_json, rule_count, sha256, created_by, published_at
		) VALUES (?, ?, 1, ?, ?, ?, ?, ?, ?, ?)`,
		uuid.NewString(), policy.Key, domain.ExpressionLanguageVersion, string(policy.Combiner),
		rulesJSON, len(rules), sha, actor, nowStr)
	if err != nil {
		return domain.ExpressionPolicy{}, err
	}
	if err := tx.Commit(); err != nil {
		return domain.ExpressionPolicy{}, err
	}
	return policy, nil
}

func (s *Store) UpdateExpressionPolicy(ctx context.Context, policyKey, displayName, description string, combiner domain.ExpressionCombiner, rules []domain.ExpressionRule, expectedRevision int64, actor string) (domain.ExpressionPolicy, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return domain.ExpressionPolicy{}, err
	}
	defer func() { _ = tx.Rollback() }()

	cur, err := scanExpressionPolicy(tx.QueryRowContext(ctx, `
		SELECT policy_key, display_name, description, owner_type, effect, editable,
		       status, revision, current_version, rule_count, combiner, created_at, updated_at
		FROM expression_policies WHERE policy_key = ?`, policyKey))
	if err == sql.ErrNoRows {
		return domain.ExpressionPolicy{}, domain.ErrorCodeError{Code: domain.ErrPolicyNotFound}
	}
	if err != nil {
		return domain.ExpressionPolicy{}, err
	}
	if !cur.Editable {
		return domain.ExpressionPolicy{}, domain.ErrorCodeError{Code: domain.ErrPolicyNotEditable}
	}
	if cur.Revision != expectedRevision {
		return domain.ExpressionPolicy{}, domain.ErrorCodeError{Code: domain.ErrRevisionConflict}
	}
	if combiner == "" {
		combiner = cur.Combiner
	}
	if !combiner.Valid() {
		return domain.ExpressionPolicy{}, domain.ErrInvalidRequestError
	}
	if err := domain.ValidateExpressionRules(rules); err != nil {
		return domain.ExpressionPolicy{}, err
	}
	trimmedName := strings.TrimSpace(displayName)
	if trimmedName == "" {
		trimmedName = cur.DisplayName
	}
	if err := s.renameIdentityTx(ctx, tx, policyKey, trimmedName); err != nil {
		return domain.ExpressionPolicy{}, err
	}
	now := time.Now().UTC()
	nowStr := formatTime(now)
	cur.DisplayName = trimmedName
	cur.Description = description
	cur.Combiner = combiner
	cur.Revision++
	cur.CurrentVersion++
	cur.RuleCount = len(rules)
	cur.UpdatedAt = now

	_, err = tx.ExecContext(ctx, `
		UPDATE expression_policies
		SET display_name = ?, description = ?, combiner = ?, revision = ?, current_version = ?, rule_count = ?, updated_at = ?
		WHERE policy_key = ?`,
		cur.DisplayName, cur.Description, string(cur.Combiner), cur.Revision, cur.CurrentVersion, cur.RuleCount, nowStr, policyKey)
	if err != nil {
		return domain.ExpressionPolicy{}, err
	}
	_, err = tx.ExecContext(ctx, `
		INSERT INTO expression_policy_versions (
			id, policy_key, version, language_version, combiner, rules_json, rule_count, sha256, created_by, published_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		uuid.NewString(), policyKey, cur.CurrentVersion, domain.ExpressionLanguageVersion,
		string(combiner), marshalJSONOr(rules, "[]"), len(rules),
		domain.ExpressionSourceSha256(combiner, rules), actor, nowStr)
	if err != nil {
		return domain.ExpressionPolicy{}, err
	}
	if err := tx.Commit(); err != nil {
		return domain.ExpressionPolicy{}, err
	}
	return cur, nil
}

func (s *Store) SetExpressionPolicyStatus(ctx context.Context, policyKey string, status domain.ListStatus, expectedRevision int64, _ string) (domain.ExpressionPolicy, error) {
	if !status.Valid() {
		return domain.ExpressionPolicy{}, domain.ErrInvalidRequestError
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return domain.ExpressionPolicy{}, err
	}
	defer func() { _ = tx.Rollback() }()

	cur, err := scanExpressionPolicy(tx.QueryRowContext(ctx, `
		SELECT policy_key, display_name, description, owner_type, effect, editable,
		       status, revision, current_version, rule_count, combiner, created_at, updated_at
		FROM expression_policies WHERE policy_key = ?`, policyKey))
	if err == sql.ErrNoRows {
		return domain.ExpressionPolicy{}, domain.ErrorCodeError{Code: domain.ErrPolicyNotFound}
	}
	if err != nil {
		return domain.ExpressionPolicy{}, err
	}
	if cur.Owner == domain.OwnerSystem {
		return domain.ExpressionPolicy{}, domain.ErrorCodeError{Code: domain.ErrSystemPolicyProtected}
	}
	if cur.Revision != expectedRevision {
		return domain.ExpressionPolicy{}, domain.ErrorCodeError{Code: domain.ErrRevisionConflict}
	}
	now := time.Now().UTC()
	cur.Status = status
	cur.Revision++
	cur.UpdatedAt = now
	_, err = tx.ExecContext(ctx, `UPDATE expression_policies SET status = ?, revision = ?, updated_at = ? WHERE policy_key = ?`,
		string(status), cur.Revision, formatTime(now), policyKey)
	if err != nil {
		return domain.ExpressionPolicy{}, err
	}
	if err := tx.Commit(); err != nil {
		return domain.ExpressionPolicy{}, err
	}
	return cur, nil
}

func (s *Store) DeleteExpressionPolicy(ctx context.Context, policyKey string, _ string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	var owner string
	err = tx.QueryRowContext(ctx, `SELECT owner_type FROM expression_policies WHERE policy_key = ?`, policyKey).Scan(&owner)
	if err == sql.ErrNoRows {
		return domain.ErrorCodeError{Code: domain.ErrPolicyNotFound}
	}
	if err != nil {
		return err
	}
	if owner == string(domain.OwnerSystem) {
		return domain.ErrorCodeError{Code: domain.ErrSystemPolicyProtected}
	}
	var refs int64
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM policy_evaluations WHERE policy_key = ?`, policyKey).Scan(&refs); err != nil {
		return err
	}
	if refs > 0 {
		return domain.ErrorCodeError{Code: domain.ErrPolicyInUse}
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM expression_policies WHERE policy_key = ?`, policyKey); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM managed_policy_identities WHERE policy_key = ?`, policyKey); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) ListExpressionPolicies(ctx context.Context, includeArchived bool) ([]domain.ExpressionPolicyView, error) {
	query := `
		SELECT policy_key, display_name, description, owner_type, effect, editable,
		       status, revision, current_version, rule_count, combiner, created_at, updated_at
		FROM expression_policies`
	if !includeArchived {
		query += ` WHERE status = 'active'`
	}
	query += ` ORDER BY created_at DESC, policy_key ASC`
	rows, err := s.db.QueryContext(ctx, query)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	var policies []domain.ExpressionPolicy
	for rows.Next() {
		p, err := scanExpressionPolicy(rows)
		if err != nil {
			return nil, err
		}
		policies = append(policies, p)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	_ = rows.Close()
	out := make([]domain.ExpressionPolicyView, 0, len(policies))
	for _, p := range policies {
		view := domain.ExpressionPolicyView{Policy: p}
		var mode string
		if err := s.db.QueryRowContext(ctx, `
			SELECT mode FROM expression_policy_bindings WHERE policy_key = ? AND scope_type = 'global'`, p.Key).Scan(&mode); err == nil {
			m := domain.PolicyMode(mode)
			view.GlobalMode = &m
		}
		_ = s.db.QueryRowContext(ctx, `
			SELECT COUNT(*) FROM expression_policy_bindings WHERE policy_key = ? AND scope_type = 'ingress_point'`, p.Key).Scan(&view.IngressOverrides)
		out = append(out, view)
	}
	return out, nil
}

func (s *Store) GetExpressionPolicy(ctx context.Context, policyKey string) (domain.ExpressionPolicy, []domain.ExpressionRule, error) {
	p, v, err := s.ExpressionSnapshot(ctx, policyKey, 0)
	if err != nil {
		return domain.ExpressionPolicy{}, nil, err
	}
	return p, v.Rules, nil
}

func (s *Store) ExpressionPolicyVersions(ctx context.Context, policyKey string) ([]domain.ExpressionVersion, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, policy_key, version, language_version, combiner, rules_json, rule_count, sha256, created_by, published_at
		FROM expression_policy_versions WHERE policy_key = ? ORDER BY version DESC`, policyKey)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	var out []domain.ExpressionVersion
	for rows.Next() {
		var v domain.ExpressionVersion
		var rulesJSON, pubAt string
		if err := rows.Scan(&v.ID, &v.PolicyKey, &v.Version, &v.LanguageVersion, &v.Combiner, &rulesJSON, &v.RuleCount, &v.SHA256, &v.CreatedBy, &pubAt); err != nil {
			return nil, err
		}
		v.PublishedAt = parseTime(pubAt)
		_ = json.Unmarshal([]byte(rulesJSON), &v.Rules)
		out = append(out, v)
	}
	return out, rows.Err()
}

func (s *Store) ExpressionVersionDetail(ctx context.Context, policyKey string, version int64) (domain.ExpressionVersion, error) {
	_, v, err := s.ExpressionSnapshot(ctx, policyKey, version)
	return v, err
}

func (s *Store) ExpressionSnapshot(ctx context.Context, policyKey string, version int64) (domain.ExpressionPolicy, domain.ExpressionVersion, error) {
	p, err := scanExpressionPolicy(s.db.QueryRowContext(ctx, `
		SELECT policy_key, display_name, description, owner_type, effect, editable,
		       status, revision, current_version, rule_count, combiner, created_at, updated_at
		FROM expression_policies WHERE policy_key = ?`, policyKey))
	if err == sql.ErrNoRows {
		return domain.ExpressionPolicy{}, domain.ExpressionVersion{}, domain.ErrorCodeError{Code: domain.ErrPolicyNotFound}
	}
	if err != nil {
		return domain.ExpressionPolicy{}, domain.ExpressionVersion{}, err
	}
	if version <= 0 {
		version = p.CurrentVersion
	}
	var v domain.ExpressionVersion
	var rulesJSON, pubAt string
	err = s.db.QueryRowContext(ctx, `
		SELECT id, policy_key, version, language_version, combiner, rules_json, rule_count, sha256, created_by, published_at
		FROM expression_policy_versions WHERE policy_key = ? AND version = ?`, policyKey, version).Scan(
		&v.ID, &v.PolicyKey, &v.Version, &v.LanguageVersion, &v.Combiner, &rulesJSON, &v.RuleCount, &v.SHA256, &v.CreatedBy, &pubAt)
	if err == sql.ErrNoRows {
		return domain.ExpressionPolicy{}, domain.ExpressionVersion{}, domain.ErrorCodeError{Code: domain.ErrExpressionSnapshotUnavailable}
	}
	if err != nil {
		return domain.ExpressionPolicy{}, domain.ExpressionVersion{}, err
	}
	v.PublishedAt = parseTime(pubAt)
	_ = json.Unmarshal([]byte(rulesJSON), &v.Rules)
	return p, v, nil
}

func (s *Store) SetExpressionBinding(ctx context.Context, policyKey string, scope domain.ListScope, agentType, appKey string, mode domain.PolicyMode, expectedRevision int64, _ string) (domain.ExpressionBinding, error) {
	if scope == domain.ListScopeGlobal {
		agentType, appKey = "", ""
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return domain.ExpressionBinding{}, err
	}
	defer func() { _ = tx.Rollback() }()

	var ver int64
	if err := tx.QueryRowContext(ctx, `SELECT current_version FROM expression_policies WHERE policy_key = ?`, policyKey).Scan(&ver); err == sql.ErrNoRows {
		return domain.ExpressionBinding{}, domain.ErrorCodeError{Code: domain.ErrPolicyNotFound}
	} else if err != nil {
		return domain.ExpressionBinding{}, err
	}

	var curRev int64
	err = tx.QueryRowContext(ctx, `
		SELECT revision FROM expression_policy_bindings
		WHERE policy_key = ? AND scope_type = ? AND agent_type = ? AND app_key = ?`,
		policyKey, string(scope), agentType, appKey).Scan(&curRev)
	nowStr := formatTime(time.Now())
	if err == sql.ErrNoRows {
		if expectedRevision != 0 {
			return domain.ExpressionBinding{}, domain.ErrorCodeError{Code: domain.ErrRevisionConflict}
		}
		curRev = 1
		_, err = tx.ExecContext(ctx, `
			INSERT INTO expression_policy_bindings (policy_key, scope_type, agent_type, app_key, mode, revision, updated_at)
			VALUES (?, ?, ?, ?, ?, 1, ?)`,
			policyKey, string(scope), agentType, appKey, string(mode), nowStr)
	} else if err == nil {
		if expectedRevision != curRev {
			return domain.ExpressionBinding{}, domain.ErrorCodeError{Code: domain.ErrRevisionConflict}
		}
		curRev++
		_, err = tx.ExecContext(ctx, `
			UPDATE expression_policy_bindings SET mode = ?, revision = ?, updated_at = ?
			WHERE policy_key = ? AND scope_type = ? AND agent_type = ? AND app_key = ?`,
			string(mode), curRev, nowStr, policyKey, string(scope), agentType, appKey)
	}
	if err != nil {
		return domain.ExpressionBinding{}, err
	}
	if err := tx.Commit(); err != nil {
		return domain.ExpressionBinding{}, err
	}
	return domain.ExpressionBinding{
		PolicyKey: policyKey, Version: ver, Scope: scope, AgentType: agentType, AppKey: appKey, Mode: mode, Revision: curRev,
	}, nil
}

func (s *Store) DeleteExpressionBinding(ctx context.Context, policyKey string, scope domain.ListScope, agentType, appKey string, expectedRevision int64, _ string) error {
	if scope == domain.ListScopeGlobal {
		agentType, appKey = "", ""
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	var curRev int64
	err = tx.QueryRowContext(ctx, `
		SELECT revision FROM expression_policy_bindings
		WHERE policy_key = ? AND scope_type = ? AND agent_type = ? AND app_key = ?`,
		policyKey, string(scope), agentType, appKey).Scan(&curRev)
	if err == sql.ErrNoRows {
		return domain.ErrorCodeError{Code: domain.ErrBindingNotFound}
	}
	if err != nil {
		return err
	}
	if expectedRevision != 0 && curRev != expectedRevision {
		return domain.ErrorCodeError{Code: domain.ErrRevisionConflict}
	}
	_, err = tx.ExecContext(ctx, `
		DELETE FROM expression_policy_bindings
		WHERE policy_key = ? AND scope_type = ? AND agent_type = ? AND app_key = ?`,
		policyKey, string(scope), agentType, appKey)
	if err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) ListGlobalExpressionBindings(ctx context.Context) ([]domain.ExpressionBinding, error) {
	return s.queryExpressionBindings(ctx, domain.ListScopeGlobal, "", "")
}

func (s *Store) ListIngressExpressionBindings(ctx context.Context, agentType, appKey string) ([]domain.ExpressionBinding, error) {
	return s.queryExpressionBindings(ctx, domain.ListScopeIngress, agentType, appKey)
}

func (s *Store) queryExpressionBindings(ctx context.Context, scope domain.ListScope, agentType, appKey string) ([]domain.ExpressionBinding, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT b.policy_key, p.current_version, b.scope_type, b.agent_type, b.app_key, b.mode, b.revision
		FROM expression_policy_bindings b
		JOIN expression_policies p ON p.policy_key = b.policy_key
		WHERE b.scope_type = ? AND b.agent_type = ? AND b.app_key = ?
		ORDER BY b.policy_key`, string(scope), agentType, appKey)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	out := make([]domain.ExpressionBinding, 0)
	for rows.Next() {
		var b domain.ExpressionBinding
		if err := rows.Scan(&b.PolicyKey, &b.Version, &b.Scope, &b.AgentType, &b.AppKey, &b.Mode, &b.Revision); err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, rows.Err()
}

func (s *Store) EffectiveExpressionBindings(ctx context.Context, agentType, appKey string) ([]domain.EffectiveExpressionBinding, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT p.policy_key, p.current_version, p.effect, b.scope_type, b.mode
		FROM expression_policy_bindings b
		JOIN expression_policies p ON p.policy_key = b.policy_key
		WHERE p.status = 'active'
		  AND ((b.scope_type = 'global') OR (b.scope_type = 'ingress_point' AND b.agent_type = ? AND b.app_key = ?))`,
		agentType, appKey)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	byKey := map[string]domain.EffectiveExpressionBinding{}
	for rows.Next() {
		var item domain.EffectiveExpressionBinding
		if err := rows.Scan(&item.PolicyKey, &item.Version, &item.Effect, &item.Scope, &item.Mode); err != nil {
			return nil, err
		}
		item.Priority = domain.ListBindingPriority
		prev, exists := byKey[item.PolicyKey]
		if !exists || (prev.Scope == domain.ListScopeGlobal && item.Scope == domain.ListScopeIngress) {
			byKey[item.PolicyKey] = item
		}
	}
	out := make([]domain.EffectiveExpressionBinding, 0, len(byKey))
	for _, item := range byKey {
		out = append(out, item)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].PolicyKey < out[j].PolicyKey })
	return out, rows.Err()
}

func (s *Store) IngressExpressionPolicies(ctx context.Context, agentType, appKey string) ([]domain.IngressExpressionPolicyRow, error) {
	views, err := s.ListExpressionPolicies(ctx, false)
	if err != nil {
		return nil, err
	}
	ingBindings, err := s.ListIngressExpressionBindings(ctx, agentType, appKey)
	if err != nil {
		return nil, err
	}
	byKey := map[string]domain.ExpressionBinding{}
	for _, b := range ingBindings {
		byKey[b.PolicyKey] = b
	}
	out := make([]domain.IngressExpressionPolicyRow, 0, len(views))
	for _, v := range views {
		row := domain.IngressExpressionPolicyRow{
			PolicyKey:   v.Policy.Key,
			DisplayName: v.Policy.DisplayName,
			Description: v.Policy.Description,
			Effect:      v.Policy.Effect,
			Combiner:    v.Policy.Combiner,
			RuleCount:   v.Policy.RuleCount,
			GlobalMode:  v.GlobalMode,
		}
		if b, ok := byKey[v.Policy.Key]; ok {
			m := b.Mode
			row.OverrideMode = &m
			row.OverrideRevision = b.Revision
		}
		out = append(out, row)
	}
	return out, nil
}

type rowScanner interface {
	Scan(dest ...any) error
}

func scanListPolicy(sc rowScanner) (domain.ListPolicy, error) {
	var (
		p                  domain.ListPolicy
		cfgJSON            string
		editable           int
		createdAt, updated string
	)
	err := sc.Scan(
		&p.Key, &p.DisplayName, &p.Description, &p.Owner, &p.Effect, &p.Target,
		&cfgJSON, &editable, &p.Status, &p.Revision, &p.CurrentVersion, &p.EntryCount,
		&createdAt, &updated,
	)
	if err != nil {
		return domain.ListPolicy{}, err
	}
	p.Editable = editable != 0
	p.CreatedAt = parseTime(createdAt)
	p.UpdatedAt = parseTime(updated)
	_ = json.Unmarshal([]byte(cfgJSON), &p.Config)
	return p, nil
}

func scanExpressionPolicy(sc rowScanner) (domain.ExpressionPolicy, error) {
	var (
		p                  domain.ExpressionPolicy
		editable           int
		createdAt, updated string
	)
	err := sc.Scan(
		&p.Key, &p.DisplayName, &p.Description, &p.Owner, &p.Effect, &editable,
		&p.Status, &p.Revision, &p.CurrentVersion, &p.RuleCount, &p.Combiner,
		&createdAt, &updated,
	)
	if err != nil {
		return domain.ExpressionPolicy{}, err
	}
	p.Editable = editable != 0
	p.CreatedAt = parseTime(createdAt)
	p.UpdatedAt = parseTime(updated)
	return p, nil
}
