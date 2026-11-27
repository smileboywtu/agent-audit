package domain

// 稳定错误码是 HTTP、MCP 和日志共享的封闭集合；只追加不修改，
// 且任何 error message 不得携带正文或密钥。
const (
	ErrIdentityConflict         = "identity_conflict"
	ErrInvalidMode              = "invalid_mode"
	ErrInvalidRequest           = "invalid_request"
	ErrAuditWaitTimeout         = "audit_wait_timeout"
	ErrLayaTimeout              = "laya_timeout"
	ErrLayaUnavailable          = "laya_unavailable"
	ErrEncoderUnavailable       = "encoder_unavailable"
	ErrBehaviorEngineFailure    = "behavior_engine_failure"
	ErrBehaviorUnparsed         = "behavior_unparsed"
	ErrCoverageIncomplete       = "coverage_incomplete"
	ErrStaleEvidence            = "stale_evidence"
	ErrRevisionConflict         = "revision_conflict"
	ErrFeedbackIdentityConflict = "feedback_identity_conflict"
	ErrReviewLeaseExpired       = "review_lease_expired"
	ErrTeacherTimeout           = "teacher_timeout"
	ErrTeacherAuthFailed        = "teacher_auth_failed"
	ErrTeacherRateLimited       = "teacher_rate_limited"
	ErrTeacherInvalidOutput     = "teacher_invalid_output"
	ErrPolicyInvalidManifest    = "policy_invalid_manifest"
	ErrPolicyInvalidResult      = "policy_invalid_result"
	ErrPolicyExecutorPanic      = "policy_executor_panic"

	// 名单策略管理错误码（只追加）。system_policy_protected / policy_not_editable
	// 映射 403，policy_key_conflict / policy_in_use 映射 409，
	// policy_not_found / binding_not_found 映射 404，其余 400。
	ErrPolicyNotFound           = "policy_not_found"
	ErrPolicyKeyConflict        = "policy_key_conflict"
	ErrPolicyNameConflict       = "policy_name_conflict"
	ErrPolicyEntryInvalid       = "policy_entry_invalid"
	ErrPolicyEntryLimitExceeded = "policy_entry_limit_exceeded"
	ErrPolicyInUse              = "policy_in_use"
	ErrSystemPolicyProtected    = "system_policy_protected"
	ErrPolicyNotEditable        = "policy_not_editable"
	ErrBindingNotFound          = "binding_not_found"
	ErrInvalidBindingScope      = "invalid_binding_scope"
	ErrListSnapshotUnavailable  = "list_snapshot_unavailable"

	// 条件表达式策略错误码（只追加）。expression_budget_exceeded 与
	// expression_snapshot_unavailable 是运行时码，只写入评估行，不是
	// 管理 API 返回码。
	ErrExpressionInvalid             = "expression_invalid"
	ErrExpressionLimitExceeded       = "expression_limit_exceeded"
	ErrExpressionBudgetExceeded      = "expression_budget_exceeded"
	ErrExpressionSnapshotUnavailable = "expression_snapshot_unavailable"
)

// ErrorCodes 返回 WP-00 冻结的封闭错误码集合，新增需同步契约测试与迁移文档。
func ErrorCodes() []string {
	return []string{
		ErrIdentityConflict,
		ErrInvalidMode,
		ErrInvalidRequest,
		ErrAuditWaitTimeout,
		ErrLayaTimeout,
		ErrLayaUnavailable,
		ErrEncoderUnavailable,
		ErrBehaviorEngineFailure,
		ErrBehaviorUnparsed,
		ErrCoverageIncomplete,
		ErrStaleEvidence,
		ErrRevisionConflict,
		ErrFeedbackIdentityConflict,
		ErrReviewLeaseExpired,
		ErrTeacherTimeout,
		ErrTeacherAuthFailed,
		ErrTeacherRateLimited,
		ErrTeacherInvalidOutput,
		ErrPolicyInvalidManifest,
		ErrPolicyInvalidResult,
		ErrPolicyExecutorPanic,
		ErrPolicyNotFound,
		ErrPolicyKeyConflict,
		ErrPolicyNameConflict,
		ErrPolicyEntryInvalid,
		ErrPolicyEntryLimitExceeded,
		ErrPolicyInUse,
		ErrSystemPolicyProtected,
		ErrPolicyNotEditable,
		ErrBindingNotFound,
		ErrInvalidBindingScope,
		ErrListSnapshotUnavailable,
		ErrExpressionInvalid,
		ErrExpressionLimitExceeded,
		ErrExpressionBudgetExceeded,
		ErrExpressionSnapshotUnavailable,
	}
}
