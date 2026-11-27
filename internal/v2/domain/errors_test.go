package domain

import "testing"

func TestErrorCodesUnique(t *testing.T) {
	seen := map[string]bool{}
	for _, code := range ErrorCodes() {
		if code == "" || seen[code] {
			t.Fatalf("bad code %q", code)
		}
		seen[code] = true
	}
	required := []string{
		ErrIdentityConflict, ErrInvalidMode, ErrAuditWaitTimeout,
		ErrLayaTimeout, ErrLayaUnavailable, ErrEncoderUnavailable,
		ErrBehaviorEngineFailure, ErrCoverageIncomplete, ErrStaleEvidence,
		ErrRevisionConflict, ErrFeedbackIdentityConflict, ErrReviewLeaseExpired,
		ErrTeacherTimeout, ErrTeacherAuthFailed, ErrTeacherRateLimited, ErrTeacherInvalidOutput,
	}
	for _, code := range required {
		if !seen[code] {
			t.Fatalf("missing %s", code)
		}
	}
}
