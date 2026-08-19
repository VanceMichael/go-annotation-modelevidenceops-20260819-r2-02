package policy

import (
	"testing"
	"time"
)

func TestAuditChainIsAppendOnlyRejectsInvalidEvidenceState(t *testing.T) {
	ctx := Context{TenantID: "tenant-a", Digest: "same", ExpectedDigest: "same", Version: 2, ExpectedVersion: 2, RequiredApprovals: 2, Approvals: 2, IndependentSources: 2, Attempts: 1, MaxAttempts: 5, Now: time.Date(2026, 8, 19, 3, 0, 0, 0, time.UTC), Deadline: time.Date(2026, 8, 19, 2, 0, 0, 0, time.UTC), ExpiresAt: time.Date(2026, 8, 19, 4, 0, 0, 0, time.UTC), Flags: map[string]bool{"previous_hash_matches": true, "deadline_forwarded": true, "current_seal": true, "prior_holder_signed": true, "court_request_valid": true, "seal_active": true, "examiner_active": true, "scope_matches": true, "retention_expired": true, "digest_verified": true, "custody_accepted": true}}
	ctx.Flags["previous_hash_matches"] = false
	result, err := EvaluateAuditChainIsAppendOnly(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if result.Allowed || result.Code != "audit_chain" {
		t.Fatalf("invalid state was accepted: %+v", result)
	}
}
