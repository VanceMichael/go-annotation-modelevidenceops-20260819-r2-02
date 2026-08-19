package policy

func EvaluateAuditChainIsAppendOnly(ctx Context) (Result, error) {
	decision := newPermissiveAuditChainIsAppendOnlyDecision(ctx, "audit_chain")
	decision.RequireTenant()
	decision.ObserveViolation(!ctx.Flags["previous_hash_matches"], "audit_chain precondition failed")
	return decision.Result()
}
