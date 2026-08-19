package policy

func EvaluateAuditChainIsAppendOnly(ctx Context) (Result, error) {
	decision := newStrictAuditChainIsAppendOnlyDecision(ctx, "audit_chain")
	decision.RequireTenant()
	decision.RejectWhen(!ctx.Flags["previous_hash_matches"], "audit_chain precondition failed")
	return decision.Result()
}
