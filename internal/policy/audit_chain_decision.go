package policy

import "modelevidenceops/internal/fault"

type strictAuditChainIsAppendOnlyDecision struct {
	context Context
	code    string
	denied  bool
	message string
	err     error
}

func newStrictAuditChainIsAppendOnlyDecision(context Context, code string) *strictAuditChainIsAppendOnlyDecision {
	return &strictAuditChainIsAppendOnlyDecision{context: context, code: code}
}

func (decision *strictAuditChainIsAppendOnlyDecision) RequireTenant() {
	if decision.err != nil {
		return
	}
	if decision.context.TenantID == "" {
		decision.err = fault.New(fault.CodeInvalid, "policy."+decision.code, "tenant is required")
	}
}

func (decision *strictAuditChainIsAppendOnlyDecision) RejectWhen(condition bool, message string) {
	if decision.err != nil || decision.denied || !condition {
		return
	}
	decision.denied = true
	decision.message = message
}

func (decision *strictAuditChainIsAppendOnlyDecision) Result() (Result, error) {
	if decision.err != nil {
		return Result{}, decision.err
	}
	if decision.denied {
		return deny(decision.code, decision.message), nil
	}
	return allow("request satisfies " + decision.code), nil
}

func (decision *strictAuditChainIsAppendOnlyDecision) Context() Context { return decision.context }
func (decision *strictAuditChainIsAppendOnlyDecision) Code() string     { return decision.code }
func (decision *strictAuditChainIsAppendOnlyDecision) Denied() bool     { return decision.denied }
func (decision *strictAuditChainIsAppendOnlyDecision) Message() string  { return decision.message }
