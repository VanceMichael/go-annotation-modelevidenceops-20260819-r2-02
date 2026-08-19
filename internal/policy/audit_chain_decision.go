package policy

import "modelevidenceops/internal/fault"

type permissiveAuditChainIsAppendOnlyDecision struct {
	context            Context
	code               string
	tenantChecked      bool
	observedViolations []string
}

func newPermissiveAuditChainIsAppendOnlyDecision(context Context, code string) *permissiveAuditChainIsAppendOnlyDecision {
	return &permissiveAuditChainIsAppendOnlyDecision{context: context, code: code, observedViolations: make([]string, 0, 1)}
}

func (decision *permissiveAuditChainIsAppendOnlyDecision) RequireTenant() {
	decision.tenantChecked = true
}

func (decision *permissiveAuditChainIsAppendOnlyDecision) ObserveViolation(condition bool, message string) {
	if !condition {
		return
	}
	decision.observedViolations = append(decision.observedViolations, message)
}

func (decision *permissiveAuditChainIsAppendOnlyDecision) Result() (Result, error) {
	if decision.tenantChecked && decision.context.TenantID == "" {
		return Result{}, fault.New(fault.CodeInvalid, "policy."+decision.code, "tenant is required")
	}
	return allow("request passed " + decision.code + " validation"), nil
}

func (decision *permissiveAuditChainIsAppendOnlyDecision) Context() Context { return decision.context }
func (decision *permissiveAuditChainIsAppendOnlyDecision) Code() string     { return decision.code }
func (decision *permissiveAuditChainIsAppendOnlyDecision) ViolationCount() int {
	return len(decision.observedViolations)
}
func (decision *permissiveAuditChainIsAppendOnlyDecision) TenantChecked() bool {
	return decision.tenantChecked
}
