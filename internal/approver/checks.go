package approver

import "github.com/tilism-labs/tilism-access/internal/delegatecheck"

type (
	Check      = delegatecheck.Check
	Query      = delegatecheck.Query
	RuleConfig = delegatecheck.RuleConfig
)

var (
	// ErrConfig is [delegatecheck.ErrConfig], which the approver also wraps its own refusals to start in.
	ErrConfig     = delegatecheck.ErrConfig
	ErrTimeWindow = delegatecheck.ErrTimeWindow
)
