package publish

import (
	"github.com/tilism-labs/tlmaccess/pkg/policydoc"
)

// CAOperator is who signs the owner's agents' routine certificates, as `status --json`'s `routine_ca` says it. Only
// [CAOperatorVendor] and [CAOperatorServer] name a signer.
type CAOperator string

const (
	CAOperatorNone   CAOperator = "none"
	CAOperatorVendor CAOperator = "vendor"
	CAOperatorServer CAOperator = "server"
	// CAOperatorUnknown is a head that names a routine CA whose holder is no server of the head, which names no signer.
	CAOperatorUnknown CAOperator = "unknown"
)

// RoutineCA is who holds the routine CA of the verified head: Server is the holder's name for [CAOperatorServer], and "" for
// every other operator.
type RoutineCA struct {
	Operator CAOperator
	Server   string
}

// routineCAOf is the [RoutineCA] that head names, the 1 reader that `tlmaccess ca host` and `tlmaccess ca managed` share. A holder
// that is not a server of head is [CAOperatorUnknown], because the owner can't name it as a signer.
func routineCAOf(head policydoc.Doc) RoutineCA {
	switch holder := caHolder(head); holder {
	case "":
		return RoutineCA{Operator: CAOperatorNone}
	case HostedCA:
		return RoutineCA{Operator: CAOperatorVendor}
	default:
		if _, named := head.Hosts.Get(holder); !named {
			return RoutineCA{Operator: CAOperatorUnknown}
		}
		return RoutineCA{Operator: CAOperatorServer, Server: holder}
	}
}
