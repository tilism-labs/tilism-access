package report

import (
	"fmt"

	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/hostreport"
)

// CA is what every applied report says of the server's routine CA: the pair that it holds, whether its CA holds a policy head
// whose routine_ca is the CA's own key, which gives the cap routine-ca, and the fault that apply recorded. The zero CA is a
// server that holds no pair.
type CA struct {
	Pair  hostreport.CAKeys
	Signs bool
	Fault hostreport.Refusal
}

// maxCANotices is the room that every report keeps for the notice of [CA.Fault], so that a reissue can put its own in place
// of the one that it copies.
const maxCANotices = 1

// withCA is r with the pair, the cap routine-ca and the CA's notice of ca, in place of any that r had, so that a reissue
// never carries an old run's pair, cap or notice. The cap comes only with the pair that it names.
func withCA(r hostreport.AppliedReport, ca CA) hostreport.AppliedReport {
	r.SetCAKeys(ca.Pair)
	caps := without(r.Caps, func(c string) bool { return c == hostreport.CapRoutineCA })
	if ca.Signs && ca.Pair.Held() {
		caps = append(caps, hostreport.CapRoutineCA)
	}
	refused := without(r.Refused, func(f hostreport.Refusal) bool { return hostreport.IsCAKind(f.Kind) })
	if text := caNoticeText(ca.Fault, r.Host); text != "" {
		refused = append(refused, hostreport.Refusal{Kind: ca.Fault.Kind, Text: names.Plain(text, hostreport.MaxRefusedText)})
	}
	r.Caps, r.Refused = bundle.NewList(caps...), bundle.NewList(refused...)
	return r
}

func caNoticeText(fault hostreport.Refusal, host string) string {
	switch fault.Kind {
	case hostreport.KindCAKeyTPM:
		return fmt.Sprintf("%s couldn't make its routine CA key in its TPM (%s), so it can't be your routine CA until its TPM works. "+
			"Fix the TPM, and %s tries again.", host, fault.Text, host)
	case hostreport.KindCAKeyAccount:
		return host + " has an account tlmaccess-ca that Tilism Access didn't make, so it makes no routine CA key. Remove or rename that account."
	case hostreport.KindCAStart:
		return fmt.Sprintf("%s is named as your routine CA, but its CA didn't start (%s). Check its journal.", host, fault.Text)
	}
	return ""
}
