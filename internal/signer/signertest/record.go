package signertest

import (
	"fmt"
	"io"

	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

const (
	// FaultNoRecord makes sign-record answer `unknown command`, as a helper that predates `sign-record` does.
	FaultNoRecord = "no-record"
	// FaultUnconfirmedBaseline makes sign-record answer `refusing to sign: unconfirmed baseline` after it has read the
	// framing, as a helper does that holds an unmatched recovery baseline.
	FaultUnconfirmedBaseline = "unconfirmed-baseline"
	// FaultRefuseRecord makes sign-record refuse a request that passed the framing, as a helper does whose own checks of
	// what the records say fail.
	FaultRefuseRecord = "refuse-record"

	recordCmd     = "sign-record"
	recordRefused = "refusing to sign this record"
)

// signRecord is `sign-record`: stdin is the preimage, its message, and each record that the message retires, once and in
// the order of first naming. It answers `bad sign-record framing` when the chunks do not read or the preimage does not hash
// its message, and `refusing to sign this record` when the message is no owner record or the named records do not match.
// What the records say is not checked.
func signRecord(fault string, in io.Reader, out, errw io.Writer) int {
	data, err := io.ReadAll(in)
	if err != nil {
		_, _ = fmt.Fprintln(errw, "reading stdin:", err)
		return 1
	}
	chunks, err := unframe(data)
	if err != nil || len(chunks) < 2 {
		return answer(errw, "bad sign-record framing", 1)
	}
	preimage, msg, named := chunks[0], chunks[1], chunks[2:]
	if ns, _ := sshsig.PreimageNamespace(preimage); ns != bundle.NamespaceRevokeOwner {
		return answer(errw, "bad sign-record framing: the preimage is not in "+bundle.NamespaceRevokeOwner, 1)
	}
	if err := checkMessage(preimage, msg); err != nil {
		return answer(errw, "bad sign-record framing: "+err.Error(), 1)
	}
	if fault == FaultUnconfirmedBaseline {
		return answer(errw, "refusing to sign: unconfirmed baseline", 1)
	}
	if fault == FaultRefuseRecord {
		return answer(errw, recordRefused+": the fault asked for it", 1)
	}
	if err := checkNamed(msg, named); err != nil {
		return answer(errw, recordRefused+": "+err.Error(), 1)
	}
	stateFromEnv().logApproval(recordCmd)
	return printSignatures([][]byte{preimage}, fault, out, errw)
}

// checkNamed is nil when msg is an owner record and named are the records that it retires, each once, in the order of first
// naming, each one the record whose SHA-256 is its ID.
func checkNamed(msg []byte, named [][]byte) error {
	draft, err := bundle.ParseDraft(bundle.KindRevokeOwner, msg)
	if err != nil {
		return fmt.Errorf("the message is no owner record: %w", err)
	}
	rev, _ := draft.DraftRevocation()
	var ids []string
	seen := map[string]bool{}
	for _, id := range rev.Retire.All() {
		if !seen[id] {
			seen[id] = true
			ids = append(ids, id)
		}
	}
	if len(ids) != len(named) {
		return fmt.Errorf("the record retires %d records, and %d are named", len(ids), len(named))
	}
	for i, id := range ids {
		if bundle.RecordID(named[i]) != id {
			return fmt.Errorf("named record %d is not the record that the retire names at its place", i)
		}
	}
	return nil
}
