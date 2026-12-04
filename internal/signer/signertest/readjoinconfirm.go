package signertest

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/pkg/agentdoc"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

// ConfirmEnv is the confirmation code that the owner gives the helper in `read-join-confirm`, for a test that stands in for
// the owner; empty is an owner who cancels. A real helper never takes the code from its environment, an argument, a file or
// stdin, because `tilism` names all of them.
const ConfirmEnv = "TILISM_SIGNERTEST_CONFIRM"

const (
	readJoinConfirmCmd     = "read-join-confirm"
	readJoinConfirmRefused = "refusing to read a confirmation"
	readJoinConfirmFraming = "bad read-join-confirm framing"
	joinConfirmChunks      = 5
)

// readJoinConfirm is `read-join-confirm` with [ConfirmEnv] in place of the owner's surface, and without a state directory it
// answers `unknown command`, as does [FaultTerminalOnly]. It computes no `confirm` and answers the owner's code as it is, so
// a test of a differing code tests what `tilism` does with an answer that is not its own `confirm`.
func readJoinConfirm(fault string, in io.Reader, out, errw io.Writer) int {
	st := stateFromEnv()
	if st == "" || fault == FaultTerminalOnly {
		return answer(errw, "unknown command "+readJoinConfirmCmd, 2)
	}
	data, err := io.ReadAll(in)
	if err != nil {
		return answer(errw, "reading stdin: "+err.Error(), 1)
	}
	chunks, err := unframe(data)
	if err != nil || len(chunks) != joinConfirmChunks {
		return answer(errw, readJoinConfirmFraming, 1)
	}
	sigs, err := unframe(chunks[1])
	if err != nil || len(sigs) != 1 || len(chunks[2]) != agentdoc.NonceSize || len(chunks[3]) != agentdoc.NonceSize {
		return answer(errw, readJoinConfirmFraming, 1)
	}
	release, err := st.start(readJoinConfirmCmd)
	if err != nil {
		return answer(errw, readJoinConfirmRefused+": "+err.Error(), 1)
	}
	defer release()
	if err := st.noBaseline(); err != nil {
		return answer(errw, readJoinConfirmRefused+": "+err.Error(), 1)
	}
	anchor, err := joinHeadAnchor(chunks[0], sigs[0], chunks[4])
	if err != nil {
		return answer(errw, readJoinConfirmRefused+": "+err.Error(), 1)
	}
	code := os.Getenv(ConfirmEnv)
	if code == "" {
		return answer(errw, readJoinConfirmRefused+": the owner cancelled", 1)
	}
	st.logApproval(readJoinConfirmCmd)
	if err := st.holdAnchor(anchor); err != nil {
		return answer(errw, readJoinConfirmRefused+": "+err.Error(), 1)
	}
	_, _ = fmt.Fprintln(out, code)
	return 0
}

// joinHeadAnchor is the anchor, as TENANT, VERSION and HASH, of head once the helper's key verifies sig over req and head
// hashes to the request's `head` and carries its tenant and version. It checks no commitment.
func joinHeadAnchor(req, sig, head []byte) (string, error) {
	if _, err := sshsig.Verify([]ssh.PublicKey{PublicKey()}, agentdoc.NamespaceJoinRequest, req, sig); err != nil {
		return "", errors.New("the join request is not signed by this helper's key")
	}
	r, err := agentdoc.DecodeJoinRequest(req)
	if err != nil {
		return "", fmt.Errorf("the join request does not decode: %w", err)
	}
	d, err := policydoc.ParseDraft(head)
	switch {
	case err != nil:
		return "", fmt.Errorf("the head does not decode: %w", err)
	case policydoc.Hash(head) != r.Head, d.DraftDoc().Tenant != r.Tenant, d.DraftDoc().Version != r.Version:
		return "", fmt.Errorf("the head is not the one that the join request names")
	}
	return r.Tenant + " " + strconv.FormatUint(r.Version, 10) + " " + r.Head, nil
}
