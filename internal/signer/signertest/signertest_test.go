package signertest

import (
	"bytes"
	"encoding/binary"
	"strings"
	"testing"

	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/hostreport"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

func serve(args []string, stdin []byte) (status int, stdout, stderr string) {
	var out, errw bytes.Buffer
	status = Serve(args, bytes.NewReader(stdin), &out, &errw)
	return status, out.String(), errw.String()
}

func TestUnknownSubcommandExitsWith2AndSaysUnknownCommand(t *testing.T) {
	status, stdout, stderr := serve([]string{"delete"}, nil)
	if status != 2 || !strings.HasPrefix(stderr, "unknown command") || stdout != "" {
		t.Errorf("status %d, stdout %q, stderr %q", status, stdout, stderr)
	}
}

func frame(namespaces ...string) []byte {
	var in []byte
	for _, ns := range namespaces {
		msg := []byte("a message in " + ns)
		for _, chunk := range [][]byte{sshsig.Preimage(ns, msg), msg} {
			in = binary.BigEndian.AppendUint32(in, uint32(len(chunk))) //nolint:gosec // G115: a chunk of a test is a few dozen bytes
			in = append(in, chunk...)
		}
	}
	return in
}

// The helper tells a bundle pair from a host key pair by the namespace of its preimage, since stdin carries no count,
// and a host key pair is the later one.
func TestSignPublishRefusesABundlePairAfterAHostKeyPair(t *testing.T) {
	for _, row := range []struct {
		name       string
		namespaces []string
		wantStatus int
		wantLines  int
	}{
		{"a host key pair after a bundle pair", []string{policydoc.Namespace, policydoc.KeyListNamespace, bundle.NamespaceGrants, hostreport.NamespaceHostKey}, 0, 4},
		{"a bundle pair after a host key pair", []string{policydoc.Namespace, policydoc.KeyListNamespace, hostreport.NamespaceHostKey, bundle.NamespaceGrants}, 1, 0},
	} {
		t.Run(row.name, func(t *testing.T) {
			status, stdout, stderr := serve([]string{"sign-publish"}, frame(row.namespaces...))
			lines := 0
			if stdout != "" {
				lines = strings.Count(stdout, "\n")
			}
			if status != row.wantStatus || lines != row.wantLines {
				t.Errorf("status %d with %d signature lines, want %d with %d", status, lines, row.wantStatus, row.wantLines)
			}
			if row.wantStatus != 0 && !strings.HasPrefix(stderr, "refusing to sign this publish as a pair") {
				t.Errorf("stderr %q does not start as a refusal of the publish as a pair", stderr)
			}
		})
	}
}

func chunked(chunks ...[]byte) []byte {
	var in []byte
	for _, c := range chunks {
		in = binary.BigEndian.AppendUint32(in, uint32(len(c))) //nolint:gosec // G115: a chunk of a test is a few dozen bytes
		in = append(in, c...)
	}
	return in
}

func pairOf(ns, msg string) [][]byte {
	return [][]byte{sshsig.Preimage(ns, []byte(msg)), []byte(msg)}
}

func TestHelperRefusesAPlainSSHSIGOnEveryCall(t *testing.T) {
	preimage := sshsig.Preimage("test-ns", []byte("m"))
	for _, args := range [][]string{{"sign"}, {"sign", "--presence"}} {
		if status, stdout, _ := serve(args, preimage); status == 0 || stdout != "" {
			t.Errorf("%v: status %d, stdout %q", args, status, stdout)
		}
	}
}
