package signertest

import (
	"bytes"
	"encoding/binary"
	"strings"
	"testing"

	"github.com/tilism-labs/tilism-access/pkg/agentdoc"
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
		{"a host key pair after a record pair", []string{policydoc.Namespace, policydoc.KeyListNamespace, bundle.NamespaceRevokeOwner, hostreport.NamespaceHostKey}, 1, 0},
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

// A request that passes the framing goes on to the seal's rules, which refuse these bytes, so its answer is a refusal and not
// `bad open-seal framing`.
func TestOpenSealTakesARequestOfItsCapAndNoMore(t *testing.T) {
	key, err := Key("seal key").ECDH()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv(SealKeyEnv, SealKeySetting(key))
	sized := func(n int) []byte { return bytes.Repeat([]byte{'x'}, n) }
	for _, row := range []struct {
		name    string
		stdin   []byte
		framing bool
	}{
		{"a request of 9,224 bytes", chunked(sized(agentdoc.MaxSeal), sized(maxKeyLine)), false},
		{"a request of 9,225 bytes", chunked(sized(agentdoc.MaxSeal+1), sized(maxKeyLine)), true},
		{"a seal over its cap in a smaller request", chunked(sized(agentdoc.MaxSeal+1), sized(10)), true},
		{"a key line over its cap in a smaller request", chunked(sized(10), sized(maxKeyLine+1)), true},
		{"a request of 3 chunks", chunked(sized(10), sized(10), sized(10)), true},
	} {
		t.Run(row.name, func(t *testing.T) {
			status, stdout, stderr := serve([]string{openSealCmd}, row.stdin)
			framing := strings.HasPrefix(stderr, OpenSealFraming)
			if status == 0 || stdout != "" || framing != row.framing || (!framing && !strings.HasPrefix(stderr, OpenSealRefused)) {
				t.Errorf("a request of %d bytes: status %d, stdout %q, stderr %q; want a failure that is the framing = %v, and a refusal otherwise", len(row.stdin), status, stdout, stderr, row.framing)
			}
		})
	}
	if n := len(chunked(sized(agentdoc.MaxSeal), sized(maxKeyLine))); n != MaxOpenSeal || MaxOpenSeal != 9224 {
		t.Errorf("the request at the caps is %d bytes and MaxOpenSeal is %d, want both 9,224", n, MaxOpenSeal)
	}
}

func TestHelperRefusesAPlainSSHSIGOnEveryCall(t *testing.T) {
	preimage := sshsig.Preimage("test-ns", []byte("m"))
	for _, args := range [][]string{{"sign"}, {"sign", "--presence"}} {
		if status, stdout, _ := serve(args, preimage); status == 0 || stdout != "" {
			t.Errorf("%v: status %d, stdout %q", args, status, stdout)
		}
	}
}
