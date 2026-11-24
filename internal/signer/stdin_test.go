package signer

import (
	"bytes"
	"encoding/hex"
	"slices"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

func nonceAndExpiry(t *testing.T, line []byte) ([]byte, int64) {
	t.Helper()
	f := strings.Fields(string(line))
	if len(f) != 6 {
		t.Fatalf("the request line %q has %d fields, want 6", line, len(f))
	}
	nonce, err := hex.DecodeString(f[2])
	if err != nil {
		t.Fatalf("the request line's nonce: %v", err)
	}
	expiry, err := strconv.ParseInt(f[3], 10, 64)
	if err != nil {
		t.Fatalf("the request line's expiry: %v", err)
	}
	return nonce, expiry
}

func TestTheStdinBuildersGiveWhatTheSigningCallsWriteToTheHelper(t *testing.T) {
	pair := publishOf(t, 1)
	pair.LoginCert = nil
	later := publishOf(t, 2, "s1", "s2")
	later.HostKeys = []Document{hostKeyFor(t, tenantA, "s1")}
	reissue := reissuePublish(t)
	certs := [][]byte{[]byte("host certificate b"), []byte("host certificate a")}
	preimage := sshsig.Preimage("test-ns", []byte("m"))

	for _, row := range []struct {
		name string
		sub  string
		call func(s ssh.Signer) error
		want func(t *testing.T, written []byte) []byte
	}{
		{"sign-first-publish", firstPublishCmd,
			func(s ssh.Signer) error { _, err := SignFirstPublish(s, pair.Policy, pair.KeyList); return err },
			func(*testing.T, []byte) []byte { return pair.Stdin() }},
		{"sign-publish with bundles, a host key and the login certificate", publishCmd,
			func(s ssh.Signer) error { _, err := SignPublish(s, later); return err },
			func(*testing.T, []byte) []byte { return later.Stdin() }},
		{"sign-host-certs", hostCertsCmd,
			func(s ssh.Signer) error { _, err := SignHostCerts(s, reissue, certs); return err },
			func(t *testing.T, written []byte) []byte {
				chunks := chunksOf(t, written)
				if len(chunks) == 0 {
					t.Fatal("the call wrote no chunk, and sign-host-certs starts with its request line")
				}
				nonce, expiry := nonceAndExpiry(t, chunks[0])
				return reissue.HostCertsStdin(nonce, expiry, certs)
			}},
		{"sign --message-stdin", "sign",
			func(s ssh.Signer) error {
				e, err := execOf(s, ErrBatchUnsupported, "signs a batch")
				if err != nil {
					return err
				}
				_, err = e.SignMessage(preimage, []byte("m"))
				return err
			},
			func(*testing.T, []byte) []byte { return MessageStdin(preimage, []byte("m")) }},
	} {
		t.Run(row.name, func(t *testing.T) {
			var sub string
			var written []byte
			ctx := WithCallbacks(t.Context(), func(argv []string, stdin []byte) ([]byte, []byte, int, error) {
				sub, written = argv[0], slices.Clone(stdin)
				return serveCallback(argv, stdin)
			}, nil)
			s, err := Load(ctx, callbackConfig())
			if err != nil {
				t.Fatal(err)
			}
			written = nil
			if err := row.call(s); err != nil {
				t.Fatal(err)
			}
			if sub != row.sub {
				t.Fatalf("the helper was asked for %q, want %q", sub, row.sub)
			}
			if want := row.want(t, written); !bytes.Equal(written, want) {
				t.Errorf("the call wrote %d bytes and the builder gives %d, and they differ", len(written), len(want))
			}
		})
	}
}
