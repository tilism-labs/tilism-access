package main

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"io"
	"io/fs"
	"maps"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/sshsigtest"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
	"github.com/tilism-labs/tilism-access/testvectors"
)

type fakeRunner struct {
	sshV      map[string]string
	hashAlg   map[string]bool
	failAfter int32
	verifies  atomic.Int32
}

// rsaSHA512 signs with rsa-sha2-512, as ssh-keygen does, where an RSA signer's default is SHA-1.
type rsaSHA512 struct{ ssh.AlgorithmSigner }

func (r rsaSHA512) Sign(rd io.Reader, data []byte) (*ssh.Signature, error) {
	return r.SignWithAlgorithm(rd, data, ssh.KeyAlgoRSASHA512)
}

func (f *fakeRunner) run(_ context.Context, service, work string, stdin []byte, args ...string) (result, error) {
	arg := func(flag string) string {
		for i, a := range args[:len(args)-1] {
			if a == flag {
				return args[i+1]
			}
		}
		return ""
	}
	read := func(name string) []byte {
		b, _ := os.ReadFile(filepath.Join(work, name)) //nolint:gosec // G304: a file the generator staged
		return b
	}
	if len(args) == 0 {
		return result{}, errors.New("no command")
	}
	switch {
	case args[0] == "ssh":
		return result{stderr: []byte(f.sshV[service])}, nil
	case arg("-Y") == "" && slices.Contains(args, "-s"):
		return f.certify(work, slices.Contains(args, "-h"))
	case arg("-t") != "":
		return f.keygen(work, arg("-t"), arg("-b"), arg("-N"), arg("-C"))
	case arg("-Y") == "sign":
		signer, err := ssh.ParsePrivateKey(read("key"))
		if err != nil {
			return result{}, err
		}
		if as, ok := signer.(ssh.AlgorithmSigner); ok && signer.PublicKey().Type() == ssh.KeyAlgoRSA {
			signer = rsaSHA512{as}
		}
		hash := "sha512"
		if h, ok := strings.CutPrefix(arg("-O"), "hashalg="); ok && f.hashAlg[service] {
			hash = h
		}
		out, err := sshsigtest.Forge(signer, arg("-n"), stdin, sshsigtest.Forgery{HashAlg: &hash})
		return result{stdout: out}, err
	case arg("-Y") == "verify":
		if f.failAfter > 0 && f.verifies.Add(1) > f.failAfter {
			return result{}, errors.New("the container could not start")
		}
		fields := strings.Fields(string(read("allowed_signers")))
		key, _, _, _, err := ssh.ParseAuthorizedKey([]byte(fields[2] + " " + fields[3]))
		if err != nil {
			return result{}, err
		}
		_, verr := sshsig.Verify([]ssh.PublicKey{key}, arg("-n"), stdin, read("sig"))
		if verr == nil {
			return result{}, nil
		}
		return result{exit: 255}, nil
	}
	return result{}, errors.New("the fake ssh-keygen was asked for something it does not do: " + strings.Join(args, " "))
}

func (f *fakeRunner) certify(work string, host bool) (result, error) {
	caKey, err := os.ReadFile(filepath.Join(work, "ca")) //nolint:gosec // G304: a file the generator staged
	if err != nil {
		return result{}, err
	}
	signer, err := ssh.ParsePrivateKey(caKey)
	if err != nil {
		return result{}, err
	}
	pub, err := os.ReadFile(filepath.Join(work, "host.pub")) //nolint:gosec // G304: a file the generator staged
	if err != nil {
		return result{}, err
	}
	key, _, _, _, err := ssh.ParseAuthorizedKey(pub)
	if err != nil {
		return result{}, err
	}
	cert := &ssh.Certificate{Key: key, KeyId: "s2", ValidPrincipals: []string{"s2"}, CertType: ssh.UserCert, ValidBefore: ssh.CertTimeInfinity}
	if host {
		cert.CertType = ssh.HostCert
	}
	if err := cert.SignCert(rand.Reader, signer); err != nil {
		return result{}, err
	}
	return result{}, os.WriteFile(filepath.Join(work, "host-cert.pub"), ssh.MarshalAuthorizedKey(cert), 0o600)
}

func (f *fakeRunner) keygen(work, keyType, bits, passphrase, comment string) (result, error) {
	var (
		priv crypto.PrivateKey
		err  error
	)
	switch {
	case keyType == "ed25519":
		_, priv, err = ed25519.GenerateKey(rand.Reader)
	case keyType == "ecdsa" && bits == "256":
		priv, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case keyType == "ecdsa" && bits == "384":
		priv, err = ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	default:
		return result{}, errors.New("the fake ssh-keygen makes only ed25519, ecdsa 256 and ecdsa 384 keys")
	}
	if err != nil {
		return result{}, err
	}
	var block *pem.Block
	if passphrase == "" {
		block, err = ssh.MarshalPrivateKey(priv, comment)
	} else {
		block, err = ssh.MarshalPrivateKeyWithPassphrase(priv, comment, []byte(passphrase))
	}
	if err != nil {
		return result{}, err
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		return result{}, err
	}
	pub := append(bytes.TrimSuffix(ssh.MarshalAuthorizedKey(signer.PublicKey()), []byte("\n")), []byte(" "+comment+"\n")...)
	if err := os.WriteFile(filepath.Join(work, "key"), pem.EncodeToMemory(block), 0o600); err != nil {
		return result{}, err
	}
	return result{}, os.WriteFile(filepath.Join(work, "key.pub"), pub, 0o600)
}

var generatorInputs = []string{"keys", path.Join(hostJoinFamily, hostJoinRunFile)}

func newRoot(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	if err := os.CopyFS(filepath.Join(root, "keys"), os.DirFS("../keys")); err != nil {
		t.Fatal(err)
	}
	run, err := os.ReadFile(filepath.Join("..", hostJoinFamily, hostJoinRunFile))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, hostJoinFamily), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, hostJoinFamily, hostJoinRunFile), run, 0o600); err != nil { //nolint:gosec // G703: root is a test directory and the names are constants
		t.Fatal(err)
	}
	return root
}

func generate(t *testing.T, root string, f *fakeRunner, versions ...testvectors.Version) error {
	t.Helper()
	f.sshV["ci"], f.hashAlg["ci"] = "OpenSSH_10.0p2 Debian-7, OpenSSL 3\n", true
	versions = append(versions, testvectors.Version{ID: "OpenSSH_10.0p2", Service: "ci", HashAlg: true})
	g := &gen{root: root, compose: f, versions: versions, jobs: 4, scratch: t.TempDir(), writes: map[string][]byte{}}
	return g.generate(t.Context())
}

func tree(t *testing.T, root string) map[string]string {
	t.Helper()
	out := map[string]string{}
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		isInput := slices.ContainsFunc(generatorInputs, func(in string) bool { return strings.HasPrefix(p, filepath.Join(root, in)) })
		if err != nil || d.IsDir() || isInput {
			return err
		}
		b, err := os.ReadFile(p) //nolint:gosec // G304: a file under a test directory
		out[p] = string(b)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func familyTree(files map[string]string, root, family string) map[string]string {
	out := map[string]string{}
	for p, b := range files {
		if rel, ok := strings.CutPrefix(p, filepath.Join(root, family)+string(filepath.Separator)); ok {
			out[rel] = b
		}
	}
	return out
}

func TestGenerateOnlyAddsWhatIsMissingAndFillsNewVersions(t *testing.T) {
	v1 := testvectors.Version{ID: "OpenSSH_9.9p1", Service: "one", HashAlg: true}
	v2 := testvectors.Version{ID: "OpenSSH_8.4p1", Service: "two"}
	v3 := testvectors.Version{ID: "OpenSSH_10.3p1", Service: "three", HashAlg: true}
	f := &fakeRunner{
		sshV:    map[string]string{"one": "OpenSSH_9.9p1, OpenSSL 3\n", "two": "OpenSSH_8.4p1 Debian-5, OpenSSL 1\n", "three": "OpenSSH_10.3p1, OpenSSL 3\n"},
		hashAlg: map[string]bool{"one": true, "three": true},
	}
	root := newRoot(t)
	if err := generate(t, root, f, v1, v2); err != nil {
		t.Fatal(err)
	}
	cases, err := testvectors.LoadFS(os.DirFS(root), "sshsig")
	if err != nil {
		t.Fatal(err)
	}
	have := map[string]testvectors.Case{}
	for _, c := range cases {
		have[c.ID] = c
		if c.OpenSSH.Len() != 3 {
			t.Errorf("case %s has %d verdicts, want 1 for each of 3 versions", c.ID, c.OpenSSH.Len())
		}
	}
	for _, id := range []string{"ecdsa-p256-sha512-OpenSSH_9.9p1", "ecdsa-p256-sha256-OpenSSH_9.9p1", "ecdsa-p256-sha512-OpenSSH_8.4p1", "refusal-armor-crlf-line-ends"} {
		if _, ok := have[id]; !ok {
			t.Errorf("no case %s", id)
		}
	}
	if _, ok := have["ecdsa-p256-sha256-OpenSSH_8.4p1"]; ok {
		t.Error("a case with sha256 on a version that lacks -O hashalg")
	}

	for _, family := range []string{"bundle", "policydoc"} {
		docs, err := testvectors.LoadFS(os.DirFS(root), family)
		if err != nil {
			t.Fatal(err)
		}
		if len(docs) == 0 {
			t.Errorf("no case in %s", family)
		}
		for _, c := range docs {
			if c.OpenSSH.Len() != 0 || c.Source != "ssh-keygen" || len(c.File("sig")) == 0 || (c.Reason != "") != (c.Want == testvectors.Refuse) {
				t.Errorf("%s case %s: %d verdicts of OpenSSH, source %q, a signature of %d bytes, want %s with reason %q", family, c.ID, c.OpenSSH.Len(), c.Source, len(c.File("sig")), c.Want, c.Reason)
			}
		}
	}

	keys, err := testvectors.LoadFS(os.DirFS(root), "recoverykey")
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) != len(recoveryRows) {
		t.Errorf("recoverykey has %d cases, want %d", len(keys), len(recoveryRows))
	}
	for _, c := range keys {
		accepted := c.Want == testvectors.Accept && c.PublicKey != "" && c.Passphrase != "" && c.Reason == ""
		refused := c.Want == testvectors.Refuse && c.PublicKey == "" && c.Reason != ""
		if !accepted && !refused {
			t.Errorf("case %s: want %s with passphrase %q, public key %q and reason %q", c.ID, c.Want, c.Passphrase, c.PublicKey, c.Reason)
		}
	}
	_, runs, heads, err := auditCases()
	if err != nil {
		t.Fatal(err)
	}
	if audit, err := testvectors.LoadFS(os.DirFS(root), auditFamily); err != nil || len(audit) != len(runs)+len(heads) {
		t.Errorf("auditlog has %d cases and the load gave %v; want %d", len(audit), err, len(runs)+len(heads))
	}
	first := tree(t, root)

	signerCases, err := testvectors.LoadSignerFS(os.DirFS(root))
	if err != nil {
		t.Fatal(err)
	}
	rows, err := (&gen{root: root}).signerRows()
	if err != nil {
		t.Fatal(err)
	}
	if len(signerCases) != len(rows) {
		t.Errorf("signer has %d cases, want %d", len(signerCases), len(rows))
	}
	if pushCases, err := testvectors.LoadPushFS(os.DirFS(root)); err != nil || len(pushCases) == 0 {
		t.Errorf("the push family has %d cases and the load gave %v", len(pushCases), err)
	}
	other := newRoot(t)
	if err := generate(t, other, f, v1, v2); err != nil {
		t.Fatal(err)
	}
	otherTree := tree(t, other)
	for _, family := range []string{signerFamily, testvectors.RevocationFamily} {
		one, two := familyTree(first, root, family), familyTree(otherTree, other, family)
		if family == testvectors.RevocationFamily {
			bySync := func(p, _ string) bool { return strings.HasSuffix(p, "-by-"+revSync+".sig") }
			maps.DeleteFunc(one, bySync)
			maps.DeleteFunc(two, bySync)
		}
		if len(one) == 0 || !mapsEqual(one, two) {
			t.Errorf("2 fresh roots hold the %s family differently: %d files and %d files", family, len(one), len(two))
		}
	}

	if err := generate(t, root, f, v1, v2); err != nil {
		t.Fatal(err)
	}
	if second := tree(t, root); !mapsEqual(first, second) {
		t.Error("a rerun on a complete corpus changed the tree")
	}

	if err := generate(t, root, f, v1, v2, v3); err != nil {
		t.Fatal(err)
	}
	third := tree(t, root)
	for p, b := range first {
		if strings.HasSuffix(p, "manifest.json") {
			continue
		}
		if third[p] != b {
			t.Errorf("%s changed when a version was added", p)
		}
	}
	cases, err = testvectors.LoadFS(os.DirFS(root), "sshsig")
	if err != nil {
		t.Fatal(err)
	}
	var added bool
	for _, c := range cases {
		if c.OpenSSH.Len() != 4 {
			t.Errorf("case %s has %d verdicts, want 4", c.ID, c.OpenSSH.Len())
		}
		added = added || c.ID == "ed25519-sha256-OpenSSH_10.3p1"
	}
	if !added {
		t.Error("no case for the new version")
	}
}

func mapsEqual(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}

func TestGenerateLeavesNoFileWhenAContainerFails(t *testing.T) {
	v := testvectors.Version{ID: "OpenSSH_9.9p1", Service: "one", HashAlg: true}
	f := &fakeRunner{sshV: map[string]string{"one": "OpenSSH_9.9p1, OpenSSL 3\n"}, hashAlg: map[string]bool{"one": true}}
	root := newRoot(t)
	f.failAfter = 4
	if err := generate(t, root, f, v); err == nil {
		t.Fatal("generate succeeded with a container that could not start")
	}
	if got := tree(t, root); len(got) != 0 {
		t.Errorf("a failed run left %d files", len(got))
	}
}

func TestGenerateWritesTheManifestAfterEveryFile(t *testing.T) {
	v := testvectors.Version{ID: "OpenSSH_9.9p1", Service: "one", HashAlg: true}
	f := &fakeRunner{sshV: map[string]string{"one": "OpenSSH_9.9p1, OpenSSL 3\n"}, hashAlg: map[string]bool{"one": true}}
	root := newRoot(t)
	if err := os.MkdirAll(filepath.Join(root, "sshsig"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "sshsig", "sig"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := generate(t, root, f, v); err == nil {
		t.Fatal("generate succeeded with a file in the way")
	}
	if _, err := os.Stat(filepath.Join(root, "sshsig", "manifest.json")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("a manifest was written although a file was not: %v", err)
	}
}
