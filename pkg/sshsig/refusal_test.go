package sshsig

import (
	"bytes"
	"cmp"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"errors"
	"fmt"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

type openSSHVerdict int

const (
	sshRefuses openSSHVerdict = iota
	sshAccepts
	sshNotRun
)

type refusal struct {
	name             string
	key              ssh.PublicKey
	keys             []ssh.PublicKey
	namespace        string
	emptyNamespace   bool
	opensshNamespace string
	msg, sig         []byte
	goErr            error
	ssh              openSSHVerdict
	why              string
	dualErr          error
	keygen           string
	countRuns        bool
	runs             int
	keygenBody       string
	dualText         string
	wantKeys         int
	wantNamespace    string
	namespaceErr     error
	sigs             [][]byte
	need             int
	alsoErr          error
	mutateMsg        bool
}

func TestEveryRefusalHasASentinelAndOpenSSHsVerdict(t *testing.T) {
	ed, stranger := ed25519Signer(t), ed25519Signer(t)
	ec := keyKinds[1].generate(t)
	msg := []byte("refusal table")
	good := mustSign(t, ed, msg)

	dual := newTestVerifier(t)
	var rows []refusal
	add := func(r refusal) {
		if r.key == nil {
			r.key = ed.PublicKey()
		}
		if r.namespace == "" && !r.emptyNamespace {
			r.namespace = testNamespace
		}
		if r.msg == nil {
			r.msg = msg
		}
		rows = append(rows, r)
	}
	const noKey = "no real key of this type to give ssh-keygen."
	stub := func(typ string) (ssh.PublicKey, []byte) {
		k := stubKey{typ}
		return k, forge(t, stubSigner{k, &ssh.Signature{Format: typ, Blob: []byte{1}}}, msg, forgery{})
	}
	dssKey, dssSig := stub("ssh-dss")
	certKey, certSig := stub("ssh-ed25519-cert-v01@openssh.com")

	add(refusal{name: "ssh-keygen refuses what Go accepts", sig: good, ssh: sshAccepts, dualErr: ErrOpenSSHRefused,
		keygen:   standInKeygen(t, `[ "$in" = "refusal table" ] && { echo "Could not verify signature."; echo "stand-in refusal" >&2; exit 255; }`),
		dualText: "stand-in refusal"})

	second, third := ed25519Signer(t), ed25519Signer(t)
	keysOf := func(signers ...ssh.Signer) []ssh.PublicKey {
		var out []ssh.PublicKey
		for _, s := range signers {
			out = append(out, s.PublicKey())
		}
		return out
	}
	both, all3 := keysOf(ed, second), keysOf(ed, second, third)
	secondSig := mustSign(t, second, msg)
	sigList := func(name string, keys []ssh.PublicKey, need int, sigs [][]byte, goErr error) refusal {
		return refusal{name: name, keys: keys, need: need, sigs: sigs, goErr: goErr, ssh: sshNotRun, why: listWhy}
	}
	// The signature is made for the namespace that is refused, so that a verifier that skipped the form check would
	// accept it and start ssh-keygen.
	const badNamespace = `tilism" cert-authority "x`
	lr := sigList("a namespace that cannot be written into an allowed_signers file, so ssh-keygen is not started", both, 1,
		[][]byte{forge(t, ed, msg, forgery{Namespace: ptr(badNamespace)})}, ErrNamespace)
	lr.namespace, lr.countRuns = badNamespace, true
	add(lr)
	lr = sigList("control: 2 signatures by 2 trusted keys, 2 needed", both, 2, [][]byte{good, secondSig}, nil)
	add(lr)
	lr = sigList("2 trusted signatures and 1 by an unknown key, 2 needed, so the stray one is ignored", both, 2, [][]byte{good, mustSign(t, stranger, msg), secondSig}, nil)
	add(lr)
	thirdSig := mustSign(t, third, msg)
	lr = sigList("3 trusted signatures, 2 needed, so all 3 keys come back and ssh-keygen checks all 3", all3, 2, [][]byte{good, secondSig, thirdSig}, nil)
	lr.countRuns, lr.runs, lr.wantKeys = true, 3, 3
	add(lr)
	thirdKey := strings.Fields(string(ssh.MarshalAuthorizedKey(third.PublicKey())))[1]
	lr = sigList("a third trusted signature that only ssh-keygen refuses sinks a list that needs 2", all3, 2, [][]byte{good, secondSig, thirdSig}, ErrOpenSSHRefused)
	lr.countRuns, lr.runs = true, 3
	lr.keygenBody = `grep -q ` + thirdKey + ` "$4" && { echo "Could not verify signature."; exit 255; }`
	add(lr)
	lr = sigList("1 trusted signature and 1 by an unknown key, 2 needed, so ssh-keygen is not started", both, 2, [][]byte{good, mustSign(t, stranger, msg)}, ErrQuorum)
	lr.alsoErr, lr.countRuns = ErrUntrustedKey, true
	add(lr)
	lr = sigList("a signature by an unknown key in another namespace is ignored, so the list falls short with ErrQuorum and not ErrNamespace", both, 2,
		[][]byte{good, forge(t, stranger, msg, forgery{Namespace: ptr("tlmaccess-other")})}, ErrQuorum)
	lr.alsoErr, lr.countRuns = ErrUntrustedKey, true
	add(lr)
	lr = sigList("a trusted signature that Go refuses sinks the list, and ssh-keygen is not started", both, 1, [][]byte{good, mustSign(t, second, []byte("another message"))}, ErrBadSignature)
	lr.countRuns = true
	add(lr)
	lr = sigList("the caller changes the message after Go has verified it", both, 1, [][]byte{good}, nil)
	lr.mutateMsg = true
	add(lr)
	add(sigList("a need of 0", both, 0, [][]byte{good}, ErrQuorum))
	add(sigList("no signatures", both, 1, [][]byte{}, ErrSignatureCount))
	add(sigList("17 signatures", both, 1, slices.Repeat([][]byte{good}, MaxSignatures+1), ErrSignatureCount))
	add(sigList("2 signatures by 1 key, the first with a hash algorithm that is not allowed, so duplicates are refused before anything is hashed",
		both, 1, [][]byte{forge(t, ed, msg, forgery{HashAlg: ptr("sha384")}), good}, ErrDuplicateSigner))
	edTwin := fixedSigner{skTwinOf(t, ed.PublicKey()), &ssh.Signature{Format: ssh.KeyAlgoSKED25519, Blob: []byte{1}, Rest: make([]byte, skFieldsLen)}}
	ecTwin := fixedSigner{skTwinOf(t, ec.PublicKey()), &ssh.Signature{Format: ssh.KeyAlgoSKECDSA256, Blob: []byte{1}, Rest: make([]byte, skFieldsLen)}}
	add(sigList("an Ed25519 key and its FIDO twin count as 1 signer", append(keysOf(ed, ec), edTwin.pub), 2,
		[][]byte{good, forge(t, edTwin, msg, forgery{})}, ErrDuplicateSigner))
	add(sigList("an ECDSA key and its FIDO twin count as 1 signer", append(keysOf(ed, ec), ecTwin.pub), 2,
		[][]byte{forge(t, ec, msg, forgery{}), forge(t, ecTwin, msg, forgery{})}, ErrDuplicateSigner))

	add(refusal{name: "asked for an empty namespace, and Namespace refuses a signature that names one", emptyNamespace: true, opensshNamespace: testNamespace,
		sig: forge(t, ed, msg, forgery{Namespace: ptr("")}), goErr: ErrNamespace, namespaceErr: ErrNamespace})

	add(refusal{name: "Namespace reads a good signature", sig: good, ssh: sshAccepts, wantNamespace: testNamespace})
	add(refusal{name: "Namespace refuses text that is not armor", sig: []byte("not a signature"), goErr: ErrArmor, namespaceErr: ErrArmor})
	add(refusal{name: "Namespace refuses a blob of version 2", sig: forge(t, ed, msg, forgery{Version: ptr(uint32(2))}), goErr: ErrFormat, namespaceErr: ErrFormat})
	add(refusal{name: "signed by a key that is not trusted, and ssh-keygen is not started for it", sig: mustSign(t, stranger, msg),
		goErr: ErrUntrustedKey, countRuns: true})
	add(refusal{name: "a nil key in the trusted list", keys: []ssh.PublicKey{nil}, sig: good, goErr: ErrUntrustedKey, ssh: sshNotRun, why: "ssh-keygen takes a file of keys, which has no nil."})

	add(refusal{name: "an ssh-dss key", key: dssKey, sig: dssSig, goErr: ErrSignatureAlgorithm, ssh: sshNotRun, why: noKey})
	// A key nobody trusts reaches the check through Prune, so its size is the uploader's choice. Its signature is junk:
	// the refusal must come from the size, before any RSA work.
	modulus := new(big.Int).Lsh(big.NewInt(1), maxRSABits)
	bigKey, err := ssh.NewPublicKey(&rsa.PublicKey{N: modulus.Add(modulus, big.NewInt(1)), E: 65537})
	if err != nil {
		t.Fatal(err)
	}
	add(refusal{name: "an RSA key over 16384 bits", key: bigKey,
		sig:   forge(t, stubSigner{bigKey, &ssh.Signature{Format: ssh.KeyAlgoRSASHA512, Blob: []byte{1}}}, msg, forgery{}),
		goErr: ErrFormat, ssh: sshRefuses})
	add(refusal{name: "a certificate as the key", key: certKey, sig: certSig, goErr: ErrSignatureAlgorithm, ssh: sshNotRun, why: noKey})

	rows = append(rows, corpusRefusals(t)...)

	runLog := filepath.Join(t.TempDir(), "keygen-runs")
	for i, row := range rows {
		t.Run(row.name, func(t *testing.T) { checkRefusal(t, dual, row, runLog+strconv.Itoa(i)) })
	}
}

func checkRefusal(t *testing.T, dual *OpenSSHVerifier, row refusal, runLog string) {
	t.Helper()
	keys := row.keys
	if keys == nil {
		keys = []ssh.PublicKey{row.key}
	}
	verifier, runs := dual, func() int { return 0 }
	if row.countRuns || row.keygenBody != "" {
		body := row.keygenBody
		if row.countRuns {
			body = "echo run >> " + runLog + "\n" + body
		}
		verifier = newVerifierFor(t, standInKeygen(t, body))
		runs = func() int { return strings.Count(readOrEmpty(t, runLog), "run") }
	}
	started := runs()
	defer func() {
		if row.countRuns && runs()-started != row.runs {
			t.Errorf("ssh-keygen was started %d times, want %d", runs()-started, row.runs)
		}
	}()
	if row.sigs != nil {
		checkList(t, verifier, row, keys)
		return
	}
	if _, err := Verify(keys, row.namespace, row.msg, row.sig); !errors.Is(err, row.goErr) {
		t.Errorf("Verify: got %v, want %v", err, row.goErr)
	}
	if row.wantNamespace != "" || row.namespaceErr != nil {
		if ns, err := Namespace(row.sig); ns != row.wantNamespace || !errors.Is(err, row.namespaceErr) {
			t.Errorf("Namespace: got %q and %v, want %q and %v", ns, err, row.wantNamespace, row.namespaceErr)
		}
	}
	wantWhy := row.ssh == sshNotRun || (row.goErr != nil && row.ssh != sshRefuses)
	if wantWhy != (row.why != "") {
		t.Errorf("a row where Go refuses and ssh-keygen accepts, or ssh-keygen is not run, says why, and no other row does (why = %q)", row.why)
	}
	wantDual := row.dualErr
	if row.keygen != "" {
		verifier = newVerifierFor(t, row.keygen)
	}
	if wantDual == nil {
		wantDual = row.goErr
	}
	dualKey, dualErr := verifier.Verify(t.Context(), keys, row.namespace, row.msg, row.sig)
	if !errors.Is(dualErr, wantDual) || (wantDual == nil) != dualKey.ok {
		t.Errorf("OpenSSHVerifier.Verify: got %v (verified %v), want %v", dualErr, dualKey.ok, wantDual)
	}
	if !strings.Contains(fmt.Sprint(dualErr), row.dualText) {
		t.Errorf("OpenSSHVerifier.Verify: %v does not carry what ssh-keygen wrote, %q", dualErr, row.dualText)
	}
	if row.ssh == sshNotRun {
		return
	}
	ns := row.namespace
	if row.opensshNamespace != "" {
		ns = row.opensshNamespace
	}
	err := opensshVerify(t, row.key, ns, row.msg, row.sig)
	if (err == nil) != (row.ssh == sshAccepts) {
		t.Errorf("ssh-keygen accepts = %v, the table says %v (%v)", err == nil, row.ssh == sshAccepts, err)
	}
}

const listWhy = "ssh-keygen is given one signature at a time, and a list is a question for VerifyAll alone."

type fixedSigner struct {
	pub ssh.PublicKey
	sig *ssh.Signature
}

func (s fixedSigner) PublicKey() ssh.PublicKey                       { return s.pub }
func (s fixedSigner) Sign(io.Reader, []byte) (*ssh.Signature, error) { return s.sig, nil }

func skTwinOf(t *testing.T, pk ssh.PublicKey) ssh.PublicKey {
	t.Helper()
	var wire []byte
	switch k := pk.(ssh.CryptoPublicKey).CryptoPublicKey().(type) {
	case ed25519.PublicKey:
		wire = append(lenPrefixed([]byte(ssh.KeyAlgoSKED25519)), lenPrefixed(k)...)
	case *ecdsa.PublicKey:
		point, err := k.ECDH()
		if err != nil {
			t.Fatal(err)
		}
		wire = append(append(lenPrefixed([]byte(ssh.KeyAlgoSKECDSA256)), lenPrefixed([]byte("nistp256"))...), lenPrefixed(point.Bytes())...)
	default:
		t.Fatalf("no FIDO twin for %T", k)
	}
	twin, err := ssh.ParsePublicKey(append(wire, lenPrefixed([]byte(skApplication))...))
	if err != nil {
		t.Fatal(err)
	}
	return twin
}

type mutatingKey struct {
	ssh.PublicKey
	msg      []byte
	verified *bool
}

func (k mutatingKey) Verify(data []byte, sig *ssh.Signature) error {
	*k.verified = true
	return k.PublicKey.Verify(data, sig)
}

func (k mutatingKey) Marshal() []byte {
	if *k.verified {
		k.msg[0] = '!'
	}
	return k.PublicKey.Marshal()
}

func checkList(t *testing.T, v *OpenSSHVerifier, row refusal, keys []ssh.PublicKey) {
	t.Helper()
	passed, goHalfErr := CheckAll(keys, row.namespace, append([]byte(nil), row.msg...), row.sigs, row.need)
	sshOnly := errors.Is(row.goErr, ErrOpenSSHRefused) || errors.Is(row.goErr, ErrCannotVerify)
	switch {
	case row.goErr == nil || sshOnly:
		want := cmp.Or(row.wantKeys, row.need)
		if sshOnly {
			want = row.runs
		}
		if goHalfErr != nil || passed != want {
			t.Errorf("CheckAll: got %d and %v, want %d and no error", passed, goHalfErr, want)
		}
	case !errors.Is(goHalfErr, row.goErr) || (row.alsoErr != nil && !errors.Is(goHalfErr, row.alsoErr)) || passed != 0:
		t.Errorf("CheckAll: got %d and %v, want 0 and %v and %v", passed, goHalfErr, row.goErr, row.alsoErr)
	}
	given := append([]byte(nil), row.msg...)
	if row.mutateMsg {
		verified := false
		keys = []ssh.PublicKey{mutatingKey{keys[0], given, &verified}}
	}
	got, err := v.VerifyAll(t.Context(), keys, row.namespace, given, row.sigs, row.need)
	if !errors.Is(err, row.goErr) || (row.alsoErr != nil && !errors.Is(err, row.alsoErr)) || (row.goErr == nil) != got.ok {
		t.Fatalf("VerifyAll: got %v (verified %v), want %v and %v", err, got.ok, row.goErr, row.alsoErr)
	}
	if !sshOnly && goHalfErr != nil && (err == nil || goHalfErr.Error() != err.Error()) {
		t.Errorf("CheckAll says %q, VerifyAll says %v", goHalfErr, err)
	}
	if err != nil {
		return
	}
	given[0] ^= 0xff
	got.Message()[0] ^= 0xff
	got.Keys()[0] = nil
	wantKeys := cmp.Or(row.wantKeys, row.need)
	if !bytes.Equal(got.Message(), row.msg) || got.Namespace() != row.namespace || len(got.Keys()) != wantKeys || got.Keys()[0] == nil {
		t.Errorf("Verified holds message %q, namespace %q and %d keys, want %q, %q and %d",
			got.Message(), got.Namespace(), len(got.Keys()), row.msg, row.namespace, wantKeys)
	}
}

func readOrEmpty(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path) //nolint:gosec // G304: a path inside t.TempDir()
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	return string(b)
}
