package cahosted

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"path/filepath"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/daemon"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/internal/sigdoc"
	"github.com/tilism-labs/tilism-access/internal/sshsigtest"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

const (
	adminA, adminB, stranger, pendingKey, otherCA, vendorRelay = 1, 2, 3, 4, 5, 6
)

func signerN(n int) ssh.Signer {
	seed := sha256.Sum256(binary.BigEndian.AppendUint32([]byte("tlmaccess cahosted test key "), uint32(n))) //nolint:gosec // n is a small test number
	s, err := ssh.NewSignerFromKey(ed25519.NewKeyFromSeed(seed[:]))
	if err != nil {
		panic(err)
	}
	return s
}

func lineN(n int) string { return lineOf(signerN(n).PublicKey()) }

type version struct {
	admins   []int
	signers  []int
	ca       int
	caLine   string
	operator string
	host     string
	relay    int
}

var hosted = version{ca: pendingKey}

func chain(t *testing.T, versions ...version) []policydoc.Signed {
	t.Helper()
	var out []policydoc.Signed
	previous := ""
	for i, v := range versions {
		admins := orOne(v.admins, adminA)
		keys := make([]policydoc.AdminKey, 0, len(admins))
		for _, n := range admins {
			keys = append(keys, policydoc.AdminKey{Key: lineN(n), Label: fmt.Sprintf("laptop-%d", n), Kind: "software"})
		}
		d := policydoc.Doc{
			Tenant: tenantN(1), Version: uint64(i + 1), Previous: previous, Expires: 2_000_000_000,
			AdminKeys: policydoc.NewList(keys...), AdminThreshold: uint64(len(admins)),
			RoutineCA: orStr(v.caLine, lineN(v.ca)), RoutineCAOperator: v.operator,
			CAHost: policydoc.CAHost{Name: orStr(v.host, names.HostedCAHost), RelayKey: lineN(orInt(v.relay, vendorRelay))},
			Hosts:  entries(t, policydoc.Entry[policydoc.Host]{Name: "s1", Value: policydoc.Host{Target: "aaraj@s1.example.test"}}),
			Agents: entries(t, policydoc.Entry[policydoc.Agent]{Name: "agent-m", Value: policydoc.Agent{Key: lineN(stranger)}}),
			Roles:  entries(t, policydoc.Entry[policydoc.Role]{Name: "deploy", Value: policydoc.Role{Account: "deploy"}}),
			Grants: policydoc.NewList(policydoc.Grant{Who: "agent-m", As: "deploy", On: "s1", TTL: 1800}),
		}
		raw, err := policydoc.Encode(&d)
		if err != nil {
			t.Fatalf("version %d: %v", i+1, err)
		}
		var sigs [][]byte
		for _, n := range orOne(v.signers, adminA) {
			sig, err := sshsig.Sign(signerN(n), policydoc.Namespace, raw)
			if err != nil {
				t.Fatal(err)
			}
			sigs = append(sigs, sig)
		}
		out = append(out, policydoc.Signed{Doc: raw, Sigs: sigs})
		previous = policydoc.Hash(raw)
	}
	return out
}

func entries[V any](t *testing.T, pairs ...policydoc.Entry[V]) policydoc.Entries[V] {
	t.Helper()
	e, err := policydoc.NewEntries(pairs...)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func orOne(s []int, d int) []int {
	if len(s) == 0 {
		return []int{d}
	}
	return s
}

func orStr(s, d string) string {
	if s == "" {
		return d
	}
	return s
}

func orInt(n, d int) int {
	if n == 0 {
		return d
	}
	return n
}

func fetchOf(docs []policydoc.Signed, calls *int) policydoc.Fetch {
	return func(_ context.Context, v uint64) (policydoc.Signed, bool, error) {
		*calls++
		if v < 1 || v > uint64(len(docs)) {
			return policydoc.Signed{}, false, nil
		}
		return docs[v-1], true, nil
	}
}

func newVerifier(t *testing.T) sigdoc.Verifier {
	t.Helper()
	v, err := daemon.OpenVerifier(t.Context(), filepath.Join(sshsigtest.ScratchDir(t), "verifier"))
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func wantFor(admins ...int) Want {
	a := policydoc.Anchor{Threshold: len(admins)}
	for _, n := range admins {
		a.Keys = append(a.Keys, lineN(n))
	}
	return Want{Anchor: a, Key: signerN(pendingKey).PublicKey(), Relay: signerN(vendorRelay).PublicKey()}
}

func TestFindTakesTheFirstVersionThatMakesTheKeyCurrent(t *testing.T) {
	stray := func(v version) version { v.signers = []int{stranger}; return v }
	otherAdmins := func(v version) version { v.admins = []int{adminA, adminB}; return v }
	old := func(n int) []version {
		out := []version{hosted}
		for range n {
			out = append(out, stray(hosted))
		}
		return out
	}
	for _, row := range []struct {
		name     string
		versions []version
		want     Want
		head     uint64
		found    uint64
	}{
		{"the head names the key", []version{hosted}, wantFor(adminA), 0, 1},
		{"a head that changed the admin keys is walked past", []version{hosted, otherAdmins(hosted)}, wantFor(adminA), 0, 1},
		{"a head that no anchor key signed is walked past", []version{hosted, stray(hosted)}, wantFor(adminA), 0, 1},
		{"a version that names another key ends the walk", []version{hosted, {ca: otherCA}}, wantFor(adminA), 0, 0},
		{"a customer-run CA is no hosted CA", []version{{ca: pendingKey, operator: names.OperatorCustomer}}, wantFor(adminA), 0, 0},
		{"a ca_host with another name is no hosted CA", []version{{ca: pendingKey, host: "ca.example.test"}}, wantFor(adminA), 0, 0},
		{"a ca_host with another relay key is no hosted CA", []version{{ca: pendingKey, relay: otherCA}}, wantFor(adminA), 0, 0},
		{"a quorum that 1 of 2 anchor keys does not make", []version{{ca: pendingKey, admins: []int{adminA, adminB}}}, wantFor(adminA, adminB), 0, 0},
		{"a version that the coordinator does not hold", []version{hosted}, wantFor(adminA), 3, 0},
		{"the key named 64 versions below the head", old(64), wantFor(adminA), 0, 1},
		{"the key named 65 versions below the head", old(65), wantFor(adminA), 0, 0},
	} {
		t.Run(row.name, func(t *testing.T) {
			docs := chain(t, row.versions...)
			head := row.head
			if head == 0 {
				head = uint64(len(docs))
			}
			calls := 0
			a, ok, err := Find(t.Context(), newVerifier(t), fetchOf(docs, &calls), row.want, head, epoch)
			if err != nil || (row.found != 0) != ok || a.Version != row.found {
				t.Errorf("Find = %+v, %v, %v; want version %d", a, ok, err, row.found)
			}
			if ok && a.Hash != policydoc.Hash(docs[row.found-1].Doc) {
				t.Errorf("the anchor's hash is %s, want the hash of version %d", a.Hash, row.found)
			}
		})
	}
}

// A failed fetch must not read as a head that names no key, which the store would remember as tried.
func TestFindGivesNoVerdictWhenAFetchFails(t *testing.T) {
	errDown := errors.New("the coordinator is down")
	fetch := func(context.Context, uint64) (policydoc.Signed, bool, error) {
		return policydoc.Signed{}, false, errDown
	}
	if _, ok, err := Find(t.Context(), newVerifier(t), fetch, wantFor(adminA), 1, epoch); ok || !errors.Is(err, errDown) {
		t.Errorf("Find = %v, %v; want no document and %v", ok, err, errDown)
	}
}
