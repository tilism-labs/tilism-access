package held

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/host/spool/wire"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

const (
	tenant      = "0b1f4c9e-7a3d-4e52-9c86-3d2a1f0e5b74"
	otherTenant = "1c2f5d0f-8b4e-4f63-8d97-4e3b2a1f6c85"
)

func newKeyLine(t *testing.T) string {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	k, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k)))
}

func grantsEntry(t *testing.T, tenantID, server string, version uint64) *commonv1.Entry {
	t.Helper()
	g := bundle.Grants{Tenant: tenantID, Server: server, Version: version, Expires: 2_000_000_000,
		AdminKeys: bundle.NewList(newKeyLine(t)), AdminThreshold: 1}
	if version > 1 {
		g.Previous = "sha256:" + strings.Repeat("0", 64)
	}
	_, raw, err := bundle.NewGrantsDraft(g)
	if err != nil {
		t.Fatal(err)
	}
	return &commonv1.Entry{Object: raw, Sigs: [][]byte{[]byte("sig-" + strconv.FormatUint(version, 10))}}
}

func armoredSig(t *testing.T, namespace string, msg []byte) []byte {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := sshsig.Sign(signer, namespace, msg)
	if err != nil {
		t.Fatal(err)
	}
	return sig
}

func recordEntry(t *testing.T, tenantID, scope string, ts uint64) *commonv1.Entry {
	t.Helper()
	_, raw, err := bundle.NewRevocationDraft(bundle.KindRevokeOwner, bundle.Revocation{
		Tenant: tenantID, Role: "owner", Scope: scope, TS: ts, Add: bundle.NewList(bundle.Target{Key: newKeyLine(t)})})
	if err != nil {
		t.Fatal(err)
	}
	return &commonv1.Entry{Object: raw, Sigs: [][]byte{armoredSig(t, bundle.NamespaceRevokeOwner, raw)}}
}

func headOf(t *testing.T, tenantID string, servers ...string) policydoc.Doc {
	t.Helper()
	pairs := make([]policydoc.Entry[policydoc.Host], len(servers))
	for i, s := range servers {
		pairs[i] = policydoc.Entry[policydoc.Host]{Name: s}
	}
	hosts, err := policydoc.NewEntries(pairs...)
	if err != nil {
		t.Fatal(err)
	}
	return policydoc.Doc{Tenant: tenantID, Hosts: hosts}
}

func envelopeOf(t *testing.T, kind wire.Kind, e *commonv1.Entry) []byte {
	t.Helper()
	raw, err := encode(kind, e)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func put(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func grantsPath(state, server, name string) string {
	return filepath.Join(state, dirName, grantsName, server, name)
}

func recordPath(state, name string) string { return filepath.Join(state, dirName, recordsName, name) }

func mustKeep(t *testing.T, state string, head policydoc.Doc, docs ...*commonv1.Entry) {
	t.Helper()
	if err := KeepGrants(state, head, docs); err != nil {
		t.Fatal(err)
	}
}

func mustLoad(t *testing.T, state, server string) (Chain, []Skipped) {
	t.Helper()
	c, skipped, err := Load(state, tenant, server)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	return c, skipped
}

func versions(c Chain) (out []uint64) {
	for _, d := range c.Grants {
		out = append(out, d.Version)
	}
	return out
}

func tsOf(c Chain) (out []uint64) {
	for _, r := range c.Records {
		out = append(out, r.TS)
	}
	return out
}

func TestLoadGivesAServerItsChainAndItsRecordsOldestFirst(t *testing.T) {
	state := t.TempDir()
	head := headOf(t, tenant, "web1", "db1")
	d3, d1, d2, other := grantsEntry(t, tenant, "web1", 3), grantsEntry(t, tenant, "web1", 1), grantsEntry(t, tenant, "web1", 2), grantsEntry(t, tenant, "db1", 1)
	mustKeep(t, state, head, d3, d1, d2, other)
	for _, e := range []*commonv1.Entry{
		recordEntry(t, tenant, "tenant", 30), recordEntry(t, tenant, "tenant", 10), recordEntry(t, tenant, "tenant", 5),
	} {
		if err := KeepRecord(state, e); err != nil {
			t.Fatal(err)
		}
	}
	c, skipped := mustLoad(t, state, "web1")
	if len(skipped) != 0 {
		t.Errorf("Load skipped %v, want nothing", skipped)
	}
	if got := versions(c); !slices.Equal(got, []uint64{1, 2, 3}) {
		t.Errorf("the documents are %v, want versions 1, 2, 3 oldest first", got)
	}
	if got := tsOf(c); !slices.Equal(got, []uint64{5, 10, 30}) {
		t.Errorf("the records are %v, want all 3 of the tenant, by ts: 5, 10, 30", got)
	}
	d := c.Grants[1]
	env, err := wire.Parse(d.Line)
	if err != nil || env.Kind != wire.KindGrants || !bytes.Equal(env.Object, d2.GetObject()) || !bytes.Equal(env.Sigs[0], d2.Sigs[0]) {
		t.Errorf("the line of version 2 is not the envelope of what was kept: %v", err)
	}
	if d.Hash != bundle.RecordID(d2.GetObject()) || d.Previous != "sha256:"+strings.Repeat("0", 64) || c.Grants[0].Previous != "" {
		t.Errorf("version 2 has hash %q and previous %q, and version 1 previous %q", d.Hash, d.Previous, c.Grants[0].Previous)
	}
}

func TestLoadSkipsWhatIsNotThisServersAndLoadsTheRest(t *testing.T) {
	v2 := func(raw []byte) []byte { return bytes.Replace(raw, []byte(`"v":1`), []byte(`"v":2`), 1) }
	tests := []struct {
		name string
		put  func(t *testing.T, state string) string
	}{
		{"a document of another tenant", func(t *testing.T, state string) string {
			p := grantsPath(state, "web1", "2.json")
			put(t, p, envelopeOf(t, wire.KindGrants, grantsEntry(t, otherTenant, "web1", 2)))
			return p
		}},
		{"a document of another server", func(t *testing.T, state string) string {
			p := grantsPath(state, "web1", "2.json")
			put(t, p, envelopeOf(t, wire.KindGrants, grantsEntry(t, tenant, "db1", 2)))
			return p
		}},
		{"a document whose version is not its name's", func(t *testing.T, state string) string {
			p := grantsPath(state, "web1", "2.json")
			put(t, p, envelopeOf(t, wire.KindGrants, grantsEntry(t, tenant, "web1", 5)))
			return p
		}},
		{"a document that is no envelope", func(t *testing.T, state string) string {
			p := grantsPath(state, "web1", "2.json")
			put(t, p, []byte("not an envelope"))
			return p
		}},
		{"an envelope whose v is not 1", func(t *testing.T, state string) string {
			p := grantsPath(state, "web1", "2.json")
			put(t, p, v2(envelopeOf(t, wire.KindGrants, grantsEntry(t, tenant, "web1", 2))))
			return p
		}},
		{"a grants document in an envelope that says it is a record", func(t *testing.T, state string) string {
			p := grantsPath(state, "web1", "2.json")
			e := grantsEntry(t, tenant, "web1", 2)
			raw, err := wire.Encode(wire.Envelope{Build: "v0.1.0", Kind: wire.KindRevocation, Object: e.GetObject(), Sigs: e.GetSigs()})
			if err != nil {
				t.Fatal(err)
			}
			put(t, p, raw)
			return p
		}},
		{"a name that is no version", func(t *testing.T, state string) string {
			p := grantsPath(state, "web1", "02.json")
			put(t, p, envelopeOf(t, wire.KindGrants, grantsEntry(t, tenant, "web1", 2)))
			return p
		}},
		{"a link to a document", func(t *testing.T, state string) string {
			target := filepath.Join(t.TempDir(), "elsewhere.json")
			put(t, target, envelopeOf(t, wire.KindGrants, grantsEntry(t, tenant, "web1", 2)))
			p := grantsPath(state, "web1", "2.json")
			if err := os.Symlink(target, p); err != nil {
				t.Fatal(err)
			}
			return p
		}},
		{"a record of another tenant", func(t *testing.T, state string) string {
			e := recordEntry(t, otherTenant, "tenant", 7)
			p := recordPath(state, recordName(bundle.RecordID(e.GetObject())))
			put(t, p, envelopeOf(t, wire.KindRevocation, e))
			return p
		}},
		{"a record under a name that is not its ID", func(t *testing.T, state string) string {
			p := recordPath(state, recordName(bundle.RecordID([]byte("another record"))))
			put(t, p, envelopeOf(t, wire.KindRevocation, recordEntry(t, tenant, "tenant", 7)))
			return p
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			state := t.TempDir()
			mustKeep(t, state, headOf(t, tenant, "web1"), grantsEntry(t, tenant, "web1", 1))
			for ts := uint64(1); ts <= 2; ts++ {
				if err := KeepRecord(state, recordEntry(t, tenant, "tenant", ts)); err != nil {
					t.Fatal(err)
				}
			}
			bad := tc.put(t, state)
			c, skipped := mustLoad(t, state, "web1")
			if got := versions(c); !slices.Equal(got, []uint64{1}) || len(c.Records) != 2 {
				t.Errorf("Load took versions %v and %d records, want version 1 and the 2 good records", got, len(c.Records))
			}
			if len(skipped) != 1 || skipped[0].File != bad || skipped[0].Why == nil {
				t.Errorf("Load skipped %+v, want only %s, named with its reason", skipped, bad)
			}
		})
	}
}

func TestLoadReadsNoMoreOfAFileThanTheCapOfItsKind(t *testing.T) {
	state := t.TempDir()
	put(t, grantsPath(state, "web1", "1.json"), bytes.Repeat([]byte("x"), wire.GrantsCap+1))
	e := recordEntry(t, tenant, "tenant", 7)
	put(t, recordPath(state, recordName(bundle.RecordID(e.GetObject()))), bytes.Repeat([]byte("x"), wire.RecordCap+1))
	_, skipped := mustLoad(t, state, "web1")
	if len(skipped) != 2 {
		t.Fatalf("Load skipped %+v, want the document and the record", skipped)
	}
	for _, s := range skipped {
		if !errors.Is(s.Why, localstate.ErrTooLarge) {
			t.Errorf("%s was skipped for %v, want a file over its cap", s.File, s.Why)
		}
	}
}

func TestLoadRefusesANameThatIsNoServerOrTenant(t *testing.T) {
	state := t.TempDir()
	put(t, filepath.Join(state, dirName, "x", "1.json"), []byte("a file outside the grants directory"))
	for _, tc := range []struct{ name, tenant, server string }{
		{"a server that climbs out of the store", tenant, "../x"},
		{"a server in capitals, which another spelling of a host would reach", tenant, "WEB1"},
		{"no tenant", "", "web1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, _, err := Load(state, tc.tenant, tc.server); err == nil {
				t.Error("Load answered, want a refusal")
			}
		})
	}
}

func TestLoadOfAStoreThatWasNeverWrittenHoldsNothing(t *testing.T) {
	c, skipped, err := Load(t.TempDir(), tenant, "web1")
	if err != nil || len(c.Grants) != 0 || len(c.Records) != 0 || len(skipped) != 0 {
		t.Errorf("Load of an empty state = %+v, %v, %v, want nothing and no error", c, skipped, err)
	}
}

func TestKeepRefusesWhatIsNotTheHeadsAndWritesNothing(t *testing.T) {
	good := grantsEntry(t, tenant, "web1", 1)
	climbing := grantsEntry(t, tenant, "web1", 2)
	climbing.Object = bytes.Replace(climbing.Object, []byte(`"server":"web1"`), []byte(`"server":"../x"`), 1)
	tests := []struct {
		name string
		bad  *commonv1.Entry
	}{
		{"a document that does not parse", &commonv1.Entry{Object: []byte("{}"), Sigs: good.Sigs}},
		{"a document of another tenant", grantsEntry(t, otherTenant, "web1", 2)},
		{"a document for a server that the policy does not name", grantsEntry(t, tenant, "db1", 2)},
		{"a server that climbs out of the store", climbing},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			state := t.TempDir()
			if err := KeepGrants(state, headOf(t, tenant, "web1"), []*commonv1.Entry{good, tc.bad}); err == nil {
				t.Error("KeepGrants kept the documents, want a refusal")
			}
			if _, err := os.Lstat(filepath.Join(state, dirName)); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("the store exists after a refused keep: %v", err)
			}
		})
	}
	state := t.TempDir()
	if err := KeepRecord(state, &commonv1.Entry{Object: []byte("{}"), Sigs: good.Sigs}); err == nil {
		t.Error("KeepRecord kept an object that is no record")
	}
	wrong := recordEntry(t, tenant, "tenant", 1)
	wrong.Sigs = [][]byte{armoredSig(t, bundle.NamespaceGrants, wrong.GetObject())}
	if err := KeepRecord(state, wrong); err == nil {
		t.Error("KeepRecord kept a record that Unposted would skip")
	}
}

func TestKeepHoldsEveryBoundAndNeverDropsTheNewestOfAServer(t *testing.T) {
	t.Run("17 documents of 1 server keep the newest 16", func(t *testing.T) {
		state := t.TempDir()
		head := headOf(t, tenant, "web1")
		var docs []*commonv1.Entry
		for v := uint64(1); v <= maxPerServer; v++ {
			docs = append(docs, grantsEntry(t, tenant, "web1", v))
		}
		mustKeep(t, state, head, docs...)
		if c, _ := mustLoad(t, state, "web1"); len(c.Grants) != maxPerServer || c.Grants[0].Version != 1 {
			t.Fatalf("after %d documents Load has versions %v, want all of them", maxPerServer, versions(c))
		}
		mustKeep(t, state, head, grantsEntry(t, tenant, "web1", maxPerServer+1))
		c, _ := mustLoad(t, state, "web1")
		if len(c.Grants) != maxPerServer || c.Grants[0].Version != 2 || c.Grants[maxPerServer-1].Version != maxPerServer+1 {
			t.Errorf("after 1 more Load has versions %v, want 2 to %d", versions(c), maxPerServer+1)
		}
		if _, err := os.Lstat(grantsPath(state, "web1", "1.json")); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("the oldest document is still on disk: %v", err)
		}
	})
	t.Run("a second document at 1 version replaces the first", func(t *testing.T) {
		state := t.TempDir()
		first, second := grantsEntry(t, tenant, "web1", 3), grantsEntry(t, tenant, "web1", 3)
		second.Sigs = [][]byte{[]byte("the later signing")}
		mustKeep(t, state, headOf(t, tenant, "web1"), first)
		mustKeep(t, state, headOf(t, tenant, "web1"), second)
		c, _ := mustLoad(t, state, "web1")
		env, err := wire.Parse(c.Grants[0].Line)
		if err != nil || len(c.Grants) != 1 || !bytes.Equal(env.Object, second.GetObject()) || string(env.Sigs[0]) != "the later signing" {
			t.Errorf("Load has %d documents, the first holding %+v (%v), want the later signing alone", len(c.Grants), env, err)
		}
	})
	t.Run("257 records keep the newest 256", func(t *testing.T) {
		state := t.TempDir()
		for ts := uint64(1); ts <= maxRecords; ts++ {
			e := recordEntry(t, tenant, "tenant", ts)
			put(t, recordPath(state, recordName(bundle.RecordID(e.GetObject()))), envelopeOf(t, wire.KindRevocation, e))
		}
		if c, _ := mustLoad(t, state, "web1"); len(c.Records) != maxRecords {
			t.Fatalf("the filled store loads %d records, want %d", len(c.Records), maxRecords)
		}
		if err := KeepRecord(state, recordEntry(t, tenant, "tenant", maxRecords+1)); err != nil {
			t.Fatal(err)
		}
		c, _ := mustLoad(t, state, "web1")
		if got := tsOf(c); len(got) != maxRecords || got[0] != maxRecords+1 || got[1] != 2 || got[maxRecords-1] != maxRecords {
			t.Errorf("after 1 more Load has %d records, from ts %d then %d to %d, want 257, then 2 to 256", len(got), got[0], got[1], got[len(got)-1])
		}
	})
	t.Run("a server that the policy no longer names loses its documents", func(t *testing.T) {
		state := t.TempDir()
		mustKeep(t, state, headOf(t, tenant, "web1", "db1"), grantsEntry(t, tenant, "web1", 1), grantsEntry(t, tenant, "db1", 1))
		mustKeep(t, state, headOf(t, tenant, "web1"), grantsEntry(t, tenant, "web1", 2))
		if _, err := os.Lstat(filepath.Join(state, dirName, grantsName, "db1")); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("the documents of the dropped server are still held: %v", err)
		}
		if c, _ := mustLoad(t, state, "web1"); !slices.Equal(versions(c), []uint64{1, 2}) {
			t.Errorf("the documents of web1 are %v, want 1 and 2", versions(c))
		}
	})
	t.Run("over the byte bound the oldest go first and a server's newest never does", func(t *testing.T) {
		for _, tc := range []struct {
			name  string
			bound func(total int64) int64
			want  map[string][]uint64
		}{
			{"1 byte over drops only the oldest document", func(total int64) int64 { return total - 1 }, map[string][]uint64{"web1": {2, 3}, "db1": {1, 2, 3}}},
			{"a bound of 0 drops every document that is not its server's newest", func(int64) int64 { return 0 }, map[string][]uint64{"web1": {3}, "db1": {3}}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				state := t.TempDir()
				head := headOf(t, tenant, "web1", "db1")
				var docs []*commonv1.Entry
				for _, server := range []string{"web1", "db1"} {
					for v := uint64(1); v <= 3; v++ {
						docs = append(docs, grantsEntry(t, tenant, server, v))
					}
				}
				if err := keepGrants(state, head, docs, maxGrantsBytes); err != nil {
					t.Fatal(err)
				}
				// web1's documents are older than db1's, and "db1" sorts before "web1", so a bound that went by the order
				// of the servers would drop db1's first.
				var total int64
				for i, server := range []string{"web1", "db1"} {
					for v := range int64(3) {
						p := grantsPath(state, server, strconv.FormatInt(v+1, 10)+".json")
						at := time.Now().Add(-time.Hour + time.Duration(int64(i)*10+v)*time.Minute)
						if err := os.Chtimes(p, at, at); err != nil {
							t.Fatal(err)
						}
						fi, err := os.Stat(p)
						if err != nil {
							t.Fatal(err)
						}
						total += fi.Size()
					}
				}
				if err := keepGrants(state, head, nil, tc.bound(total)); err != nil {
					t.Fatal(err)
				}
				for server, want := range tc.want {
					if c, _ := mustLoad(t, state, server); !slices.Equal(versions(c), want) {
						t.Errorf("%s holds versions %v, want %v", server, versions(c), want)
					}
				}
			})
		}
	})
}

func TestLoadIgnoresTheTemporaryFileOfACutWrite(t *testing.T) {
	state := t.TempDir()
	head := headOf(t, tenant, "web1")
	mustKeep(t, state, head, grantsEntry(t, tenant, "web1", 1))
	cut := grantsPath(state, "web1", ".2.json.tmp-123")
	if !localstate.IsTemp(filepath.Base(cut)) {
		t.Fatalf("%s is not what localstate calls a temporary file", cut)
	}
	put(t, cut, []byte("half"))
	if c, skipped := mustLoad(t, state, "web1"); len(skipped) != 0 || len(c.Grants) != 1 {
		t.Errorf("Load took %d documents and skipped %v, want the 1 document and nothing skipped", len(c.Grants), skipped)
	}
	mustKeep(t, state, head, grantsEntry(t, tenant, "web1", 2))
	if _, err := os.Lstat(cut); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the temporary file is still there after a keep: %v", err)
	}
}

func TestLoadSendsNoMoreThanTheNewestRecordsEvenFromAStoreThatWasNotPruned(t *testing.T) {
	state := t.TempDir()
	for ts := uint64(1); ts <= maxRecords+1; ts++ {
		e := recordEntry(t, tenant, "tenant", ts)
		put(t, recordPath(state, recordName(bundle.RecordID(e.GetObject()))), envelopeOf(t, wire.KindRevocation, e))
	}
	c, skipped := mustLoad(t, state, "web1")
	if len(skipped) != 0 || len(c.Records) != maxRecords || c.Records[0].TS != 2 || c.Records[maxRecords-1].TS != maxRecords+1 {
		t.Errorf("Load has %d records and skipped %v, want the newest %d, ts 2 to %d", len(c.Records), skipped, maxRecords, maxRecords+1)
	}
}

func TestDropGrantsRemovesOnlyTheDocumentItIsGiven(t *testing.T) {
	web1, db1 := grantsEntry(t, tenant, "web1", 3), grantsEntry(t, tenant, "db1", 3)
	tests := []struct {
		name string
		drop *commonv1.Entry
		gone string
	}{
		{"the held document", web1, "web1"},
		{"another server's document", db1, "db1"},
		{"a later signing at the same version", grantsEntry(t, tenant, "web1", 3), ""},
		{"a version that is not held", grantsEntry(t, tenant, "web1", 4), ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			state := t.TempDir()
			mustKeep(t, state, headOf(t, tenant, "web1", "db1"), web1, db1)
			if err := DropGrants(state, []*commonv1.Entry{tc.drop}); err != nil {
				t.Fatalf("DropGrants: %v", err)
			}
			for _, server := range []string{"web1", "db1"} {
				c, _ := mustLoad(t, state, server)
				if isHeld, want := len(c.Grants) == 1, server != tc.gone; isHeld != want {
					t.Errorf("after the drop %s holds %d documents, want it held: %v", server, len(c.Grants), want)
				}
			}
		})
	}
	if err := DropGrants(t.TempDir(), []*commonv1.Entry{{Object: []byte("{}")}}); err == nil {
		t.Error("DropGrants answered no error for an object that is no grants document")
	}
}

func TestAPruneThatFailsAfterTheWritesIsAPruneErrorAndTheKeepStands(t *testing.T) {
	stuck := func(t *testing.T, dir string) {
		t.Helper()
		put(t, filepath.Join(dir, ".1.json.tmp-1", "inside"), []byte("x"))
	}
	tests := []struct {
		name string
		keep func(t *testing.T, state string) error
	}{
		{"a grants document", func(t *testing.T, state string) error {
			stuck(t, filepath.Dir(grantsPath(state, "web1", "1.json")))
			return KeepGrants(state, headOf(t, tenant, "web1"), []*commonv1.Entry{grantsEntry(t, tenant, "web1", 1)})
		}},
		{"a record", func(t *testing.T, state string) error {
			stuck(t, filepath.Dir(recordPath(state, "x.json")))
			return KeepRecord(state, recordEntry(t, tenant, "tenant", 7))
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			state := t.TempDir()
			var pruned *PruneError
			if err := tc.keep(t, state); !errors.As(err, &pruned) {
				t.Fatalf("the keep answered %v, want a *PruneError", err)
			}
			if c, _ := mustLoad(t, state, "web1"); len(c.Grants)+len(c.Records) != 1 {
				t.Errorf("Load has %d documents and %d records after the failed prune, want what was written", len(c.Grants), len(c.Records))
			}
		})
	}
}
