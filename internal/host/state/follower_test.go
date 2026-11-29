package state

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/followerstore/anchororder/anchorordertest"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

type recordStore struct {
	policydoc.Store
	s *Store
}

func (r recordStore) WriteAnchor(ctx context.Context, a policydoc.Anchor) error {
	return r.s.WriteAnchor(ctx, a)
}

func TestTheHostsRecordRefusesAnAnchorThatDoesNotFollowIt(t *testing.T) {
	anchorordertest.RefusesAnAnchorThatDoesNotFollowTheRecord(t, func(t *testing.T) anchorordertest.Store {
		s := newEnv(t).store
		return recordStore{s.Follower(), s}
	})
}

var recordAnchor = policydoc.Anchor{Keys: []string{"ssh-ed25519 AAAA", "ssh-ed25519 BBBB"}, Threshold: 2, Version: 3, Hash: "sha256:" + strings.Repeat("a", 64)}

func TestTheRecordReadsBackAsItWasWrittenAtItsLargest(t *testing.T) {
	largest := recordAnchor
	largest.Keys = make([]string, 16)
	signers := make([]string, 16)
	sigs := make([][]byte, 16)
	for i := range 16 {
		largest.Keys[i] = strings.Repeat("k", 1024)
		signers[i] = strings.Repeat("s", 1024)
		sigs[i] = []byte(strings.Repeat("g", 16<<10))
	}
	for _, c := range []struct {
		name  string
		saved policydoc.Saved
		file  string
	}{
		{"an anchor and no head", policydoc.Saved{Anchor: recordAnchor},
			`{"anchor":{"hash":"` + recordAnchor.Hash + `","keys":["ssh-ed25519 AAAA","ssh-ed25519 BBBB"],"threshold":2,"version":3}}`},
		{"an anchor and a head", policydoc.Saved{Anchor: recordAnchor, Version: 5, Signed: policydoc.Signed{Doc: []byte("document"), Sigs: [][]byte{[]byte("signature")}},
			Signers: []string{"ssh-ed25519 CCCC"}},
			`{"anchor":{"hash":"` + recordAnchor.Hash + `","keys":["ssh-ed25519 AAAA","ssh-ed25519 BBBB"],"threshold":2,"version":3},` +
				`"signed":{"doc":"ZG9jdW1lbnQ=","sigs":["c2lnbmF0dXJl"]},"signers":["ssh-ed25519 CCCC"],"version":5}`},
		{"the largest legal head", policydoc.Saved{Anchor: largest, Version: 9, Signed: policydoc.Signed{Doc: []byte(strings.Repeat("d", policydoc.MaxDocument)), Sigs: sigs},
			Signers: signers}, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := newEnv(t)
			e.must(e.store.putFollower(t.Context(), c.saved))
			if c.file != "" && string(e.read(followerName)) != c.file {
				t.Errorf("follower.json is %s, want %s", e.read(followerName), c.file)
			}
			got, ok, err := e.open().Follower().Load(t.Context())
			if err != nil || !ok || !reflect.DeepEqual(got, c.saved) {
				t.Errorf("Load = ok %v, error %v, and the record it holds is the one written: %v", ok, err, reflect.DeepEqual(got, c.saved))
			}
		})
	}
}

func TestAnAnchorNeverReplacesARecordThatCannotBeRead(t *testing.T) {
	for _, c := range []struct{ name, file string }{
		{"a head with no version", `{"anchor":{"hash":"x","keys":[],"threshold":1,"version":3},"signed":{"doc":"ZA==","sigs":[]}}`},
		{"a version with no head", `{"anchor":{"hash":"x","keys":[],"threshold":1,"version":3},"version":4}`},
		{"signers with no head", `{"anchor":{"hash":"x","keys":[],"threshold":1,"version":3},"signers":["k"]}`},
		{"a head that is not base64", `{"anchor":{"hash":"x","keys":[],"threshold":1,"version":3},"signed":{"doc":"!","sigs":[]},"version":4}`},
		{"a head of no bytes", `{"anchor":{"hash":"x","keys":[],"threshold":1,"version":3},"signed":{"doc":"","sigs":[]},"version":4}`},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := newEnv(t)
			e.write(followerName, []byte(c.file))
			newer := recordAnchor
			newer.Version = 9
			if err := e.store.WriteAnchor(t.Context(), newer); !errors.Is(err, ErrDamaged) {
				t.Errorf("WriteAnchor = %v, want ErrDamaged", err)
			}
			if got := string(e.read(followerName)); got != c.file {
				t.Errorf("follower.json is %q after the refusal, want %q", got, c.file)
			}
		})
	}
}

func TestTheHostsRecordSavesOnlyForTheReaderThatHoldsIt(t *testing.T) {
	anchorordertest.SavesOnlyForTheReaderThatHoldsTheRecord(t, func(t *testing.T) anchorordertest.Store {
		s := newEnv(t).store
		return recordStore{s.Follower(), s}
	})
}

func TestASaveComparesTheFileThatIsThereAndNotTheOneTheStoreLastSaw(t *testing.T) {
	e := newEnv(t)
	head := policydoc.Signed{Doc: []byte("document"), Sigs: [][]byte{[]byte("signature")}}
	saved := policydoc.Saved{Anchor: recordAnchor, Version: 5, Signed: head, Signers: []string{"ssh-ed25519 CCCC"}}
	e.must(e.store.putFollower(t.Context(), saved))
	other := policydoc.Anchor{Keys: recordAnchor.Keys, Threshold: recordAnchor.Threshold, Version: recordAnchor.Version + 1, Hash: "sha256:" + strings.Repeat("b", 64)}
	e.must(e.open().putFollower(t.Context(), policydoc.Saved{Anchor: other}))
	before := string(e.read(followerName))
	next := saved
	next.Version, next.Signed.Doc = 6, []byte("next document")
	if err := e.store.Follower().Save(t.Context(), 5, next); !errors.Is(err, policydoc.ErrChain) || string(e.read(followerName)) != before {
		t.Errorf("Save over a record that another process replaced = %v, and the file is as it was: %v; want ErrChain and the file as it was",
			err, string(e.read(followerName)) == before)
	}
}
