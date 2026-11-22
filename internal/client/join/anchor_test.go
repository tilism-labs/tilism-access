package join

import (
	"cmp"
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/followerstore"
	"github.com/tilism-labs/tilism-access/internal/sigdoc"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

var errCoordinatorDown = errors.New("the coordinator is down")

const (
	live   = frozenTS + 7200
	lapsed = frozenTS - 1
)

type noHead struct {
	a, b, c, d ssh.Signer
	docs       []policydoc.Signed
	drafts     []policydoc.Doc
	served     int
	asked      int
	override   func(version uint64) (policydoc.Signed, bool, error)
}

func newNoHead(t testing.TB, v2Expires int64) *noHead {
	t.Helper()
	w := &noHead{a: edSigner(t, 1), b: edSigner(t, 2), c: edSigner(t, 3), d: edSigner(t, 5), served: 3}
	admin := func(s ssh.Signer, label string) policydoc.AdminKey {
		return policydoc.AdminKey{Key: keyLine(s.PublicKey()), Label: label, Kind: "software"}
	}
	steps := []struct {
		admins  []policydoc.AdminKey
		expires int64
		by      []ssh.Signer
	}{
		{[]policydoc.AdminKey{admin(w.a, "mac"), admin(w.b, "backup")}, live, []ssh.Signer{w.a}},
		{[]policydoc.AdminKey{admin(w.a, "mac"), admin(w.b, "backup")}, v2Expires, []ssh.Signer{w.a}},
		{[]policydoc.AdminKey{admin(w.c, "new-mac"), admin(w.b, "backup")}, live, []ssh.Signer{w.a, w.c}},
	}
	for i, s := range steps {
		doc := policydoc.Doc{
			Tenant: tenantID, Version: uint64(i + 1), Expires: s.expires,
			AdminKeys: policydoc.NewList(s.admins...), AdminThreshold: 1,
			ReadKeys: policydoc.NewList(policydoc.ReadKey{Key: keyLine(edSigner(t, 4).PublicKey()), Device: "backup"}),
		}
		if i > 0 {
			doc.Previous = policydoc.Hash(w.docs[i-1].Doc)
		}
		w.drafts = append(w.drafts, doc)
		w.docs = append(w.docs, signedBy(t, doc, s.by...))
	}
	return w
}

func signedBy(t testing.TB, doc policydoc.Doc, by ...ssh.Signer) policydoc.Signed {
	t.Helper()
	raw, err := policydoc.Encode(&doc)
	if err != nil {
		t.Fatal(err)
	}
	s := policydoc.Signed{Doc: raw}
	for _, signer := range by {
		sig, err := sshsig.Sign(signer, policydoc.Namespace, raw)
		if err != nil {
			t.Fatal(err)
		}
		s.Sigs = append(s.Sigs, sig)
	}
	return s
}

func (w *noHead) fetch(_ context.Context, version uint64) (policydoc.Signed, bool, error) {
	w.asked++
	if w.override != nil {
		return w.override(version)
	}
	if version < 1 || version > uint64(w.served) { //nolint:gosec // G115: a count of at most 3
		return policydoc.Signed{}, false, nil
	}
	return w.docs[version-1], true, nil
}

func (w *noHead) hash(version int) string { return policydoc.Hash(w.docs[version-1].Doc) }

func signedKeyList(t testing.TB, by ssh.Signer, doc policydoc.Doc, policy string) *commonv1.Entry {
	t.Helper()
	raw, err := policydoc.EncodeKeyList(policydoc.NewKeyList(doc, policy))
	if err != nil {
		t.Fatal(err)
	}
	sig, err := sshsig.Sign(by, policydoc.KeyListNamespace, raw)
	if err != nil {
		t.Fatal(err)
	}
	return &commonv1.Entry{Object: raw, Sigs: [][]byte{sig}}
}

func (w *noHead) list(t testing.TB, by ssh.Signer, version int) *commonv1.Entry {
	t.Helper()
	return signedKeyList(t, by, w.drafts[version-1], w.hash(version))
}

func TestAnchorFromKeyListRefusesWhatItMustNotTrust(t *testing.T) {
	tests := []struct {
		name      string
		lists     func(t *testing.T, w *noHead) []*commonv1.Entry
		held      func(w *noHead) ssh.PublicKey
		serve     func(w *noHead)
		want      error
		text      string
		wantAsked int
	}{
		{
			name:  "a list that another admin key signed",
			lists: func(t *testing.T, w *noHead) []*commonv1.Entry { return []*commonv1.Entry{w.list(t, w.a, 3)} },
			want:  ErrNoKeyList,
		},
		{
			name: "2 lists that verify under the held key",
			lists: func(t *testing.T, w *noHead) []*commonv1.Entry {
				return []*commonv1.Entry{w.list(t, w.b, 3), w.list(t, w.b, 2)}
			},
			want: policydoc.ErrChain, text: "2 key lists",
		},
		{
			name: "a list of another tenant",
			lists: func(t *testing.T, w *noHead) []*commonv1.Entry {
				other := w.drafts[0]
				other.Tenant = otherTenant
				raw := signedBy(t, other, w.a).Doc
				return []*commonv1.Entry{signedKeyList(t, w.b, other, policydoc.Hash(raw))}
			},
			want: policydoc.ErrChain, text: "is for tenant",
		},
		{
			name:  "a policy whose bytes hash to another value",
			lists: func(t *testing.T, w *noHead) []*commonv1.Entry { return []*commonv1.Entry{w.list(t, w.b, 3)} },
			serve: func(w *noHead) {
				w.override = func(uint64) (policydoc.Signed, bool, error) { return w.docs[1], true, nil }
			},
			want: policydoc.ErrChain, text: "hash to", wantAsked: 1,
		},
		{
			name:  "a version that the service doesn't hold",
			lists: func(t *testing.T, w *noHead) []*commonv1.Entry { return []*commonv1.Entry{w.list(t, w.b, 3)} },
			serve: func(w *noHead) { w.served = 2 },
			want:  policydoc.ErrChain, text: "holds no policy version 3", wantAsked: 1,
		},
		{
			name:  "a policy in which the held key is no admin key",
			lists: func(t *testing.T, w *noHead) []*commonv1.Entry { return []*commonv1.Entry{w.list(t, w.d, 3)} },
			held:  func(w *noHead) ssh.PublicKey { return w.d.PublicKey() },
			want:  policydoc.ErrChain, text: "no admin key", wantAsked: 1,
		},
		{
			name: "a list with a read key dropped",
			lists: func(t *testing.T, w *noHead) []*commonv1.Entry {
				dropped := w.drafts[2]
				dropped.ReadKeys = policydoc.NewList[policydoc.ReadKey]()
				return []*commonv1.Entry{signedKeyList(t, w.b, dropped, w.hash(3))}
			},
			want: policydoc.ErrChain, text: "not the key list", wantAsked: 1,
		},
		{
			name: "17 entries",
			lists: func(t *testing.T, w *noHead) []*commonv1.Entry {
				lists := make([]*commonv1.Entry, 17)
				for i := range lists {
					lists[i] = w.list(t, w.b, 3)
				}
				return lists
			},
			want: policydoc.ErrLimit,
		},
		{
			name: "an entry with 2 signatures",
			lists: func(t *testing.T, w *noHead) []*commonv1.Entry {
				e := w.list(t, w.b, 3)
				e.Sigs = append(e.Sigs, e.Sigs[0])
				return []*commonv1.Entry{e}
			},
			want: policydoc.ErrInvalid, text: "holds 2 signatures",
		},
		{
			name:  "no held key",
			lists: func(t *testing.T, w *noHead) []*commonv1.Entry { return []*commonv1.Entry{w.list(t, w.b, 3)} },
			held:  func(*noHead) ssh.PublicKey { return nil },
			want:  policydoc.ErrInvalid,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			w := newNoHead(t, live)
			if tc.serve != nil {
				tc.serve(w)
			}
			held := w.b.PublicKey()
			if tc.held != nil {
				held = tc.held(w)
			}
			got, err := AnchorFromKeyList(t.Context(), newVerifier(t), tc.lists(t, w), held, tenantID, w.fetch)
			if !errors.Is(err, tc.want) {
				t.Fatalf("AnchorFromKeyList error = %v, want %v", err, tc.want)
			}
			if tc.text != "" && !strings.Contains(err.Error(), tc.text) {
				t.Errorf("the error is %q, want it to say %q", err, tc.text)
			}
			if got.Version != 0 || got.Hash != "" || len(got.Keys) != 0 {
				t.Errorf("a refusal returned the anchor %+v", got)
			}
			if w.asked != tc.wantAsked {
				t.Errorf("the service was asked %d times, want %d", w.asked, tc.wantAsked)
			}
		})
	}
}

func TestAnchorAtRefusesBytesThatTheHashDoesNotName(t *testing.T) {
	w := newNoHead(t, live)
	tests := []struct {
		name      string
		version   uint64
		hash      string
		serve     func(version uint64) (policydoc.Signed, bool, error)
		want      error
		notErr    error
		wantAsked int
	}{
		{
			name: "bytes that are no policy, under a hash that they don't have", version: 1, hash: w.hash(1),
			serve: func(uint64) (policydoc.Signed, bool, error) {
				return policydoc.Signed{Doc: []byte("not a policy")}, true, nil
			},
			want:      policydoc.ErrChain,
			notErr:    policydoc.ErrNotCanonical,
			wantAsked: 1,
		},
		{
			name: "a version that the service doesn't hold", version: 7, hash: w.hash(1),
			serve:     func(uint64) (policydoc.Signed, bool, error) { return policydoc.Signed{}, false, nil },
			want:      policydoc.ErrChain,
			wantAsked: 1,
		},
		{
			name: "bytes over the size of a policy", version: 1, hash: w.hash(1),
			serve: func(uint64) (policydoc.Signed, bool, error) {
				return policydoc.Signed{Doc: make([]byte, policydoc.MaxDocument+1)}, true, nil
			},
			want:      policydoc.ErrLimit,
			wantAsked: 1,
		},
		{
			name: "a service that fails", version: 1, hash: w.hash(1),
			serve:     func(uint64) (policydoc.Signed, bool, error) { return policydoc.Signed{}, false, errCoordinatorDown },
			want:      errCoordinatorDown,
			notErr:    policydoc.ErrChain,
			wantAsked: 1,
		},
		{name: "version 0", version: 0, hash: w.hash(1), want: policydoc.ErrInvalid},
		{name: "a hash that is no hash", version: 1, hash: "sha256:abc", want: policydoc.ErrInvalid},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			w := newNoHead(t, live)
			w.override = tc.serve
			got, _, err := AnchorAt(t.Context(), w.fetch, tc.version, tc.hash)
			if !errors.Is(err, tc.want) {
				t.Fatalf("AnchorAt error = %v, want %v", err, tc.want)
			}
			if tc.notErr != nil && errors.Is(err, tc.notErr) {
				t.Errorf("the error is %v, and it must not be %v", err, tc.notErr)
			}
			if got.Version != 0 || len(got.Keys) != 0 {
				t.Errorf("a refusal returned the anchor %+v", got)
			}
			if w.asked != tc.wantAsked {
				t.Errorf("the service was asked %d times, want %d", w.asked, tc.wantAsked)
			}
		})
	}
}

func zero(p policydoc.Parsed) (isZero bool) {
	defer func() { isZero = recover() != nil }()
	p.Doc()
	return false
}

func TestANoHeadReaderTrustsOnlyTheHeadItWalksTo(t *testing.T) {
	fromList := func(version int) func(t *testing.T, w *noHead, v sigdoc.Verifier) (policydoc.Anchor, error) {
		return func(t *testing.T, w *noHead, v sigdoc.Verifier) (policydoc.Anchor, error) {
			return AnchorFromKeyList(t.Context(), v, []*commonv1.Entry{w.list(t, w.b, version)}, w.b.PublicKey(), tenantID, w.fetch)
		}
	}
	fromToken := func(version int) func(t *testing.T, w *noHead, v sigdoc.Verifier) (policydoc.Anchor, error) {
		return func(t *testing.T, w *noHead, _ sigdoc.Verifier) (policydoc.Anchor, error) {
			a, _, err := AnchorAt(t.Context(), w.fetch, uint64(version), w.hash(version)) //nolint:gosec // G115: a version of at most 3
			return a, err
		}
	}
	type prepFunc func(t *testing.T, w *noHead, v sigdoc.Verifier, store *followerstore.Store, a policydoc.Anchor)
	tests := []struct {
		name       string
		v2Expires  int64
		served     int
		anchor     func(t *testing.T, w *noHead, v sigdoc.Verifier) (policydoc.Anchor, error)
		prep       prepFunc
		tenant     string
		noTenant   bool
		wantHead   uint64
		wantSaved  uint64
		wantErr    error
		noRecord   bool
		wantAnchor uint64
	}{
		{
			name: "a walk for another tenant than the chain's", v2Expires: live, served: 3, anchor: fromList(1), wantAnchor: 1,
			tenant: otherTenant, wantSaved: 3, wantErr: policydoc.ErrChain,
		},
		{
			name: "a walk for no tenant", v2Expires: live, served: 3, anchor: fromList(1), wantAnchor: 1,
			noTenant: true, wantSaved: 0, wantErr: policydoc.ErrInvalid,
		},
		{name: "a stale list at version 1 walks across a rotation to version 3", v2Expires: live, served: 3, anchor: fromList(1), wantAnchor: 1, wantHead: 3, wantSaved: 3},
		{name: "a list at the head", v2Expires: live, served: 3, anchor: fromList(3), wantAnchor: 3, wantHead: 3, wantSaved: 3},
		{name: "a token at version 2", v2Expires: live, served: 3, anchor: fromToken(2), wantAnchor: 2, wantHead: 3, wantSaved: 3},
		{
			name: "a service that serves up to a lapsed version 2 and withholds version 3", v2Expires: lapsed, served: 2,
			anchor: fromList(1), wantAnchor: 1, wantSaved: 2, wantErr: policydoc.ErrExpired,
		},
		{
			name: "a store that holds a head from an earlier walk", v2Expires: live, served: 3, anchor: fromList(1), wantAnchor: 1,
			prep: func(t *testing.T, w *noHead, v sigdoc.Verifier, store *followerstore.Store, a policydoc.Anchor) {
				if err := store.WriteAnchor(t.Context(), a); err != nil {
					t.Fatal(err)
				}
				if _, err := FollowFrom(t.Context(), v, w.fetch, store, a, tenantID, frozen); err != nil {
					t.Fatal(err)
				}
			},
			wantSaved: 3, wantErr: policydoc.ErrInvalid,
		},
		{
			name: "a store that holds another anchor", v2Expires: live, served: 3, anchor: fromList(1), wantAnchor: 1,
			prep: func(t *testing.T, w *noHead, v sigdoc.Verifier, store *followerstore.Store, _ policydoc.Anchor) {
				other, err := fromToken(2)(t, w, v)
				if err != nil {
					t.Fatal(err)
				}
				if err := store.WriteAnchor(t.Context(), other); err != nil {
					t.Fatal(err)
				}
			},
			wantErr: policydoc.ErrInvalid,
		},
		{
			name: "a store that holds nothing", v2Expires: live, served: 3, anchor: fromList(1), wantAnchor: 1,
			prep:     func(*testing.T, *noHead, sigdoc.Verifier, *followerstore.Store, policydoc.Anchor) {},
			noRecord: true, wantErr: policydoc.ErrInvalid,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			w := newNoHead(t, tc.v2Expires)
			w.served = tc.served
			v := newVerifier(t)
			a, err := tc.anchor(t, w, v)
			if err != nil {
				t.Fatalf("the anchor: %v", err)
			}
			if a.Version != tc.wantAnchor {
				t.Fatalf("the anchor is version %d, want %d", a.Version, tc.wantAnchor)
			}
			store := followerstore.New(filepath.Join(t.TempDir(), "head.json"))
			prep := tc.prep
			if prep == nil {
				prep = func(t *testing.T, _ *noHead, _ sigdoc.Verifier, store *followerstore.Store, a policydoc.Anchor) {
					if err := store.WriteAnchor(t.Context(), a); err != nil {
						t.Fatal(err)
					}
				}
			}
			prep(t, w, v, store, a)
			tenant := cmp.Or(tc.tenant, tenantID)
			if tc.noTenant {
				tenant = ""
			}
			head, err := FollowFrom(t.Context(), v, w.fetch, store, a, tenant, frozen)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("FollowFrom error = %v, want %v", err, tc.wantErr)
			}
			if tc.wantErr != nil && !zero(head) {
				t.Errorf("a refusal returned the head of version %d", head.Doc().Version)
			}
			if tc.wantErr == nil && head.Doc().Version != tc.wantHead {
				t.Errorf("the head is version %d, want %d", head.Doc().Version, tc.wantHead)
			}
			saved, ok, err := store.Load(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			if ok == tc.noRecord || (ok && saved.Version != tc.wantSaved) {
				t.Errorf("the store holds a record: %v, at version %d, want a record: %v, at version %d", ok, saved.Version, !tc.noRecord, tc.wantSaved)
			}
		})
	}
}

func TestAWalkThatFailedRetriesFromANewStore(t *testing.T) {
	w := newNoHead(t, live)
	v := newVerifier(t)
	a, err := AnchorFromKeyList(t.Context(), v, []*commonv1.Entry{w.list(t, w.b, 1)}, w.b.PublicKey(), tenantID, w.fetch)
	if err != nil {
		t.Fatal(err)
	}
	w.override = func(version uint64) (policydoc.Signed, bool, error) {
		if version == 3 {
			return policydoc.Signed{}, false, errCoordinatorDown
		}
		return w.docs[version-1], true, nil
	}
	stale := followerstore.New(filepath.Join(t.TempDir(), "head.json"))
	if err := stale.WriteAnchor(t.Context(), a); err != nil {
		t.Fatal(err)
	}
	if _, err := FollowFrom(t.Context(), v, w.fetch, stale, a, tenantID, frozen); !errors.Is(err, errCoordinatorDown) {
		t.Fatalf("the walk that the service cut short = %v, want %v", err, errCoordinatorDown)
	}
	w.override = nil
	if err := stale.WriteAnchor(t.Context(), a); !errors.Is(err, policydoc.ErrChain) {
		t.Errorf("the anchor written over the record of the failed walk = %v, want %v", err, policydoc.ErrChain)
	}
	if _, err := FollowFrom(t.Context(), v, w.fetch, stale, a, tenantID, frozen); !errors.Is(err, policydoc.ErrInvalid) {
		t.Errorf("a walk over the record of the failed walk = %v, want %v", err, policydoc.ErrInvalid)
	}
	fresh := followerstore.New(filepath.Join(t.TempDir(), "head.json"))
	if err := fresh.WriteAnchor(t.Context(), a); err != nil {
		t.Fatal(err)
	}
	head, err := FollowFrom(t.Context(), v, w.fetch, fresh, a, tenantID, frozen)
	if err != nil || head.Doc().Version != 3 {
		t.Errorf("the walk over a new store = version %d, %v, want version 3", head.Doc().Version, err)
	}
}
