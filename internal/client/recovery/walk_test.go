package recovery

import (
	"bytes"
	"errors"
	"slices"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
)

func addAdmin(d *policydoc.Doc, k policydoc.AdminKey) {
	var all []policydoc.AdminKey
	for _, a := range d.AdminKeys.All() {
		all = append(all, a)
	}
	d.AdminKeys = policydoc.NewList(append(all, k)...)
}

func addRead(d *policydoc.Doc, k policydoc.ReadKey) {
	var all []policydoc.ReadKey
	for _, r := range d.ReadKeys.All() {
		all = append(all, r)
	}
	d.ReadKeys = policydoc.NewList(append(all, k)...)
}

func addAgent(t testing.TB, d *policydoc.Doc, name string, s ssh.Signer) {
	t.Helper()
	var all []policydoc.Entry[policydoc.Agent]
	for a := range d.Agents.All() {
		all = append(all, a)
	}
	e, err := policydoc.NewEntries(append(all, policydoc.Entry[policydoc.Agent]{Name: name, Value: policydoc.Agent{Key: lineOf(s.PublicKey())}})...)
	if err != nil {
		t.Fatal(err)
	}
	d.Agents = e
}

func dropAgent(t testing.TB, d *policydoc.Doc, name string) {
	t.Helper()
	var left []policydoc.Entry[policydoc.Agent]
	for a := range d.Agents.All() {
		if a.Name != name {
			left = append(left, a)
		}
	}
	e, err := policydoc.NewEntries(left...)
	if err != nil {
		t.Fatal(err)
	}
	d.Agents = e
}

func (p people) takeOver(t testing.TB, after ...version) *chain {
	t.Helper()
	both, phone, laptop := []ssh.Signer{p.phone, p.laptop}, []ssh.Signer{p.phone}, []ssh.Signer{p.laptop}
	steps := []version{
		{func(d *policydoc.Doc) { d.Expires++ }, both},
		{func(d *policydoc.Doc) {
			addAdmin(d, admin(p.tablet, "tablet"))
			addRead(d, read(p.laptopRead, "laptop"))
			addAgent(t, d, "a", p.botA)
		}, laptop},
		{func(d *policydoc.Doc) { addAgent(t, d, "b", p.botB) }, phone},
	}
	return newChain(t, p.first(), phone, append(steps, after...)...)
}

func walk(t *testing.T, c *chain, p people) (History, error) {
	t.Helper()
	v := newVerifier(t)
	lists := []*commonv1.Entry{c.list(t, p.phone, 1)}
	head := c.head(t, v, len(c.docs))
	h, _, err := Walk(t.Context(), v, c.fetch, lists, p.phone.PublicKey(), tenantID, &head, frozen)
	return h, err
}

func named(keys []Key) []string {
	var out []string
	for _, k := range keys {
		out = append(out, string(k.Kind)+" "+k.Name)
	}
	return out
}

func TestTaintedKeysAreThoseThatOnlyTheLostKeysVersionsAdded(t *testing.T) {
	p := newPeople(t)
	tablet, phone, laptop := []ssh.Signer{p.tablet}, []ssh.Signer{p.phone}, []ssh.Signer{p.laptop}
	tests := []struct {
		name  string
		after []version
		want  []string
	}{
		{name: "what the laptop alone added, and not what the phone added after", want: []string{"admin tablet", "read laptop", "agent a"}},
		{
			name:  "what a key that the laptop added signs for alone",
			after: []version{{func(d *policydoc.Doc) { addAgent(t, d, "c", p.botC) }, tablet}},
			want:  []string{"admin tablet", "read laptop", "agent a", "agent c"},
		},
		{
			name: "a key that the phone puts back is the laptop's no more",
			after: []version{
				{func(d *policydoc.Doc) { dropAgent(t, d, "a") }, phone},
				{func(d *policydoc.Doc) { addAgent(t, d, "a", p.botA) }, phone},
			},
			want: []string{"admin tablet", "read laptop"},
		},
		{
			name: "the key of this device is never offered, though the laptop put it back after the phone took it out",
			after: []version{
				{func(d *policydoc.Doc) {
					d.AdminKeys = policydoc.NewList(admin(p.laptop, "laptop"), admin(p.tablet, "tablet"))
					d.ReadKeys = policydoc.NewList(read(p.laptopRead, "laptop"))
				}, []ssh.Signer{p.phone, p.tablet}},
				{func(d *policydoc.Doc) {
					addAdmin(d, admin(p.phone, "phone"))
					addRead(d, read(p.phoneRead, "phone"))
				}, laptop},
			},
			want: []string{"admin tablet", "read laptop", "read phone", "agent a"},
		},
		{
			name: "a key that the anchor held is the owner's, though the laptop took it out and put it back",
			after: []version{
				{func(d *policydoc.Doc) { d.ReadKeys = policydoc.NewList(read(p.laptopRead, "laptop")) }, laptop},
				{func(d *policydoc.Doc) { addRead(d, read(p.phoneRead, "phone")) }, laptop},
			},
			want: []string{"admin tablet", "read laptop", "agent a"},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			h, err := walk(t, p.takeOver(t, tc.after...), p)
			if err != nil {
				t.Fatalf("Walk: %v", err)
			}
			if got := named(h.Tainted(lineOf(p.laptop.PublicKey()))); !slices.Equal(got, tc.want) {
				t.Errorf("tainted = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestAWalkEndsOnTheHeadThatThisDeviceFollowsAndHoldsItsOwnKey(t *testing.T) {
	p := newPeople(t)
	t.Run("another version 4 than the followed one", func(t *testing.T) {
		c := p.takeOver(t)
		followed := c.head(t, newVerifier(t), 4)
		other := c.drafts[3]
		other.Expires++
		forked := signDoc(t, other, p.phone)
		c.serve = func(version uint64) (policydoc.Signed, bool, error) {
			if version == 4 {
				return forked, true, nil
			}
			s, ok := c.doc(version)
			return s, ok, nil
		}
		lists := []*commonv1.Entry{c.list(t, p.phone, 1)}
		h, _, err := Walk(t.Context(), newVerifier(t), c.fetch, lists, p.phone.PublicKey(), tenantID, &followed, frozen)
		if !errors.Is(err, policydoc.ErrChain) || h.Head != 0 {
			t.Errorf("Walk = head %d, %v, want no history and %v", h.Head, err, policydoc.ErrChain)
		}
	})
	t.Run("a head without the key of this device", func(t *testing.T) {
		c := newChain(t, p.first(), []ssh.Signer{p.phone},
			version{func(d *policydoc.Doc) { d.Expires++ }, []ssh.Signer{p.phone, p.laptop}},
			version{func(d *policydoc.Doc) {
				d.AdminKeys = policydoc.NewList(admin(p.laptop, "laptop"))
				d.ReadKeys = policydoc.NewList(read(p.laptopRead, "laptop"))
			}, []ssh.Signer{p.laptop}})
		_, err := walk(t, c, p)
		if !errors.Is(err, ErrHeldRemoved) || !strings.Contains(err.Error(), `version 3 took it out, signed by "laptop"`) {
			t.Errorf("Walk = %v, want %v, naming version 3 and the laptop", err, ErrHeldRemoved)
		}
	})
}

func TestAWalkWithNoKeyListOfThisKeyHasNoHistory(t *testing.T) {
	p := newPeople(t)
	c := p.takeOver(t)
	v := newVerifier(t)
	lists := []*commonv1.Entry{c.list(t, p.laptop, 1)}
	followed := c.head(t, v, 4)
	_, _, err := Walk(t.Context(), v, c.fetch, lists, p.phone.PublicKey(), tenantID, &followed, frozen)
	if !errors.Is(err, ErrNoKeyList) {
		t.Errorf("Walk = %v, want %v", err, ErrNoKeyList)
	}
}

func TestAWalkThatFailedWalksAgainFromANewRecorder(t *testing.T) {
	p := newPeople(t)
	c := p.takeOver(t)
	down := errors.New("the service is down")
	c.serve = func(version uint64) (policydoc.Signed, bool, error) {
		if version == 3 {
			return policydoc.Signed{}, false, down
		}
		s, ok := c.doc(version)
		return s, ok, nil
	}
	v := newVerifier(t)
	lists := []*commonv1.Entry{c.list(t, p.phone, 1)}
	followed := c.head(t, v, 4)
	if _, _, err := Walk(t.Context(), v, c.fetch, lists, p.phone.PublicKey(), tenantID, &followed, frozen); !errors.Is(err, down) {
		t.Fatalf("the first Walk = %v, want %v", err, down)
	}
	c.serve = nil
	if h, _, err := Walk(t.Context(), v, c.fetch, lists, p.phone.PublicKey(), tenantID, &followed, frozen); err != nil || h.Head != 4 {
		t.Errorf("the second Walk = head %d, %v, want version 4", h.Head, err)
	}
}

func TestAWalkDoesNotFetchPastTheFollowedHead(t *testing.T) {
	p := newPeople(t)
	c := p.takeOver(t, version{func(d *policydoc.Doc) { d.Expires++ }, []ssh.Signer{p.phone}})
	v := newVerifier(t)
	followed := c.head(t, v, 4)
	var asked []uint64
	c.serve = func(version uint64) (policydoc.Signed, bool, error) {
		asked = append(asked, version)
		s, ok := c.doc(version)
		return s, ok, nil
	}
	lists := []*commonv1.Entry{c.list(t, p.phone, 1)}
	h, head, err := Walk(t.Context(), v, c.fetch, lists, p.phone.PublicKey(), tenantID, &followed, frozen)
	if err != nil || h.Head != 4 || !bytes.Equal(head.Bytes(), followed.Bytes()) || slices.Max(asked) != 4 {
		t.Errorf("Walk = head %d, %v, asking up to version %d, want the followed version 4 and no version past it", h.Head, err, slices.Max(asked))
	}
}

func TestAWalkWithNoFollowedHeadEndsOnTheNewestHead(t *testing.T) {
	p := newPeople(t)
	c := p.takeOver(t)
	v := newVerifier(t)
	lists := []*commonv1.Entry{c.list(t, p.phone, 1)}
	h, head, err := Walk(t.Context(), v, c.fetch, lists, p.phone.PublicKey(), tenantID, nil, frozen)
	if err != nil || h.Head != 4 || head.Doc().Version != 4 {
		t.Errorf("Walk = history head %d, %v, want version 4 and the head that it ended on", h.Head, err)
	}
}
