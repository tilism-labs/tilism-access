package recovery

import (
	"errors"
	"slices"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

func TestTheBaseIsTheLastVersionThatAListedRecoveryKeySignedFromVersion1(t *testing.T) {
	v := newVerifier(t)
	p := newPeople(t)
	r1, r2 := signer(t, 9), signer(t, 10)
	phone := []ssh.Signer{p.phone}
	renew := func(d *policydoc.Doc) { d.Expires++ }
	console := func(d *policydoc.Doc) { d.Services.ConsoleURL = "https://console.example" }
	first := p.first()
	first.AdminKeys = policydoc.NewList(admin(p.phone, "phone"), admin(p.laptop, "laptop"), recoveryKey(r1, "recovery-1"))
	rotate := func(d *policydoc.Doc) {
		d.AdminKeys = policydoc.NewList(admin(p.phone, "phone"), admin(p.laptop, "laptop"), recoveryKey(r2, "recovery-2"))
	}
	firstHash := policydoc.Hash(signDoc(t, first, phone...).Doc)
	down := errors.New("the service is down")
	type serve func(t *testing.T, c *chain, version uint64) (policydoc.Signed, bool, error)
	unserve := func(at uint64) serve {
		return func(_ *testing.T, c *chain, version uint64) (policydoc.Signed, bool, error) {
			s, ok := c.doc(version)
			return s, ok && version != at, nil
		}
	}
	serveAt := func(at uint64, other func(t *testing.T, c *chain) policydoc.Signed) serve {
		return func(t *testing.T, c *chain, version uint64) (policydoc.Signed, bool, error) {
			if version == at {
				return other(t, c), true, nil
			}
			s, ok := c.doc(version)
			return s, ok, nil
		}
	}
	for _, tc := range []struct {
		name  string
		first func(*policydoc.Doc)
		steps []version
		held  int
		edit  func([]Link) []Link
		lost  []ssh.Signer
		merge []ssh.Signer
		serve serve
		want  Base
		err   error
	}{
		{name: "a version that a lost recovery key signed", steps: []version{{renew, []ssh.Signer{r1}}},
			held: 1, lost: []ssh.Signer{r1}, want: Base{Version: 1, Reached: 1}},
		{name: "a version that a recovery key signed which only a lost recovery key's version lists (N5)", steps: []version{
			{func(d *policydoc.Doc) { addAdmin(d, recoveryKey(r2, "recovery-2")) }, []ssh.Signer{r1}},
			{renew, []ssh.Signer{r2}},
		}, held: 1, lost: []ssh.Signer{r1}, want: Base{Version: 1, Reached: 1}},
		{name: "a version that a retired recovery key signed after a lost recovery key's version listed it again", steps: []version{
			{rotate, []ssh.Signer{r1, p.phone}},
			{func(d *policydoc.Doc) { addAdmin(d, recoveryKey(r1, "recovery-1")) }, []ssh.Signer{r2}},
			{renew, []ssh.Signer{r1}},
		}, held: 1, lost: []ssh.Signer{r2}, want: Base{Version: 2, Reached: 1}},
		{name: "a version that the recovery key signed which replaced the one before it", steps: []version{
			{rotate, []ssh.Signer{r1, p.phone}}, {renew, []ssh.Signer{r2}},
		}, held: 1, want: Base{Version: 3, Reached: 1}},
		{name: "a recovery key's signature merged into a version after the follow", steps: []version{{renew, phone}},
			held: 1, merge: []ssh.Signer{r1}, want: Base{Version: 1, Reached: 1}},
		{name: "2 versions that a recovery key signed, of which the last is the base", steps: []version{
			{renew, []ssh.Signer{r1}}, {renew, phone}, {renew, []ssh.Signer{r1}}, {renew, phone},
		}, held: 1, want: Base{Version: 4, Reached: 1}},
		{name: "no version that a recovery key signed, which leaves version 1", steps: []version{{renew, phone}, {renew, phone}},
			held: 1, want: Base{Version: 1, Reached: 1}},
		{name: "a coordinator that does not serve version 1, which leaves no base", steps: []version{{renew, phone}, {renew, phone}, {renew, phone}},
			held: 1, serve: unserve(1), want: Base{Reached: 3}},
		{name: "a later version that a recovery key signed above a chain that does not reach back", steps: []version{
			{renew, phone}, {renew, []ssh.Signer{r1}},
		}, held: 2, serve: unserve(1), want: Base{Reached: 2}},
		{name: "a version below the held chain that is another document than the previous above it names", steps: []version{{renew, phone}, {renew, phone}},
			held: 1, serve: serveAt(2, func(t *testing.T, c *chain) policydoc.Signed {
				forged := c.drafts[1]
				forged.Expires += 100
				return signDoc(t, forged, p.phone)
			}), want: Base{Reached: 3}},
		{name: "a version below the held chain that the previous above it names but that is another version", steps: []version{
			{renew, phone}, {func(d *policydoc.Doc) { d.Previous = firstHash }, phone},
		}, held: 1, serve: serveAt(2, func(_ *testing.T, c *chain) policydoc.Signed { return c.docs[0] }), want: Base{Reached: 3}},
		{name: "a version below the held chain whose signatures don't verify under the version before it", steps: []version{{renew, phone}, {renew, phone}},
			held: 1, serve: serveAt(2, func(t *testing.T, c *chain) policydoc.Signed { return signDoc(t, c.drafts[1], p.tablet) }),
			want: Base{Reached: 3}},
		{name: "a version below the held chain that carries 1 signer's signature twice", steps: []version{{renew, phone}, {renew, phone}},
			held: 1, serve: serveAt(2, func(t *testing.T, c *chain) policydoc.Signed { return signDoc(t, c.drafts[1], p.phone, p.phone) }),
			want: Base{Version: 1, Reached: 1}},
		{name: "a version 1 below the held chain that is signed below its own threshold",
			first: func(d *policydoc.Doc) { d.AdminThreshold = 2 }, steps: []version{{renew, phone}},
			held: 1, want: Base{Reached: 2}},
		{name: "a version below the held chain with a recovery key signature merged in after the owner signed it",
			steps: []version{{renew, phone}, {renew, phone}}, held: 1,
			serve: serveAt(2, func(t *testing.T, c *chain) policydoc.Signed { return signDoc(t, c.drafts[1], p.phone, r1) }),
			want:  Base{Version: 1, Reached: 1}},
		{name: "a version below the held chain whose signers fall short of check 5", steps: []version{{console, phone}, {renew, phone}},
			held: 1, want: Base{Reached: 3}},
		{name: "a version below the held chain that a recovery key signed alone, which needs it", steps: []version{
			{console, []ssh.Signer{r1}}, {renew, phone},
		}, held: 1, want: Base{Version: 2, Reached: 1}},
		{name: "a version below the held chain that 2 recovery keys signed, of which each passes without the other",
			first: func(d *policydoc.Doc) { addAdmin(d, recoveryKey(r2, "recovery-2")) },
			steps: []version{{console, []ssh.Signer{r1, r2}}, {renew, phone}}, held: 1, want: Base{Version: 1, Reached: 1}},
		{name: "a rotation below the held chain that 2 recovery keys signed and needs both of", steps: []version{
			{rotate, []ssh.Signer{r1, r2}}, {renew, phone},
		}, held: 1, want: Base{Version: 2, Reached: 1}},
		{name: "a fetch below the held chain that fails", steps: []version{{renew, phone}}, held: 1,
			serve: func(*testing.T, *chain, uint64) (policydoc.Signed, bool, error) {
				return policydoc.Signed{}, false, down
			}, err: down},
		{name: "no verified chain", steps: nil, held: 0, err: policydoc.ErrInvalid},
		{name: "a held chain that starts at version 0", steps: []version{{renew, phone}}, held: 1,
			edit: func(h []Link) []Link { h[0].Version = 0; return h }, err: policydoc.ErrInvalid},
		{name: "a held chain that skips a version", steps: []version{{renew, phone}, {renew, phone}, {renew, phone}}, held: 3,
			edit: func(h []Link) []Link { return slices.Delete(h, 1, 2) }, err: policydoc.ErrInvalid},
		{name: "a held chain whose version links to another document than the one before it", steps: []version{{renew, phone}, {renew, phone}},
			held: 2, edit: func(h []Link) []Link { h[1].Previous = h[0].Previous; return h }, err: policydoc.ErrInvalid},
	} {
		t.Run(tc.name, func(t *testing.T) {
			start := first
			if tc.first != nil {
				tc.first(&start)
			}
			c := newChain(t, start, phone, tc.steps...)
			held := c.links(len(c.docs) - tc.held + 1)
			if tc.edit != nil {
				held = tc.edit(held)
			}
			if tc.merge != nil {
				oldest := len(c.docs) - tc.held
				c.docs[oldest] = signDoc(t, c.drafts[oldest], append(c.by[oldest], tc.merge...)...)
			}
			if tc.serve != nil {
				c.serve = func(version uint64) (policydoc.Signed, bool, error) { return tc.serve(t, c, version) }
			}
			var lost []string
			for _, s := range tc.lost {
				lost = append(lost, lineOf(s.PublicKey()))
			}
			got, err := FindBase(t.Context(), v, c.fetch, held, lost)
			if !errors.Is(err, tc.err) {
				t.Fatalf("FindBase: %v, want %v", err, tc.err)
			}
			want := tc.want
			if want.Version != 0 {
				want.Hash = policydoc.Hash(c.docs[want.Version-1].Doc)
			}
			if got != want {
				t.Fatalf("FindBase = %+v, want %+v", got, want)
			}
		})
	}
}

func recoveryKey(s ssh.Signer, label string) policydoc.AdminKey {
	return policydoc.AdminKey{Key: lineOf(s.PublicKey()), Label: label, Kind: policydoc.KindRecovery}
}

func (c *chain) links(from int) []Link {
	var out []Link
	for i := from - 1; i < len(c.docs); i++ {
		l := Link{Version: c.drafts[i].Version, Hash: policydoc.Hash(c.docs[i].Doc), Previous: c.drafts[i].Previous, Recovery: c.drafts[i].RecoveryKeys()}
		for _, s := range c.by[i] {
			l.Signers = append(l.Signers, lineOf(s.PublicKey()))
		}
		out = append(out, l)
	}
	return out
}
