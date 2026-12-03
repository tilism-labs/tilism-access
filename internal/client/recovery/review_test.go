package recovery

import (
	"bytes"
	"errors"
	"slices"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

func TestReviewListsTheWideningsOfAVersionThatOnlyATaintedKeySigned(t *testing.T) {
	p := newPeople(t)
	h, err := walk(t, p.takeOver(t, version{func(d *policydoc.Doc) { addAgent(t, d, "c", p.botC) }, []ssh.Signer{p.tablet}}), p)
	if err != nil {
		t.Fatalf("Walk: %v", err)
	}
	var out bytes.Buffer
	if _, err := Review(&out, func(string) (bool, error) { return false, nil }, lineOf(p.laptop.PublicKey()), h, Limits{AdminRoom: 1}); err != nil {
		t.Fatalf("Review: %v", err)
	}
	if want := `signed by "tablet": the agent "c"`; !strings.Contains(out.String(), want) {
		t.Errorf("the document lacks %q:\n%s", want, out.String())
	}
}

func TestReviewAsksNothingOfARecoveryKeyThatOnlyTheLostKeyAddedAndDoesNotSayNoKeyWasAdded(t *testing.T) {
	p := newPeople(t)
	first := p.first()
	first.AdminKeys = policydoc.NewList(admin(p.phone, "phone"), policydoc.AdminKey{Key: lineOf(p.laptop.PublicKey()), Label: "laptop", Kind: policydoc.KindRecovery})
	tablet := policydoc.AdminKey{Key: lineOf(p.tablet.PublicKey()), Label: "tablet", Kind: policydoc.KindRecovery}
	c := newChain(t, first, []ssh.Signer{p.phone}, version{func(d *policydoc.Doc) { addAdmin(d, tablet) }, []ssh.Signer{p.laptop}})
	h, err := walk(t, c, p)
	if err != nil {
		t.Fatalf("Walk: %v", err)
	}
	lost := lineOf(p.laptop.PublicKey())
	var out bytes.Buffer
	chosen, err := Review(&out, func(q string) (bool, error) { return false, errors.New("a question about " + q) }, lost, h, Limits{AdminRoom: 1})
	if err != nil || len(chosen) != 0 {
		t.Fatalf("Review chose %v with the error %v, want no key and no question", named(chosen), err)
	}
	if got := named(h.Kept(lost)); !slices.Equal(got, []string{"admin tablet"}) {
		t.Errorf("the review kept %v, want the tablet alone", got)
	}
	if strings.Contains(out.String(), "No admin key") {
		t.Errorf("the document says that no key was added only by the laptop's versions, which the tablet's presence contradicts:\n%s", out.String())
	}
}

func TestReviewListsTheVersionsAndAsksAboutEachKeyThatOnlyTheLostKeyAdded(t *testing.T) {
	p := newPeople(t)
	h, err := walk(t, p.takeOver(t), p)
	if err != nil {
		t.Fatalf("Walk: %v", err)
	}
	lost := lineOf(p.laptop.PublicKey())
	spare := []string{lineOf(p.laptopRead.PublicKey())}
	tests := []struct {
		name       string
		room       int
		answers    []bool
		wantAsked  int
		wantChosen []string
		wantStays  bool
	}{
		{name: "every default", room: 1, answers: []bool{true, true}, wantAsked: 2, wantChosen: []string{"admin tablet", "agent a"}},
		{name: "a no keeps the key", room: 1, answers: []bool{false, true}, wantAsked: 2, wantChosen: []string{"agent a"}},
		{name: "no room for an admin key", room: 0, answers: []bool{true}, wantAsked: 1, wantChosen: []string{"agent a"}, wantStays: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			var asked []string
			ask := func(question string) (bool, error) {
				asked = append(asked, question)
				if len(asked) > len(tc.answers) {
					return false, errors.New("a question that the row has no answer for")
				}
				return tc.answers[len(asked)-1], nil
			}
			chosen, err := Review(&out, ask, lost, h, Limits{Spare: spare, AdminRoom: tc.room})
			if err != nil {
				t.Fatalf("Review: %v", err)
			}
			if got := named(chosen); !slices.Equal(got, tc.wantChosen) || len(asked) != tc.wantAsked {
				t.Errorf("chosen %v after %d questions (%q), want %v after %d", got, len(asked), asked, tc.wantChosen, tc.wantAsked)
			}
			text := out.String()
			for _, want := range []string{
				`version 3, signed by "laptop"`, `version 4, signed by "phone"`, `signed by "laptop": the admin key "tablet"`, `This removes the key "laptop" from your account`,
			} {
				if !strings.Contains(text, want) {
					t.Errorf("the document lacks %q:\n%s", want, text)
				}
			}
			if strings.Contains(text, `signed by "phone": the agent "b"`) {
				t.Errorf("the document lists a widening of a version that the lost key did not sign:\n%s", text)
			}
			if stays := strings.Contains(text, "stays, because"); stays != tc.wantStays {
				t.Errorf("the document says an admin key stays = %v, want %v:\n%s", stays, tc.wantStays, text)
			}
		})
	}
}
