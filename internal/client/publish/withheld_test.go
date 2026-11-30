package publish

import (
	"slices"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/client/held"
	"github.com/tilism-labs/tilism-access/internal/host/spool/wire"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/hostreport"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

func TestHostPushComparesARefusingHostWithTheDocumentItSent(t *testing.T) {
	t.Parallel()
	gives := serversFile + "grants:\n  - {who: owner, as: deploy, on: web1}\n"
	want := []string{
		`refused version 3 with "useradd failed" and still runs version 2, which still gives what you removed, listed below. Fix the cause and publish again`,
		`still gives what you removed: the admin login "deploy@web1"`,
	}
	const unverified = `refused version 3 with "useradd failed" and still runs version 2, and what it still gives that you removed can't be shown, because ` +
		`the document that this device sent does not verify under your keys: ` +
		`"publish: signature in tlmaccess-grants: sshsig: not enough trusted signers: 0 trusted signers verified, 1 needed: sshsig: signing key is not trusted: 1 signatures by keys outside the trusted set were ignored". Fix the cause and publish again`
	heldThird := func(t *testing.T, w *world) *held.Document {
		applied, _ := w.co.chainAt(t, "web1", 1)
		w.holdAfter(t, applied, func(g *bundle.Grants) { g.Accounts = bundle.Entries[bundle.Account]{} })
		chain, _, err := held.Load(w.paths.Owner, tenant, "web1")
		if err != nil || len(chain.Grants) == 0 {
			t.Fatalf("held.Load = %d documents, %v, want the held version 3", len(chain.Grants), err)
		}
		return &chain.Grants[len(chain.Grants)-1]
	}
	tests := []struct {
		name  string
		third func(t *testing.T, w *world) (refused string, sent *held.Document)
		says  []string
	}{
		{name: "a held document that the service never took", third: func(t *testing.T, w *world) (string, *held.Document) {
			sent := heldThird(t, w)
			return sent.Hash, sent
		}},
		{name: "a held document that a stranger's key signed, whose reason is said whole before what failed", third: func(t *testing.T, w *world) (string, *held.Document) {
			sent := heldThird(t, w)
			entry, err := sent.Entry()
			if err != nil {
				t.Fatal(err)
			}
			stranger, _ := ed25519Signer(t)
			sig, err := sshsig.Sign(stranger, bundle.NamespaceGrants, entry.GetObject())
			if err != nil {
				t.Fatal(err)
			}
			env, err := wire.Parse(sent.Line)
			if err != nil {
				t.Fatal(err)
			}
			env.Sigs = [][]byte{sig}
			if sent.Line, err = wire.Encode(env); err != nil {
				t.Fatal(err)
			}
			return sent.Hash, sent
		}, says: []string{unverified}},
		{name: "no held document, so the document that the service serves", third: func(t *testing.T, w *world) (string, *held.Document) {
			if _, err := w.publishFile(t, serversFile); err != nil {
				t.Fatal(err)
			}
			_, hash := w.co.chainAt(t, "web1", 2)
			return hash, nil
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := statusWorld(t)
			if _, err := w.publishFile(t, gives); err != nil {
				t.Fatal(err)
			}
			refused, sent := tc.third(t, w)
			_, hash := w.co.chainAt(t, "web1", 1)
			report := hostreport.AppliedReport{Host: "web1", Hash: hash, Version: 2,
				Rejected: hostreport.Rejection{Hash: refused, Version: 3, Text: "useradd failed"}}
			var got []string
			for _, f := range w.publisher().Withheld(t.Context(), "web1", report, sent) {
				got = append(got, f.Line())
			}
			wanted := want
			if tc.says != nil {
				wanted = tc.says
			}
			if !slices.Equal(got, wanted) {
				t.Errorf("Withheld says\n%q\nwant\n%q", got, wanted)
			}
		})
	}
}
