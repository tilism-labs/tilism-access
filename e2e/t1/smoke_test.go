package t1

import (
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/e2e/fixture"
	"github.com/tilism-labs/tilism-access/internal/citier"
)

func TestT1TheOwnersAdminCertificateLogsInAfterTheFirstDocument(t *testing.T) {
	citier.Require(t)
	for _, row := range rowsToRun(t) {
		t.Run(row.Service, func(t *testing.T) {
			t.Parallel()
			h := startHost(t, row)
			admin, stranger := signer(t), signer(t)
			anchor, err := fixture.Anchor(h.server, admin.PublicKey())
			if err != nil {
				t.Fatal(err)
			}
			if h.traits.refusedID != "" {
				h.requireEnrolRefused(anchor)
				return
			}
			h.putSyncKey()
			h.enrol(anchor)
			now := time.Now()
			doc, err := fixture.Grants(h.server, admin, now)
			if err != nil {
				t.Fatal(err)
			}
			h.send(doc)
			if h.traits.belowFloor {
				h.requireRunRefusedBelowFloor()
				return
			}
			h.requireApplied(doc.Hash)
			h.requireDenialInForce()

			principal := fixture.Principal(fixture.Account, h.server)
			for _, c := range []struct {
				name string
				ca   ssh.Signer
				exit int
			}{{"admin", admin, 0}, {"stranger", stranger, 255}} {
				login, err := fixture.Certificate(c.ca, principal, now)
				if err != nil {
					t.Fatal(err)
				}
				h.requireLogin(c.name, login, c.exit)
			}
		})
	}
}
