package publish

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"google.golang.org/protobuf/proto"

	"github.com/tilism-labs/tilism-access/internal/client/changes"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/signer"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

type countingVerifier struct {
	inner *sshsig.OpenSSHVerifier
	msgs  [][]byte
}

func (c *countingVerifier) VerifyAll(ctx context.Context, keys []ssh.PublicKey, namespace string, msg []byte, armored [][]byte, need int) (sshsig.Verified, error) {
	c.msgs = append(c.msgs, bytes.Clone(msg))
	return c.inner.VerifyAll(ctx, keys, namespace, msg, armored, need)
}

func (c *countingVerifier) askedAbout(msg []byte) bool {
	return slices.ContainsFunc(c.msgs, func(m []byte) bool { return bytes.Equal(m, msg) })
}

// signedBy is c with every document signed afresh by signers, in order, and with none of its earlier signatures. With no
// signer, every document has no signature.
func signedBy(t *testing.T, c changes.Change, signers ...ssh.Signer) changes.Change {
	t.Helper()
	return resigned(t, c, false, signers)
}

func alsoSignedBy(t *testing.T, c changes.Change, signers ...ssh.Signer) changes.Change {
	t.Helper()
	return resigned(t, c, true, signers)
}

func cloneOf[M proto.Message](t *testing.T, m M) M {
	t.Helper()
	clone, ok := proto.Clone(m).(M)
	if !ok {
		t.Fatalf("a clone of %T is not a %T", m, m)
	}
	return clone
}

func resigned(t *testing.T, c changes.Change, keep bool, signers []ssh.Signer) changes.Change {
	t.Helper()
	out := changes.Change{Pair: cloneOf(t, c.Pair)}
	for _, g := range c.Grants {
		out.Grants = append(out.Grants, changes.Grants{Server: g.Server, Request: cloneOf(t, g.Request)})
	}
	sign := func(e *commonv1.Entry, namespace string) {
		if !keep {
			e.Sigs = nil
		}
		for _, s := range signers {
			sig, err := sshsig.Sign(s, namespace, e.GetObject())
			if err != nil {
				t.Fatal(err)
			}
			e.Sigs = append(e.Sigs, sig)
		}
	}
	sign(out.Pair.Policy, policydoc.Namespace)
	sign(out.Pair.Keylist, policydoc.KeyListNamespace)
	for _, g := range out.Grants {
		sign(g.Request.Grants, bundle.NamespaceGrants)
	}
	return out
}

func (w *world) foreignChange(t *testing.T, edit func(*policydoc.Doc), signers ...ssh.Signer) changes.Change {
	t.Helper()
	doc := w.headDoc(t)
	doc.Previous, doc.Version, doc.Expires = policydoc.Hash(w.co.head.GetObject()), doc.Version+1, doc.Expires+1
	edit(&doc)
	raw, err := policydoc.Encode(&doc)
	if err != nil {
		t.Fatal(err)
	}
	list, err := policydoc.EncodeKeyList(policydoc.NewKeyList(doc, policydoc.Hash(raw)))
	if err != nil {
		t.Fatal(err)
	}
	pair := &ownerv1.PublishPolicyRequest{Policy: &commonv1.Entry{Object: raw}, Keylist: &commonv1.Entry{Object: list}}
	return signedBy(t, changes.Change{Pair: pair}, signers...)
}

// anotherTenantsAdmin is an admin key of a second account's head: really an admin key somewhere, and no admin key of the head
// that a [thresholdTwoWorld] follows.
func anotherTenantsAdmin(t *testing.T) ssh.Signer {
	t.Helper()
	other := newWorld(t, "", func(s *keys.State) { s.Tenant = "223e4567-e89b-42d3-a456-426614174000" })
	if err := other.publish(t); err != nil {
		t.Fatalf("the first publish of the other tenant: %v", err)
	}
	if got := other.headDoc(t).Tenant; got == tenant {
		t.Fatalf("the other head is for tenant %q, want another tenant than %q", got, tenant)
	}
	return other.phone
}

// keptElsewhere is a change of the head's break-glass keys, which needs the threshold of 2 admin keys, that this device kept
// and signed once and then took out of the store, so that it holds none.
func (w *world) keptElsewhere(t *testing.T) changes.Change {
	t.Helper()
	w.keepAWaitingChange(t)
	kept := w.keptChange(t)
	if err := os.Remove(w.storeFile()); err != nil {
		t.Fatal(err)
	}
	return kept
}

func serversElsewhere(t *testing.T) (*world, changes.Change) {
	t.Helper()
	w, _ := serverWorld(t, "")
	w.writePolicy(t, "hosts: {}\n")
	w.phonePublishes(t, func(d *policydoc.Doc) { d.AdminThreshold = 2 })
	w.follow(t)
	w.writePolicy(t, serversFile)
	w.admin.In = strings.NewReader("y\n")
	if err := w.publish(t); !errors.Is(err, ErrChangeWaits) {
		t.Fatalf("the change that needs 2 keys for its documents: publish = %v, want %v", err, ErrChangeWaits)
	}
	kept := w.keptChange(t)
	if len(kept.Grants) != 2 {
		t.Fatalf("the kept change holds %d grants documents, want 2", len(kept.Grants))
	}
	if err := os.Remove(w.storeFile()); err != nil {
		t.Fatal(err)
	}
	return w, kept
}

func withGrants(t *testing.T, w *world, c changes.Change, i int, server string, edit func(*bundle.Grants)) changes.Change {
	t.Helper()
	c = signedBy(t, c, w.phone)
	g := grantsOf(t, c.Grants[i].Request.Grants)
	edit(&g)
	_, raw, err := bundle.NewGrantsDraft(g)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := sshsig.Sign(w.phone, bundle.NamespaceGrants, raw)
	if err != nil {
		t.Fatal(err)
	}
	c.Grants[i] = changes.Grants{Server: server, Request: &ownerv1.PublishGrantsRequest{Grants: &commonv1.Entry{Object: raw, Sigs: [][]byte{sig}}}}
	return c
}

func exported(t *testing.T, c changes.Change) string {
	t.Helper()
	raw, err := changes.Encode(t.Context(), c)
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "change.json")
	if err := os.WriteFile(file, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return file
}

type untouched struct {
	asked    []string
	requests int
	grants   int
}

func (w *world) watch(t *testing.T) untouched {
	t.Helper()
	return untouched{asked: w.asked(t), requests: len(w.co.requests), grants: len(w.co.grants)}
}

func (w *world) checkUntouched(t *testing.T, before untouched) {
	t.Helper()
	if now := w.watch(t); !slices.Equal(now.asked, before.asked) || now.requests != before.requests || now.grants != before.grants {
		t.Errorf("the helper was asked %v and the coordinator took %d policies and %d documents, want %v, %d and %d: an import signs and sends nothing",
			now.asked, now.requests, now.grants, before.asked, before.requests, before.grants)
	}
}

func TestImportKeepsAChangeOnlyWhenEverySignatureVerifies(t *testing.T) {
	t.Parallel()
	noEdit := func(*policydoc.Doc) {}
	needsTwo := func(t *testing.T) func(*policydoc.Doc) {
		line := keyLineOf(t)
		return func(d *policydoc.Doc) { d.BreakGlass = policydoc.NewList(line) }
	}
	tests := []struct {
		name      string
		setup     func(t *testing.T) (*world, changes.Change)
		refuses   error
		says      string
		keptNeeds string
	}{
		{"a change that the phone signed, which is 1 of the 2 keys that it needs", func(t *testing.T) (*world, changes.Change) {
			w := thresholdTwoWorld(t)
			return w, w.foreignChange(t, needsTwo(t), w.phone)
		}, nil, "", "needs 1 more of your admin keys. Admin keys that have not signed it: mac, backup-1"},
		{"a change with grants documents that the phone signed", func(t *testing.T) (*world, changes.Change) {
			w, c := serversElsewhere(t)
			return w, signedBy(t, c, w.phone)
		}, nil, "", "needs 1 more of your admin keys"},
		{"a change that the phone and this device signed, which has every signature", func(t *testing.T) (*world, changes.Change) {
			w := thresholdTwoWorld(t)
			return w, alsoSignedBy(t, w.keptElsewhere(t), w.phone)
		}, nil, "", "It has every signature that it needs"},
		{"a change whose file carries the refusal that another device recorded", func(t *testing.T) (*world, changes.Change) {
			w := thresholdTwoWorld(t)
			c := w.foreignChange(t, needsTwo(t), w.phone)
			c.Refused = changes.RefusedFinal
			return w, c
		}, nil, "", "needs 1 more of your admin keys"},
		{"a change whose file names the owner change that another device built it for", func(t *testing.T) (*world, changes.Change) {
			w := thresholdTwoWorld(t)
			c := w.foreignChange(t, needsTwo(t), w.phone)
			c.OwnerChange = "o-00112233445566778899aabbccddeeff"
			return w, c
		}, nil, "", "needs 1 more of your admin keys"},
		{"a change that owes the revocation of an agent", func(t *testing.T) (*world, changes.Change) {
			w := thresholdTwoWorld(t)
			c := w.foreignChange(t, needsTwo(t), w.phone)
			c.OwnerChange, c.Revoke, c.RevokeKey = "o-00112233445566778899aabbccddeeff", "deploy-bot", keyLineOf(t)
			return w, c
		}, nil, "owes the revocation of the agent", ""},
		{"a change that adds a key, which signs its policy and its key list beside the phone", func(t *testing.T) (*world, changes.Change) {
			w := thresholdTwoWorld(t)
			tablet := p256Signer(t)
			line := lineOf(tablet.PublicKey())
			return w, w.foreignChange(t, func(d *policydoc.Doc) {
				d.AdminKeys = policydoc.NewList(append(adminKeys(*d), policydoc.AdminKey{Key: line, Label: "tablet", Kind: "device"})...)
			}, w.phone, tablet)
		}, nil, "", "needs 1 more of your admin keys"},
		{"a signature by an admin key of another tenant's head, beside the phone's", func(t *testing.T) (*world, changes.Change) {
			stranger := anotherTenantsAdmin(t)
			w := thresholdTwoWorld(t)
			return w, w.foreignChange(t, noEdit, w.phone, stranger)
		}, sshsig.ErrQuorum, "", ""},
		{"the same signature twice", func(t *testing.T) (*world, changes.Change) {
			w := thresholdTwoWorld(t)
			c := w.foreignChange(t, noEdit, w.phone)
			c.Pair.Policy.Sigs = append(c.Pair.Policy.Sigs, c.Pair.Policy.Sigs[0])
			return w, c
		}, sshsig.ErrDuplicateSigner, "", ""},
		{"a change of version head+2", func(t *testing.T) (*world, changes.Change) {
			w := thresholdTwoWorld(t)
			return w, w.foreignChange(t, func(d *policydoc.Doc) { d.Version++ }, w.phone)
		}, policydoc.ErrChain, "", ""},
		{"a change of version head+1 that follows another document", func(t *testing.T) (*world, changes.Change) {
			w := thresholdTwoWorld(t)
			return w, w.foreignChange(t, func(d *policydoc.Doc) { d.Previous = policydoc.Hash([]byte("another policy")) }, w.phone)
		}, policydoc.ErrChain, "", ""},
		{"a change that expired 1 second ago", func(t *testing.T) (*world, changes.Change) {
			w := thresholdTwoWorld(t)
			return w, w.foreignChange(t, func(d *policydoc.Doc) { d.Expires = time.Now().Add(-time.Second).Unix() }, w.phone)
		}, policydoc.ErrExpired, "", ""},
		{"a key list that is another policy's", func(t *testing.T) (*world, changes.Change) {
			w := thresholdTwoWorld(t)
			c := w.foreignChange(t, noEdit, w.phone)
			doc, err := c.Doc()
			if err != nil {
				t.Fatal(err)
			}
			other, err := policydoc.EncodeKeyList(policydoc.NewKeyList(doc, policydoc.Hash([]byte("another policy"))))
			if err != nil {
				t.Fatal(err)
			}
			c.Pair.Keylist.Object = other
			return w, signedBy(t, c, w.phone)
		}, nil, "its key list is not the key list of its policy", ""},
		{"a grants document of a server that the policy does not name", func(t *testing.T) (*world, changes.Change) {
			w, c := serversElsewhere(t)
			return w, withGrants(t, w, c, 0, "web9", func(g *bundle.Grants) { g.Server = "web9" })
		}, signer.ErrShape, "", ""},
		{"a grants document that the phone signed and a key that the head does not list signed beside it", func(t *testing.T) (*world, changes.Change) {
			w, c := serversElsewhere(t)
			c = signedBy(t, c, w.phone)
			c.Grants[0] = alsoSignedBy(t, c, p256Signer(t)).Grants[0]
			return w, c
		}, sshsig.ErrQuorum, "", ""},
		{"a grants document with another expiry than the change's, which ties to another policy", func(t *testing.T) (*world, changes.Change) {
			w, c := serversElsewhere(t)
			return w, withGrants(t, w, c, 0, "web1", func(g *bundle.Grants) { g.Expires-- })
		}, signer.ErrShape, "", ""},
		{"a grants document that is labelled with another server", func(t *testing.T) (*world, changes.Change) {
			w, c := serversElsewhere(t)
			c = signedBy(t, c, w.phone)
			c.Grants[0].Server = "web2"
			c.Grants[1].Server = "web1"
			return w, c
		}, nil, "labels a set of access rules for server web2", ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w, c := tc.setup(t)
			file := exported(t, c)
			before := w.watch(t)
			err := w.publisher().ImportChange(t.Context(), file)
			w.checkUntouched(t, before)
			_, statErr := os.Stat(w.storeFile())
			switch {
			case tc.refuses == nil && tc.says == "":
				if err != nil || statErr != nil {
					t.Fatalf("import = %v, and the store is %v, want the change kept", err, statErr)
				}
				// The refusal and the owner change of the file's maker are not this device's, so the store holds the change with neither.
				c.Refused, c.OwnerChange = changes.NotRefused, ""
				want, encErr := changes.Encode(t.Context(), c)
				got, readErr := os.ReadFile(w.storeFile())
				if encErr != nil || readErr != nil || !bytes.Equal(got, want) {
					t.Errorf("the store holds %d bytes (%v), want the %d that the change encodes to with no refusal (%v)", len(got), readErr, len(want), encErr)
				}
				for _, s := range []string{c.ID(), tc.keptNeeds, "Nothing was signed or sent"} {
					if !strings.Contains(w.out.String(), s) {
						t.Errorf("the owner was told %q, want it to say %q", w.out.String(), s)
					}
				}
			default:
				if err == nil || (tc.refuses != nil && !errors.Is(err, tc.refuses)) || !strings.Contains(err.Error(), tc.says) || !strings.Contains(err.Error(), "nothing was kept") {
					t.Errorf("import = %v, want a refusal that wraps %v, says %q and says that nothing was kept", err, tc.refuses, tc.says)
				}
				if !errors.Is(statErr, os.ErrNotExist) {
					t.Errorf("the store is %v after a refused import, want none", statErr)
				}
			}
		})
	}
}

func TestImportRefusesAChangeWithNoSignatureBeforeTheVerifierRuns(t *testing.T) {
	t.Parallel()
	w := thresholdTwoWorld(t)
	c := w.foreignChange(t, func(*policydoc.Doc) {})
	counting := &countingVerifier{inner: w.verifier}
	p := w.publisher()
	p.Verifier = counting
	err := p.ImportChange(t.Context(), exported(t, c))
	if err == nil || !strings.Contains(err.Error(), "has no signature") || counting.askedAbout(c.Pair.GetPolicy().GetObject()) {
		t.Errorf("import = %v, and the verifier was asked about the policy = %v, want a refusal that says the policy has no signature, and no call", err, counting.askedAbout(c.Pair.GetPolicy().GetObject()))
	}
}

func TestImportRefusesWhileAChangeWaits(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"a file that holds a change that verifies", "a file that does not exist"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := thresholdTwoWorld(t)
			file := filepath.Join(t.TempDir(), "missing.json")
			if strings.Contains(name, "verifies") {
				file = exported(t, w.foreignChange(t, func(*policydoc.Doc) {}, w.phone))
			}
			w.keepAWaitingChange(t)
			held, before := w.keptChange(t), w.watch(t)
			bytesBefore, err := os.ReadFile(w.storeFile())
			if err != nil {
				t.Fatal(err)
			}
			err = w.publisher().ImportChange(t.Context(), file)
			if err == nil || !strings.Contains(err.Error(), "holds change "+held.ID()) {
				t.Errorf("import = %v, want a refusal that names the held change %s", err, held.ID())
			}
			if after, readErr := os.ReadFile(w.storeFile()); readErr != nil || !bytes.Equal(after, bytesBefore) {
				t.Errorf("the store is %q (%v) after the refused import, want it as it was", after, readErr)
			}
			w.checkUntouched(t, before)
		})
	}
}

func TestImportReadsOnlyARegularFileUnderTheCap(t *testing.T) {
	t.Parallel()
	t.Run("a FIFO", func(t *testing.T) {
		t.Parallel()
		w := thresholdTwoWorld(t)
		fifo := filepath.Join(t.TempDir(), "change.fifo")
		if err := syscall.Mkfifo(fifo, 0o600); err != nil {
			t.Skipf("no FIFO here: %v", err)
		}
		done := make(chan error, 1)
		go func() { done <- w.publisher().ImportChange(t.Context(), fifo) }()
		select {
		case err := <-done:
			if err == nil || !strings.Contains(err.Error(), "not a regular file") {
				t.Errorf("import = %v, want a refusal that says the FIFO is not a regular file", err)
			}
		case <-time.After(30 * time.Second):
			t.Fatal("the import of a FIFO is blocked")
		}
		if _, err := os.Stat(w.storeFile()); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("the store is %v after the refused import, want none", err)
		}
	})
	t.Run("a file over the cap", func(t *testing.T) {
		t.Parallel()
		w := thresholdTwoWorld(t)
		file := filepath.Join(t.TempDir(), "change.json")
		if err := os.WriteFile(file, bytes.Repeat([]byte("x"), 65), 0o600); err != nil {
			t.Fatal(err)
		}
		p := w.publisher()
		p.maxChangeOverride = 64
		if err := p.ImportChange(t.Context(), file); !errors.Is(err, localstate.ErrTooLarge) {
			t.Errorf("import = %v, want a refusal wrapping %v", err, localstate.ErrTooLarge)
		}
		if _, err := os.Stat(w.storeFile()); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("the store is %v after the refused import, want none", err)
		}
	})
}

func TestAForeignChangeIsHeldToTheChainAndNotToThisDevicesState(t *testing.T) {
	t.Parallel()
	addsAKey := func(t *testing.T) func(*policydoc.Doc) {
		line := newKeyLine(t)
		return func(d *policydoc.Doc) {
			d.AdminKeys = policydoc.NewList(append(adminKeys(*d), policydoc.AdminKey{Key: line, Label: "tablet", Kind: "device"})...)
		}
	}
	tests := []struct {
		name  string
		edit  func(t *testing.T) func(*policydoc.Doc)
		after func(t *testing.T, w *world)
		waits bool
	}{
		{"it adds a key that this device does not hold", addsAKey, func(*testing.T, *world) {}, true},
		{"the head moved after the import", func(*testing.T) func(*policydoc.Doc) { return func(*policydoc.Doc) {} },
			func(t *testing.T, w *world) { w.phonePublishes(t, func(d *policydoc.Doc) { d.Expires += 5 }) }, false},
		{"the change expired after the import", func(*testing.T) func(*policydoc.Doc) { return func(*policydoc.Doc) {} },
			func(_ *testing.T, w *world) {
				w.admin.Now = func() time.Time { return time.Now().Add(2 * DefaultLife) }
				w.co.now = w.admin.Now
			}, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := thresholdTwoWorld(t)
			foreign := w.foreignChange(t, tc.edit(t), w.phone)
			if err := w.publisher().ImportChange(t.Context(), exported(t, foreign)); err != nil {
				t.Fatalf("import = %v", err)
			}
			tc.after(t, w)
			w.admin.In = strings.NewReader("y\n")
			before := w.watch(t)
			err := w.publish(t)
			switch {
			case tc.waits && (!errors.Is(err, ErrChangeWaits) || !strings.Contains(w.out.String(), "tilism approve "+foreign.ID())):
				t.Errorf("publish = %v and the owner was told %q, want %v and tilism approve %s", err, w.out, ErrChangeWaits, foreign.ID())
			case !tc.waits && (err == nil || errors.Is(err, ErrChangeWaits) || !strings.Contains(err.Error(), "tilism change cancel "+foreign.ID())):
				t.Errorf("publish = %v, want a refusal that is no %v and names tilism change cancel %s", err, ErrChangeWaits, foreign.ID())
			}
			w.checkUntouched(t, before)
		})
	}
}

func TestAChangeThatAnotherDeviceCompletedClearsHere(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		file func(t *testing.T, w *world, kept changes.Change) changes.Change
	}{
		{"the file holds the phone's signature alone", func(t *testing.T, w *world, kept changes.Change) changes.Change {
			return signedBy(t, kept, w.phone)
		}},
		{"the file holds the signatures that completed it", func(t *testing.T, w *world, kept changes.Change) changes.Change {
			return alsoSignedBy(t, kept, w.phone)
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := thresholdTwoWorld(t)
			kept := w.keptElsewhere(t)
			if err := w.publisher().ImportChange(t.Context(), exported(t, tc.file(t, w, kept))); err != nil {
				t.Fatalf("import = %v", err)
			}
			doc, err := kept.Doc()
			if err != nil {
				t.Fatal(err)
			}
			w.co.put(doc.Version, alsoSignedBy(t, kept, w.phone).Pair.Policy)
			before := w.watch(t)
			w.out.Reset()
			if err := w.publish(t); err != nil {
				t.Fatalf("publish = %v, want the head recorded", err)
			}
			if _, statErr := os.Stat(w.storeFile()); !errors.Is(statErr, os.ErrNotExist) {
				t.Errorf("the store is %v, want it removed", statErr)
			}
			if got := w.state(t).Head; got == nil || got.Version != doc.Version || !strings.Contains(w.out.String(), "removed") {
				t.Errorf("the head is %+v and the owner was told %q, want version %d recorded and the change removed", got, w.out.String(), doc.Version)
			}
			w.checkUntouched(t, before)
		})
	}
}
