package publish

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect/v2"
	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/client/machine"
	"github.com/tilism-labs/tilism-access/internal/client/policy"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/internal/signer/signertest"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
	"github.com/tilism-labs/tilism-access/pkg/proto/owner/v1/ownerv1connect"
	"github.com/tilism-labs/tilism-access/pkg/readauth"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

type deviceChain struct {
	ownerv1connect.UnimplementedOwnerServiceHandler

	mu          sync.Mutex
	versions    map[uint64]policydoc.Signed
	failAt      uint64
	loseAnswer  bool
	refuseNext  ownerv1.Refusal
	lists       []*commonv1.Entry
	held        []*commonv1.Entry
	hosts       *coordinatorFake
	afterUpload func()
}

func (c *deviceChain) put(version uint64, s policydoc.Signed) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.versions[version] = s
}

func (c *deviceChain) fail(version uint64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.failAt = version
}

func (c *deviceChain) GetPolicy(_ context.Context, req *ownerv1.GetPolicyRequest) (*ownerv1.GetPolicyResponse, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	version := req.GetVersion()
	if version == c.failAt {
		return nil, connect.NewError(connect.CodeUnavailable, "the service is unavailable")
	}
	s, ok := c.versions[version]
	if !ok {
		return nil, connect.NewError(connect.CodeNotFound, "")
	}
	return &ownerv1.GetPolicyResponse{Policy: &commonv1.Entry{Object: s.Doc, Sigs: s.Sigs}}, nil
}

func (c *deviceChain) PublishPolicy(_ context.Context, req *ownerv1.PublishPolicyRequest) (*ownerv1.PublishPolicyResponse, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.lists = append(c.lists, req.GetKeylist())
	object := req.GetPolicy().GetObject()
	draft, err := policydoc.ParseDraft(object)
	if err != nil {
		return nil, err
	}
	doc := draft.DraftDoc()
	refusal := c.refuseNext
	c.refuseNext = ownerv1.Refusal_REFUSAL_UNSPECIFIED
	if served, ok := c.versions[doc.Version]; !ok || !bytes.Equal(served.Doc, object) || !ownKeyList(doc, object, req.GetKeylist()) {
		refusal = ownerv1.Refusal_REFUSAL_CHAIN
	}
	if refusal != ownerv1.Refusal_REFUSAL_UNSPECIFIED {
		return &ownerv1.PublishPolicyResponse{Verdict: ownerv1.UploadVerdict_UPLOAD_VERDICT_REFUSED, Refusal: &refusal, KeylistRefused: true}, nil
	}
	c.held = append(c.held, req.GetKeylist())
	if c.loseAnswer {
		c.loseAnswer = false
		return nil, connect.NewError(connect.CodeUnavailable, "the answer was lost")
	}
	if c.afterUpload != nil {
		c.afterUpload()
		c.afterUpload = nil
	}
	return &ownerv1.PublishPolicyResponse{Verdict: ownerv1.UploadVerdict_UPLOAD_VERDICT_DUPLICATE, Version: &doc.Version}, nil
}

func (c *deviceChain) afterNextUpload(f func()) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.afterUpload = f
}

func ownKeyList(doc policydoc.Doc, object []byte, list *commonv1.Entry) bool {
	want, err := policydoc.EncodeKeyList(policydoc.NewKeyList(doc, policydoc.Hash(object)))
	if err != nil || !bytes.Equal(want, list.GetObject()) || len(list.GetSigs()) != 1 {
		return false
	}
	_, err = sshsig.Verify(policydoc.NamespaceKeys(doc), policydoc.KeyListNamespace, want, list.GetSigs()[0])
	return err == nil
}

func (c *deviceChain) sentLists() []*commonv1.Entry {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.lists)
}

func (c *deviceChain) heldLists() []*commonv1.Entry {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.held)
}

func (c *deviceChain) loseNextAnswer() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.loseAnswer = true
}

func (c *deviceChain) refuseNextWith(r ownerv1.Refusal) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.refuseNext = r
}

func (c *deviceChain) guard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, ownerv1connect.OwnerServiceName) && !c.accepts(r) {
			refuseToken(w)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (c *deviceChain) accepts(r *http.Request) bool {
	claimed, ok := tokenKey(r)
	if !ok {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	var newest uint64
	for version := range c.versions {
		newest = max(newest, version)
	}
	draft, err := policydoc.ParseDraft(c.versions[newest].Doc)
	if err != nil {
		return false
	}
	for _, k := range draft.DraftDoc().ReadKeys.All() {
		if pub, err := names.KeyLine(k.Key); err == nil && ssh.FingerprintSHA256(pub) == claimed {
			return true
		}
	}
	return false
}

func tokenKey(r *http.Request) (string, bool) {
	if header := r.Header.Get(readauth.CallHeader); header != "" {
		tok, err := readauth.ParseCall(header)
		if err != nil {
			return "", false
		}
		return tok.Claims().Key, true
	}
	tok, err := readauth.Parse(r.Header.Get(readauth.Header))
	if err != nil {
		return "", false
	}
	return tok.Claims().Key, true
}

func signedPolicy(t *testing.T, doc policydoc.Doc, by ...ssh.Signer) policydoc.Signed {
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

type walkWorld struct {
	*joinWorld
	laptop     ssh.Signer
	anchor     policydoc.Doc
	anchorHash string
}

func newWalkWorld(t *testing.T, tenant string, shape ...func(*policydoc.Doc)) *walkWorld {
	t.Helper()
	return walkWorldOf(t, newJoinWorld(t, false), tenant, shape...)
}

func walkWorldOf(t *testing.T, jw *joinWorld, tenant string, shape ...func(*policydoc.Doc)) *walkWorld {
	t.Helper()
	w := servedChain(t, jw, tenant, shape...)
	w.agent.script(func(a *deviceAgent) { a.reveals = []*ownerv1.InviteReveal{revealOf("laptop", sealedNonce["laptop"])} })
	if err := w.run(t, nil); !errors.Is(err, machine.ErrSetupWaiting) {
		t.Fatalf("the run that takes laptop's reveal = %v, want its code at exit 3", err)
	}
	w.agent.script(func(a *deviceAgent) { a.state = ownerv1.InviteState_INVITE_STATE_APPROVED })
	w.in.DeviceJoin.WaitS = 1
	return w
}

func servedChain(t *testing.T, jw *joinWorld, tenant string, shape ...func(*policydoc.Doc)) *walkWorld {
	t.Helper()
	w := &walkWorld{joinWorld: jw}
	w.read.set(t, helperKeyEnv, helperKeyOther)
	w.laptop, _ = ed25519Signer(t)
	_, laptopRead := ed25519Signer(t)
	// The walk never fetches version 6, but the signer's follow verifies the anchor as the version after it, so the chain
	// serves a version 6 with the same keys whose hash is the anchor's previous.
	sixth := policydoc.Doc{
		Tenant: tenant, Version: 6, Previous: "sha256:" + strings.Repeat("ab", 32), Expires: joinExpires + 7200, AdminThreshold: 1,
		AdminKeys: policydoc.NewList(policydoc.AdminKey{Key: lineOf(w.laptop.PublicKey()), Label: "laptop", Kind: "software"}),
		ReadKeys:  policydoc.NewList(policydoc.ReadKey{Key: laptopRead, Device: "laptop"}),
	}
	w.put(t, sixth)
	w.anchor = sixth
	w.anchor.Version, w.anchor.Previous = 7, policydoc.Hash(signedPolicy(t, sixth).Doc)
	for _, f := range shape {
		f(&w.anchor)
	}
	anchor := signedPolicy(t, w.anchor, w.laptop)
	w.anchorHash = policydoc.Hash(anchor.Doc)
	w.agent.chain.put(7, anchor)
	w.writeToken(t, w.anchorHash)
	return w
}

func (w *walkWorld) device() policy.Device {
	return policy.Device{
		Admin: policydoc.AdminKey{Key: lineOf(signertest.PublicKey()), Label: "desktop", Kind: "se"},
		Read:  policydoc.ReadKey{Key: lineOf(signertest.OtherPublicKey()), Device: "desktop"},
	}
}

func (w *walkWorld) withDevice(d policy.Device) policydoc.Doc {
	next := d.AddedTo(w.anchor)
	next.Version, next.Previous = 8, w.anchorHash
	return next
}

func (w *walkWorld) put(t *testing.T, doc policydoc.Doc) {
	t.Helper()
	w.agent.chain.put(doc.Version, signedPolicy(t, doc, w.laptop))
}

func TestAHeadThatDoesNotHoldTheDevicesKeysIsNoJoin(t *testing.T) {
	tests := []struct {
		name    string
		head    func(w *walkWorld) policydoc.Doc
		wantErr error
		waiting []string
	}{
		{name: "the admin key under another label", head: func(w *walkWorld) policydoc.Doc {
			d := w.device()
			d.Admin.Label, d.Read.Device = "other", "other"
			return w.withDevice(d)
		}, wantErr: machine.ErrSetupWaiting, waiting: []string{waitPublish}},
		{name: "a head that has lapsed", head: func(w *walkWorld) policydoc.Doc {
			head := w.withDevice(w.device())
			head.Expires = joinExpires - 700
			return head
		}, wantErr: policydoc.ErrExpired},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			w := newWalkWorld(t, exampleTenant)
			w.put(t, tc.head(w))
			if err := w.run(t, nil); !errors.Is(err, tc.wantErr) {
				t.Fatalf("the rerun = %v, want %v", err, tc.wantErr)
			}
			if tc.waiting == nil {
				if w.stopID(t) != stopOther {
					t.Errorf("the rerun printed %q, want the stop %s", w.out.String(), stopOther)
				}
				return
			}
			if doc := w.doc(t); !slices.Equal(doc.WaitingFor, tc.waiting) || doc.End != nil {
				t.Errorf("the rerun printed %s, want it waiting for %v", w.out.String(), tc.waiting)
			}
		})
	}
}

func TestTheWalkTellsOffChainFromRetry(t *testing.T) {
	tests := []struct {
		name   string
		tenant string
		shape  func(*policydoc.Doc)
		serve  func(t *testing.T, w *walkWorld)
		end    string
		retry  string
	}{
		{name: "another document at the anchor signed by the owner's keys", serve: func(t *testing.T, w *walkWorld) {
			other := w.anchor
			other.Expires++
			w.agent.chain.put(7, signedPolicy(t, other, w.laptop))
		}, retry: RetryService},
		{name: "an anchor whose signatures don't verify", serve: func(t *testing.T, w *walkWorld) {
			stranger, _ := ed25519Signer(t)
			w.agent.chain.put(7, signedPolicy(t, w.anchor, stranger))
		}, retry: RetryService},
		{name: "an anchor of another tenant", tenant: otherTenant, serve: func(*testing.T, *walkWorld) {}, end: endOffChain},
		{name: "an anchor whose bytes say another version", shape: func(d *policydoc.Doc) { d.Version = 8 },
			serve: func(*testing.T, *walkWorld) {}, end: endOffChain},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var shape []func(*policydoc.Doc)
			if tc.shape != nil {
				shape = append(shape, tc.shape)
			}
			w := newWalkWorld(t, cmp.Or(tc.tenant, exampleTenant), shape...)
			w.put(t, w.withDevice(w.device()))
			tc.serve(t, w)
			if err := w.run(t, nil); !errors.Is(err, machine.ErrSetupWaiting) {
				t.Fatalf("the rerun = %v, want a document at exit 3", err)
			}
			doc := w.doc(t)
			if tc.retry != "" {
				if !slices.Equal(doc.WaitingFor, []string{waitFollow}) || doc.Retry == nil || *doc.Retry != tc.retry || doc.End != nil {
					t.Errorf("the rerun printed %s, want follow with retry %s", w.out.String(), tc.retry)
				}
				return
			}
			if doc.End == nil || *doc.End != tc.end || doc.ForkAt == nil || *doc.ForkAt != 7 {
				t.Fatalf("the rerun printed %s, want the end %s at version 7", w.out.String(), tc.end)
			}
			printed := bytes.Clone(w.out.Bytes())
			w.agent.chain.fail(7)
			if err := w.run(t, nil); !errors.Is(err, machine.ErrSetupWaiting) || !bytes.Equal(w.out.Bytes(), printed) {
				t.Errorf("the run after the end = %v and printed %s, want the same document again", err, w.out.String())
			}
		})
	}
}

func TestAServiceRefusalIsPrintedOnlyAfterWaitS(t *testing.T) {
	w := newWalkWorld(t, exampleTenant)
	w.put(t, w.withDevice(w.device()))
	w.agent.chain.fail(8)
	w.in.DeviceJoin.WaitS = 2
	var stderr bytes.Buffer
	w.publisher.Admin.Err = &stderr
	if err := w.run(t, nil); !errors.Is(err, machine.ErrSetupWaiting) {
		t.Fatalf("the rerun = %v, want it to wait at exit 3", err)
	}
	if doc := w.doc(t); doc.Retry == nil || *doc.Retry != RetryService || w.paused != 2*time.Second {
		t.Errorf("the rerun waited %v and printed %s, want 2s and follow with retry service", w.paused, w.out.String())
	}
	if n := strings.Count(stderr.String(), "tilism: "); n != 1 {
		t.Errorf("stderr holds %d tilism: lines, want 1", n)
	}
}

func TestAfterTheWaitEndsARetryableRefusalIsExpired(t *testing.T) {
	w := newWalkWorld(t, exampleTenant)
	w.put(t, w.withDevice(w.device()))
	w.agent.chain.fail(8)
	w.now = time.Unix(joinExpires, 0).Add(waitGrace)
	var stderr bytes.Buffer
	w.publisher.Admin.Err = &stderr
	if err := w.run(t, nil); !errors.Is(err, machine.ErrSetupWaiting) {
		t.Fatalf("the rerun = %v, want its end at exit 3", err)
	}
	if doc := w.doc(t); doc.End == nil || *doc.End != endExpired || !doc.JoinSent || doc.Retry != nil {
		t.Errorf("the rerun printed %s, want the end expired with join_sent true", w.out.String())
	}
	if !strings.HasPrefix(stderr.String(), "tilism: ") {
		t.Errorf("stderr holds %q, want the refusal's reason", stderr.String())
	}
}
