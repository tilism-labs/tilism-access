package ca

import (
	"cmp"
	"context"
	"errors"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/sigdoc"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

type fixedPages [][]*commonv1.Entry

func (f fixedPages) GetRecords(_ context.Context, after string) ([]*commonv1.Entry, error) {
	if after == "" && len(f) > 0 {
		return f[0], nil
	}
	for i, page := range f[:max(len(f)-1, 0)] {
		if bundle.RecordID(page[len(page)-1].GetObject()) == after {
			return f[i+1], nil
		}
	}
	return nil, nil
}

type brokenVerifier struct{}

func (brokenVerifier) VerifyAll(context.Context, []ssh.PublicKey, string, []byte, [][]byte, int) (sshsig.Verified, error) {
	return sshsig.Verified{}, sshsig.ErrCannotVerify
}

func TestRefreshFailsAPassThatThePagesCannotBeTrustedFor(t *testing.T) {
	v := newVerifier(t)
	two := []*commonv1.Entry{
		entryOf(t, revocation("agent", bundle.Target{Key: keyLine(agentM)}), readKey),
		entryOf(t, revocation("agent", bundle.Target{CA: keyLine(caKey), ID: "agent-m"}), readKey),
	}
	slices.SortFunc(two, func(a, b *commonv1.Entry) int {
		return cmp.Compare(bundle.RecordID(a.GetObject()), bundle.RecordID(b.GetObject()))
	})
	inOrder := fixedPages{two[:1], two[1:]}
	for _, row := range []struct {
		name           string
		pages          fixedPages
		verifier       sigdoc.Verifier
		records, bytes int
		want           error
	}{
		{"pages in ID order", inOrder, v, 0, 0, nil},
		{"a page whose record sorts below the page before", fixedPages{two[1:], two[:1]}, v, 0, 0, ErrRecordOrder},
		{"a pass past the total of records", inOrder, v, 1, 0, ErrRecordTotal},
		{"a pass past the total of bytes", inOrder, v, 0, entrySize(two[0]), ErrRecordTotal},
		{"a verifier that cannot run", inOrder, brokenVerifier{}, 0, 0, sshsig.ErrCannotVerify},
	} {
		t.Run(row.name, func(t *testing.T) {
			r := NewRecords(row.pages, row.verifier, quiet)
			if row.records > 0 {
				r.records = row.records
			}
			if row.bytes > 0 {
				r.bytes = row.bytes
			}
			if _, err := r.read(t.Context(), recordDoc(readKey), epoch); !errors.Is(err, row.want) {
				t.Errorf("read = %v; want %v", err, row.want)
			}
		})
	}
}

type failingPages struct {
	err   error
	calls int
}

func (f *failingPages) GetRecords(context.Context, string) ([]*commonv1.Entry, error) {
	f.calls++
	return nil, f.err
}

type cutPages struct {
	inner RecordPages
	calls int
	cutAt int
}

func (c *cutPages) GetRecords(ctx context.Context, after string) ([]*commonv1.Entry, error) {
	if c.calls++; c.calls >= c.cutAt {
		return nil, errors.New("the coordinator cut the pass")
	}
	return c.inner.GetRecords(ctx, after)
}

type hangingPages struct{}

func (hangingPages) GetRecords(ctx context.Context, _ string) ([]*commonv1.Entry, error) {
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-time.After(3 * time.Second):
		return nil, errors.New("the call was never cut off")
	}
}

type countingVerifier struct {
	sigdoc.Verifier
	n atomic.Int32
}

func (c *countingVerifier) VerifyAll(ctx context.Context, keys []ssh.PublicKey, ns string, msg []byte, sigs [][]byte, need int) (sshsig.Verified, error) {
	c.n.Add(1)
	return c.Verifier.VerifyAll(ctx, keys, ns, msg, sigs, need)
}

type cancellingVerifier struct {
	sigdoc.Verifier
	cancel context.CancelFunc
}

func (c cancellingVerifier) VerifyAll(ctx context.Context, keys []ssh.PublicKey, ns string, msg []byte, sigs [][]byte, need int) (sshsig.Verified, error) {
	out, err := c.Verifier.VerifyAll(ctx, keys, ns, msg, sigs, need)
	if err == nil {
		c.cancel()
	}
	return out, err
}

func TestRevokedGivesNoVerdictWithoutARecentSetOfTheHead(t *testing.T) {
	d := recordDoc(readKey)
	for _, row := range []struct {
		name string
		read bool
		now  time.Duration
		head policydoc.Doc
		want error
	}{
		{"a set read 120 seconds before", true, 120 * time.Second, d, nil},
		{"no set", false, 0, d, ErrNoRecords},
		{"a set read 121 seconds before", true, 121 * time.Second, d, ErrNoRecords},
		{"a set read after the clock", true, -time.Second, d, ErrNoRecords},
		{"a set read under another head", true, 0, nextHead(readKey), ErrNoRecords},
	} {
		t.Run(row.name, func(t *testing.T) {
			pages := &failingPages{}
			r := NewRecords(pages, nil, quiet)
			if row.read {
				if _, err := r.read(t.Context(), d, epoch); err != nil {
					t.Fatal(err)
				}
			}
			pages.err = errors.New("the coordinator cannot be reached")
			if _, err := r.Revoked(t.Context(), row.head, baseAsk(), epoch.Add(row.now)); !errors.Is(err, row.want) {
				t.Errorf("Revoked = %v; want %v", err, row.want)
			}
		})
	}
}

func TestRevokedReadsAPassOnceTheSetIsOlderThan30Seconds(t *testing.T) {
	v := newVerifier(t)
	d := recordDoc(readKey)
	byID := entryOf(t, revocation("agent", bundle.Target{CA: keyLine(caKey), ID: "agent-m"}), readKey)
	for _, row := range []struct {
		age  time.Duration
		want bool
	}{
		{30 * time.Second, false},
		{31 * time.Second, true},
	} {
		t.Run(row.age.String(), func(t *testing.T) {
			pages := &pagedRecords{}
			r := NewRecords(pages, v, quiet)
			refresh(t, r, pages, round{d, nil}, epoch)
			pages.entries = []*commonv1.Entry{byID}
			if got := revokedAt(t, r, d, baseAsk(), epoch.Add(row.age)); got != row.want {
				t.Errorf("Revoked = %v; want %v", got, row.want)
			}
		})
	}
}

func TestRefreshVerifiesARecordAgainOnlyWhenItsSignaturesOrKeysChange(t *testing.T) {
	v := newVerifier(t)
	d := recordDoc(readKey)
	spareAdmin := recordDoc(readKey)
	spareAdmin.AdminKeys = policydoc.NewList(d.AdminKeys.At(0), policydoc.AdminKey{Key: keyLine(strayKey), Label: "spare", Kind: "software"})
	target := bundle.Target{CA: keyLine(caKey), ID: "agent-m"}
	byOne := entryOf(t, revocation("agent", target), readKey)
	byBoth := entryOf(t, revocation("agent", target), readKey, otherReadKey)
	swapped := &commonv1.Entry{Object: byBoth.GetObject(), Sigs: slices.Clone(byBoth.GetSigs())}
	slices.Reverse(swapped.Sigs)
	for _, row := range []struct {
		name          string
		first, second round
		cut           bool
		again         bool
	}{
		{"the same signatures in another order", round{d, []*commonv1.Entry{byBoth}}, round{d, []*commonv1.Entry{swapped}}, false, false},
		{"a pass that failed after the record", round{d, []*commonv1.Entry{byOne}}, round{d, []*commonv1.Entry{byOne}}, true, false},
		{"an earlier namespace that gained a key", round{d, []*commonv1.Entry{byOne}}, round{spareAdmin, []*commonv1.Entry{byOne}}, false, true},
	} {
		t.Run(row.name, func(t *testing.T) {
			pages := &pagedRecords{entries: row.first.entries}
			cv := &countingVerifier{Verifier: v}
			r := NewRecords(pages, cv, quiet)
			if row.cut {
				r.pages = &cutPages{inner: pages, cutAt: 2}
			}
			if _, err := r.read(t.Context(), row.first.doc, epoch); (err != nil) != row.cut {
				t.Fatalf("first read = %v; want a failure: %v", err, row.cut)
			}
			r.pages = pages
			first := cv.n.Load()
			if first == 0 {
				t.Fatal("the first pass ran no check")
			}
			refresh(t, r, pages, row.second, epoch)
			if again := cv.n.Load() != first; again != row.again {
				t.Errorf("the second pass verified again = %v; want %v", again, row.again)
			}
		})
	}
}

func TestRevokedKeepsNoResultForAHostThatTheHeadDoesNotName(t *testing.T) {
	d := recordDoc(readKey)
	pages := &pagedRecords{}
	r := NewRecords(pages, nil, quiet)
	refresh(t, r, pages, round{d, nil}, epoch)
	for _, host := range []string{"s1", "made-up-1", "made-up-2"} {
		ask := baseAsk()
		ask.Host = host
		revokedAt(t, r, d, ask, epoch)
	}
	if got := len(r.set.byHost); got != 1 {
		t.Errorf("the set holds a result for %d hosts; want 1", got)
	}
}

func TestRevokedStartsNoPassFor5SecondsAfterAFailedOne(t *testing.T) {
	d := recordDoc(readKey)
	for _, row := range []struct {
		name          string
		first, second time.Duration
		calls         int
		want          error
	}{
		{"an ask 3 seconds after the failure, on a set 34 seconds old", 31 * time.Second, 34 * time.Second, 0, nil},
		{"an ask 5 seconds after the failure", 31 * time.Second, 36 * time.Second, 1, nil},
		{"an ask 3 seconds after the failure, on a set 121 seconds old", 118 * time.Second, 121 * time.Second, 0, ErrNoRecords},
	} {
		t.Run(row.name, func(t *testing.T) {
			pages := &failingPages{}
			r := NewRecords(pages, nil, quiet)
			if _, err := r.read(t.Context(), d, epoch); err != nil {
				t.Fatal(err)
			}
			pages.err = errors.New("the coordinator cannot be reached")
			if _, err := r.Revoked(t.Context(), d, baseAsk(), epoch.Add(row.first)); err != nil {
				t.Fatal(err)
			}
			before := pages.calls
			_, err := r.Revoked(t.Context(), d, baseAsk(), epoch.Add(row.second))
			if got := pages.calls - before; got != row.calls || !errors.Is(err, row.want) {
				t.Errorf("the second ask called GetRecords %d times and gave %v; want %d and %v", got, err, row.calls, row.want)
			}
		})
	}
}

func TestRevokedEndsAPassThatHangsAtItsOwnDeadline(t *testing.T) {
	r := NewRecords(hangingPages{}, nil, quiet)
	r.timeout = 20 * time.Millisecond
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	_, err := r.Revoked(ctx, recordDoc(readKey), baseAsk(), epoch)
	if !errors.Is(err, context.DeadlineExceeded) || ctx.Err() != nil {
		t.Errorf("Revoked = %v with the caller's ctx at %v; want the pass's deadline", err, ctx.Err())
	}
}

func TestVerifyFailsWhenItsContextEndsAsAVerificationSucceeds(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	r := NewRecords(nil, cancellingVerifier{newVerifier(t), cancel}, quiet)
	e := entryOf(t, revocation("agent", bundle.Target{CA: keyLine(caKey), ID: "agent-m"}), readKey)
	cands, keys := recordCandidates(recordDoc(readKey))
	if _, _, err := r.verify(ctx, cands, keys, bundle.RecordID(e.GetObject()), e); !errors.Is(err, context.Canceled) {
		t.Errorf("verify = %v; want a failure with %v", err, context.Canceled)
	}
}
