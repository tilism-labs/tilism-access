package apply

import (
	"fmt"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/raceflag"
	"github.com/tilism-labs/tilism-access/internal/testtier"
	"github.com/tilism-labs/tilism-access/packaging"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	"github.com/tilism-labs/tilism-access/pkg/policydoc/policydoctest"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

const (
	// policyPassBound is how far the policy pass may raise the live heap, which leaves the rest of apply's memory limit for the applied grants document
	// that state.Store caches for the run (16 MiB) and for slack.
	policyPassBound     = 56 << 20
	policyPassRaceBound = 68 << 20
	samplePeriod        = 5 * time.Millisecond
	mib                 = 1 << 20
)

// applyMemoryLimit is the GOMEMLIMIT that apply's unit sets, read from the unit file so that the test holds the heap under
// the limit apply runs under.
func applyMemoryLimit(t *testing.T) int64 {
	t.Helper()
	units, err := packaging.ReadUnit("tlmaccess-apply.service")
	must(t, err)
	environment, _ := packaging.Value(units, "Service", "Environment")
	mibs, hasName := strings.CutPrefix(environment, "GOMEMLIMIT=")
	mibs, inMiB := strings.CutSuffix(mibs, "MiB")
	if !hasName || !inMiB {
		t.Fatalf("the apply unit has Environment=%q; want GOMEMLIMIT= in MiB", environment)
	}
	n, err := strconv.ParseInt(mibs, 10, 64)
	must(t, err)
	return n * mib
}

func largestPolicyChain(t *testing.T, signers []ssh.Signer, last uint64) policyChain {
	t.Helper()
	lines := make([]string, len(signers))
	for i, s := range signers {
		lines[i] = line(s.PublicKey())
	}
	doc := policydoctest.Largest(t, lines)
	chain := policyChain{}
	previous := policydoc.Hash([]byte("a policy before the anchor's"))
	for v := uint64(firstPolicy); v <= last; v++ {
		doc.Version, doc.Previous = v, previous
		raw, err := policydoc.Encode(&doc)
		must(t, err)
		sigs := make([][]byte, len(signers))
		for i, s := range signers {
			sigs[i], err = sshsig.Sign(s, policydoc.Namespace, raw)
			must(t, err)
		}
		chain[v] = policydoc.Signed{Doc: raw, Sigs: sigs}
		previous = policydoc.Hash(raw)
	}
	return chain
}

// heapPeak samples HeapAlloc every samplePeriod while a run goes on. raw is an upper bound, since a collection keeps what the
// run allocates while it marks, and net takes that away for the heap's lower bound.
type heapPeak struct {
	raw, net, inUse uint64
	stop            chan struct{}
	done            sync.WaitGroup
}

func startHeapPeak() *heapPeak {
	h := &heapPeak{stop: make(chan struct{})}
	h.done.Add(1)
	go func() {
		defer h.done.Done()
		for {
			select {
			case <-h.stop:
				return
			case <-time.After(samplePeriod):
				var before, m runtime.MemStats
				runtime.ReadMemStats(&before)
				runtime.GC()
				runtime.ReadMemStats(&m)
				made := min(m.TotalAlloc-before.TotalAlloc, m.HeapAlloc)
				h.raw, h.net, h.inUse = max(h.raw, m.HeapAlloc), max(h.net, m.HeapAlloc-made), max(h.inUse, m.HeapInuse)
			}
		}
	}()
	return h
}

func (h *heapPeak) end() (raw, net, inUse uint64) {
	close(h.stop)
	h.done.Wait()
	return h.raw, h.net, h.inUse
}

// The pass over the largest legal documents that 16 admin keys sign raises the live heap by no more than policyPassBound. The
// race detector holds about 10 MiB more of the same run, so a run under it is held to policyPassRaceBound.
func TestPolicyPassStaysWithinApplysMemoryLimit(t *testing.T) {
	testtier.Heavy(t)
	bound := uint64(policyPassBound)
	if raceflag.On {
		bound = policyPassRaceBound
	}
	signers := make([]ssh.Signer, 16)
	for i := range signers {
		signers[i] = signer(t, fmt.Sprintf("policy admin %02d", i))
	}
	for _, c := range []struct {
		name string
		head uint64
		last uint64
	}{
		{"an anchor at 7 and files 7 and 8", 0, 8},
		{"a head at 8 and file 9", 8, 9},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t)
			r.enrol()
			r.unlogged = true
			b := newInbox(t)
			func() {
				chain := largestPolicyChain(t, signers, c.last)
				anchor := policydoc.Anchor{Threshold: 15, Version: firstPolicy, Hash: policydoc.Hash(chain[firstPolicy].Doc)}
				for _, s := range signers {
					anchor.Keys = append(anchor.Keys, line(s.PublicKey()))
				}
				r.anchored(anchor)
				for v := uint64(firstPolicy); v <= c.head; v++ {
					b.putPolicy(v, chain[v])
				}
				if c.head != 0 {
					_, rep, err := r.walk(b)
					must(t, err)
					if len(policyDangers(rep)) != 0 || r.followed().Version != c.head {
						t.Fatalf("the run that sets the head to %d: %q, at version %d", c.head, rep.Dangers, r.followed().Version)
					}
				}
				for v := max(c.head+1, firstPolicy); v <= c.last; v++ {
					b.putPolicy(v, chain[v])
				}
				b.putMarker(c.last)
			}()

			defer debug.SetMemoryLimit(debug.SetMemoryLimit(applyMemoryLimit(t)))
			runtime.GC()
			var before runtime.MemStats
			runtime.ReadMemStats(&before)
			sampler := startHeapPeak()
			_, rep, err := r.walk(b)
			peak, net, inUse := sampler.end()
			var after runtime.MemStats
			runtime.ReadMemStats(&after)

			must(t, err)
			if len(policyDangers(rep)) != 0 || r.followed().Version != c.last {
				t.Fatalf("the measured run was refused (%q) or stopped at version %d; want it followed to %d", rep.Dangers, r.followed().Version, c.last)
			}
			grew := max(peak, before.HeapAlloc) - before.HeapAlloc
			t.Logf("baseline %.1f MiB, peak live %.1f MiB (grew %.1f; net of what the run allocated during the collections, %.1f), peak in use %.1f MiB, allocated %.1f MiB over the run",
				float64(before.HeapAlloc)/mib, float64(peak)/mib, float64(grew)/mib, float64(max(net, before.HeapAlloc)-before.HeapAlloc)/mib, float64(inUse)/mib, float64(after.TotalAlloc-before.TotalAlloc)/mib)
			if grew > bound {
				t.Errorf("the policy pass grew the live heap by %.1f MiB, over %d MiB", float64(grew)/mib, bound/mib)
			}
		})
	}
}
