//go:build unix

package cmd

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base32"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"io"
	"io/fs"
	"math/big"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/cpace"
	"github.com/tilism-labs/tilism-access/internal/host/spool"
	"github.com/tilism-labs/tilism-access/internal/host/spool/wire"
	"github.com/tilism-labs/tilism-access/internal/host/state"
	"github.com/tilism-labs/tilism-access/internal/hostanchor"
	"github.com/tilism-labs/tilism-access/pkg/agentdoc"
	"github.com/tilism-labs/tilism-access/pkg/svc"
)

const testCoordinator = "https://coordinator.example.com"

const testHandle = "4F7K"

type answerJSON struct {
	Anchor anchorJSON `bundle:"anchor"`
	Labels []string   `bundle:"labels"`
	Policy policyJSON `bundle:"policy"`
	Server string     `bundle:"server"`
	Tenant string     `bundle:"tenant"`
	V      uint64     `bundle:"v"`
}

type anchorJSON struct {
	AdminKeys      []string `bundle:"admin_keys"`
	CoordinatorCA  string   `bundle:"coordinator_ca,omitempty"`
	CoordinatorPin string   `bundle:"coordinator_pin"`
	CoordinatorURL string   `bundle:"coordinator_url"`
	Server         string   `bundle:"server"`
	Tenant         string   `bundle:"tenant"`
	Threshold      uint64   `bundle:"threshold"`
	V              uint64   `bundle:"v"`
	Version        uint64   `bundle:"version"`
}

type policyJSON struct {
	AdminKeys []string `bundle:"admin_keys"`
	Hash      string   `bundle:"hash"`
	Threshold uint64   `bundle:"threshold"`
	Version   uint64   `bundle:"version"`
}

func honestAnswer(t *testing.T) answerJSON {
	admin := keyLine(pubKey(t, "admin"))
	return answerJSON{
		Anchor: anchorJSON{AdminKeys: []string{admin}, CoordinatorPin: testPin, CoordinatorURL: testCoordinator, Server: testServer, Tenant: testTenant,
			Threshold: 1, V: 1},
		Labels: []string{"laptop"}, Policy: policyJSON{AdminKeys: []string{admin}, Hash: policyHashA, Threshold: 1, Version: 3},
		Server: testServer, Tenant: testTenant, V: 1,
	}
}

const exampleCheck = "9K3K-9CYS-05KH-GE7Z"

func honestCheck(t *testing.T) string {
	t.Helper()
	check, err := agentdoc.AccountCheck(testTenant, 1, []ssh.PublicKey{pubKey(t, "admin")})
	must(t, err)
	return check
}

type message2 struct{ yb, answer, tb []byte }

type device struct {
	answer answerJSON
	raw    []byte
	after  func(*message2)
	run    *cpace.Responder
	offer  []byte
	pin    string
}

func (d *device) respond(t *testing.T, m1 wire.JoinOffer, code string) wire.JoinAnswer {
	t.Helper()
	ad := d.raw
	if ad == nil {
		var err error
		if ad, err = canon.Encode(&d.answer); err != nil {
			t.Fatal(err)
		}
	}
	secret, err := base32.NewEncoding("0123456789ABCDEFGHJKMNPQRSTVWXYZ").WithPadding(base32.NoPadding).DecodeString(code[4:])
	if err != nil {
		t.Fatal(err)
	}
	run, yb, tb, err := cpace.Respond(cpace.Bound{PRS: secret, SID: m1.SID, AD: ad}, m1.YA, m1.Offer)
	if err != nil {
		t.Fatal(err)
	}
	d.run, d.offer, d.pin = run, m1.Offer, m1.CoordinatorPin
	m := message2{yb: yb, answer: ad, tb: tb}
	if d.after != nil {
		d.after(&m)
	}
	return wire.JoinAnswer{SID: m1.SID, YB: m.yb, Answer: m.answer, TB: m.tb}
}

// fakeTerminal keeps what the join shows and gives the lines that root types, in order, where "EOF" is a terminal that
// closed and "EIO" one that failed. With no line left, a question fails after fakeGiveUp, so that it fails its test and
// does not hang it.
type fakeTerminal struct {
	mu             sync.Mutex
	shown          strings.Builder
	codes          []string
	lines          []string
	armed, gate    chan struct{}
	onAsk, onClose func()
}

func (f *fakeTerminal) arm() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.armed = make(chan struct{})
}

func (f *fakeTerminal) showLocked(text string) {
	f.shown.WriteString(text)
	if f.armed != nil {
		close(f.armed)
		f.armed = nil
	}
}

func (f *fakeTerminal) hold(ctx context.Context) {
	for {
		f.mu.Lock()
		armed, gate := f.armed, f.gate
		f.mu.Unlock()
		wait := gate
		if armed != nil {
			wait = armed
		}
		if wait == nil {
			return
		}
		select {
		case <-wait:
		case <-ctx.Done():
			return
		}
		if armed == nil {
			return
		}
	}
}

const fakeGiveUp = 10 * time.Second

func (f *fakeTerminal) Show(text string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.showLocked(text)
	if strings.HasPrefix(text, "Type this code") {
		fields := strings.Fields(text)
		f.codes = append(f.codes, strings.ReplaceAll(fields[len(fields)-1], "-", ""))
	}
	return nil
}

func (f *fakeTerminal) Ask(ctx context.Context, question string) (string, error) {
	gate := make(chan struct{})
	f.mu.Lock()
	f.gate = gate
	f.showLocked(question)
	f.mu.Unlock()
	if f.onAsk != nil {
		f.onAsk()
	}
	f.mu.Lock()
	if len(f.lines) == 0 {
		f.mu.Unlock()
		close(gate)
		select {
		case <-ctx.Done():
			if f.onClose != nil {
				f.onClose()
			}
			return "", ctx.Err()
		case <-time.After(fakeGiveUp):
			return "", errors.New("the fake terminal's question did not close")
		}
	}
	line := f.lines[0]
	f.lines = f.lines[1:]
	f.mu.Unlock()
	context.AfterFunc(ctx, func() { close(gate) })
	switch line {
	case "EOF":
		return "", io.EOF
	case "EIO":
		return "", syscall.EIO
	}
	return line, nil
}

func (*fakeTerminal) Close() error { return nil }

func (f *fakeTerminal) text() string { f.mu.Lock(); defer f.mu.Unlock(); return f.shown.String() }

func (f *fakeTerminal) shownCodes() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.codes...)
}

type joinRig struct {
	*rig
	term             *fakeTerminal
	dev              *device
	mu               sync.Mutex
	sids             [][]byte
	answered, rounds int
	posted           []wire.JoinOutcome
	late, lateBy     time.Duration
	onWait           func()
}

func newJoinRig(t *testing.T) *joinRig {
	j := &joinRig{rig: newRig(t), term: &fakeTerminal{lines: []string{"y"}}, dev: &device{answer: honestAnswer(t)}}
	j.clock = func() time.Time {
		j.mu.Lock()
		defer j.mu.Unlock()
		return testNow.Add(time.Duration(j.rounds)*time.Minute + j.late)
	}
	j.join = JoinEnv{
		Terminal: func() (Terminal, bool) {
			if j.term == nil {
				return nil, false
			}
			return j.term, true
		},
		Hostname: func() (string, error) { return "web1", nil },
		Addrs:    func() ([]netip.Addr, error) { return []netip.Addr{netip.MustParseAddr("192.0.2.10")}, nil },
		Wait: func(ctx context.Context) error {
			if j.term != nil {
				j.term.hold(ctx)
			}
			if ctx.Err() != nil {
				return ctx.Err()
			}
			j.syncRound()
			if j.onWait != nil {
				j.onWait()
			}
			return ctx.Err()
		},
	}
	return j
}

func (j *joinRig) again() {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.term = &fakeTerminal{lines: []string{"y"}}
	j.sids, j.answered = nil, 0
}

func (j *joinRig) runJoin(args ...string) int {
	code := j.run("", append([]string{"join", "--coordinator", testCoordinator, "--pin", testPin}, args...)...)
	j.syncRound()
	return code
}

func (j *joinRig) deliver(name string, b []byte) {
	j.t.Helper()
	tmp := j.path("sync", name)
	must(j.t, os.WriteFile(tmp, b, 0o600)) //nolint:gosec // G703: the rig's own temporary directory
	must(j.t, os.Rename(tmp, j.path("inbox", name)))
}

func (j *joinRig) syncRound() {
	t := j.t
	j.mu.Lock()
	defer j.mu.Unlock()
	j.rounds++
	if b, err := os.ReadFile(j.path("outbox", spool.JoinOutcomeName)); err == nil {
		o, err := wire.ParseJoinOutcome(b)
		must(t, err)
		if n := len(j.posted); n == 0 || !bytes.Equal(j.posted[n-1].SID, o.SID) {
			j.posted = append(j.posted, o)
		}
	}
	b, err := os.ReadFile(j.path("outbox", spool.JoinOfferName))
	if err != nil {
		return
	}
	m1, err := wire.ParseJoinOffer(b)
	must(t, err)
	if n := len(j.sids); n == 0 || !bytes.Equal(j.sids[n-1], m1.SID) {
		j.sids = append(j.sids, m1.SID)
		h, err := wire.EncodeJoinHandle(wire.JoinHandle{Expires: testNow.Unix() + 900, Handle: testHandle, SID: m1.SID})
		must(t, err)
		j.deliver(spool.JoinHandleName, h)
		return
	}
	var codes []string
	if j.term != nil {
		codes = j.term.shownCodes()
	} else if b, err := os.ReadFile(filepath.Join(j.paths.Etc, "code")); err == nil {
		codes = []string{strings.ReplaceAll(strings.TrimSpace(string(b)), "-", "")}
	}
	if len(codes) == 0 || len(codes) < len(j.sids) || j.answered >= len(j.sids) {
		return
	}
	a := wire.JoinAnswer{SID: m1.SID, Ended: true}
	if len(j.sids) == 1 {
		a = j.dev.respond(t, m1, codes[0])
		j.late += j.lateBy
		if j.term != nil {
			j.term.arm()
		}
	}
	j.answered++
	raw, err := wire.EncodeJoinAnswer(a)
	if err != nil {
		raw, err = canon.Encode(&struct {
			Answer string `bundle:"answer"`
			Kind   string `bundle:"kind"`
			SID    string `bundle:"sid"`
			TB     string `bundle:"tb"`
			V      uint64 `bundle:"v"`
			YB     string `bundle:"yb"`
		}{b64(a.Answer), string(wire.KindJoinAnswer), b64(a.SID), b64(a.TB), 1, b64(a.YB)})
		must(t, err)
	}
	j.deliver(spool.JoinAnswerName, raw)
}

func b64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

func (j *joinRig) joinFile() string { return j.path("state", "join.json") }

func (j *joinRig) pendingJoin() (state.PendingJoin, bool, error) {
	st, err := state.Open(j.paths.State(), j.fake, nil)
	if err != nil {
		return state.PendingJoin{}, false, err
	}
	return st.PendingJoin(j.t.Context())
}

func exists(path string) bool { _, err := os.Lstat(path); return err == nil }

func TestJoinKeepsAnAnswerThatPassesAndSendsTaOnlyAfter(t *testing.T) {
	j := newJoinRig(t)
	j.term.onAsk = func() {
		if exists(j.joinFile()) || exists(j.path("outbox", spool.JoinOutcomeName)) {
			t.Error("state/join.json or message 3 is there before root answered")
		}
	}
	if code := j.runJoin(); code != exitOK {
		t.Fatalf("join exited %d: %s", code, j.errOut.String())
	}
	codes := j.term.shownCodes()
	if len(codes) != 1 || !strings.HasPrefix(codes[0], testHandle) {
		t.Fatalf("the terminal showed the codes %q, want 1 that starts with the handle", codes)
	}
	for _, out := range []string{j.out.String(), j.errOut.String(), j.fake.Log()} {
		if strings.Contains(out, codes[0][4:]) {
			t.Errorf("the code's secret is in the output or the runner's log:\n%s", out)
		}
	}
	admin := pubKey(t, "admin")
	check, err := agentdoc.AccountCheck(testTenant, 1, []ssh.PublicKey{admin})
	must(t, err)
	for _, line := range []string{"web1 will join this account", "tenant         " + testTenant, "account check  " + check,
		ssh.FingerprintSHA256(admin) + `  (the account calls it "laptop")`, "show the account check " + check} {
		if !strings.Contains(j.term.text(), line) {
			t.Errorf("the terminal does not show %q:\n%s", line, j.term.text())
		}
	}
	if len(j.posted) != 1 || j.posted[0].Refused || j.dev.run.Confirm(j.posted[0].TA) != nil {
		t.Fatalf("message 3 is %+v, want 1 Ta that the device verifies", j.posted)
	}
	if o, err := hostanchor.DecodeOffer(j.dev.offer); err != nil || !slices.Equal(o.Addrs, []string{"192.0.2.10"}) || o.Hostname != "web1" {
		t.Errorf("the offer is %+v (%v), want the addrs 192.0.2.10 and the hostname web1", o, err)
	}
	if p, ok, err := j.pendingJoin(); err != nil || !ok || p.Anchor.Server != testServer {
		t.Errorf("the pending join is %+v (%t, %v), want the anchor of %s", p.Anchor, ok, err, testServer)
	}
}

func TestJoinTakesACAPinAndCarriesItInMessage1(t *testing.T) {
	root, pin := testCARoot(t)
	j := newJoinRig(t)
	j.dev.answer.Anchor.CoordinatorPin, j.dev.answer.Anchor.CoordinatorCA = pin, root
	if code := j.runJoin("--pin", pin); code != exitOK || len(j.posted) != 1 || j.posted[0].Refused {
		t.Fatalf("join exited %d (%s) with message 3 %+v; want 0 and Ta", code, j.errOut.String(), j.posted)
	}
	if j.dev.pin != pin {
		t.Errorf("message 1 carries the pin %q, want %q", j.dev.pin, pin)
	}
	p, ok, err := j.pendingJoin()
	if err != nil || !ok || p.Anchor.Coordinator.Pin().String() != pin || p.Anchor.CoordinatorCA != root {
		t.Errorf("the pending join is %+v (%t, %v), want the anchor with the pin %s and its root", p.Anchor, ok, err, pin)
	}
}

func testCARoot(t *testing.T) (string, string) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	must(t, err)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test root"}, NotBefore: testNow,
		NotAfter: testNow.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	must(t, err)
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), svc.CAPin(der).String()
}

func TestJoinRefusesAnAnswerThatFailsAStep(t *testing.T) {
	flip := func(b []byte) []byte { b = bytes.Clone(b); b[0] ^= 1; return b }
	for _, c := range []struct {
		name   string
		edit   func(*device)
		reason string
	}{
		{"an answer over 81,920 bytes with a wrong Tb is Limit before the PAKE", func(d *device) {
			d.raw = bytes.Repeat([]byte("x"), hostanchor.MaxAnswer+1)
			d.after = func(m *message2) { m.tb = flip(m.tb) }
		}, refusalLimit},
		{"a Yb that is not 32 bytes is Point", func(d *device) { d.after = func(m *message2) { m.yb = m.yb[:31] } }, refusalPoint},
		{"a wrong Tb over an answer that is not an answer is Confirm, since Tb comes first", func(d *device) {
			d.raw = []byte(`{"not":"an answer"}`)
			d.after = func(m *message2) { m.tb = flip(m.tb) }
		}, refusalConfirm},
		{"an answer that is not in canonical form is Form", func(d *device) { d.raw = []byte(`{ "v": 1 }`) }, refusalForm},
		{"a tenant that is not a tenant ID is Name", func(d *device) { d.answer.Tenant = "Tenant" }, refusalName},
		{"a count of labels other than of the admin keys is Invalid", func(d *device) { d.answer.Labels = []string{"laptop", "phone"} }, refusalInvalid},
		{"an anchor for another server is Anchor", func(d *device) { d.answer.Anchor.Server = "db2" }, refusalAnchor},
		{"a policy anchor whose threshold its keys cannot meet is Quorum", func(d *device) { d.answer.Policy.Threshold = 2 }, refusalQuorum},
		{"an anchor on another coordinator is Coordinator", func(d *device) { d.answer.Anchor.CoordinatorURL = "https://other.example.com" }, refusalCoordinator},
		{"an anchor that spells the coordinator's URL otherwise is Coordinator, since step 4 compares bytes", func(d *device) {
			d.answer.Anchor.CoordinatorURL = testCoordinator + ":443"
		}, refusalCoordinator},
		{"a policy anchor with other admin keys than the anchor's is Anchor", func(d *device) {
			d.answer.Policy.AdminKeys = []string{keyLine(pubKey(t, "stranger"))}
		}, refusalAnchor},
	} {
		t.Run(c.name, func(t *testing.T) {
			j := newJoinRig(t)
			c.edit(j.dev)
			if code := j.runJoin(); code != exitFail || !strings.Contains(j.errOut.String(), errJoinCodes.Error()) {
				t.Fatalf("join exited %d (%s), want 1 after its last code", code, j.errOut.String())
			}
			if len(j.posted) != 1 || !j.posted[0].Refused {
				t.Errorf("message 3 is %+v, want 1 refusal", j.posted)
			}
			if !strings.Contains(j.term.text(), "refused ("+c.reason+":") || exists(j.joinFile()) || len(j.sids) != maxCodes {
				t.Errorf("the join kept %t and registered %d codes, and the terminal shows:\n%s\nwant the reason %s, nothing kept and %d codes",
					exists(j.joinFile()), len(j.sids), j.term.text(), c.reason, maxCodes)
			}
		})
	}
}

func TestJoinTakesOnlyYesFromRoot(t *testing.T) {
	for _, c := range []struct {
		line  string
		code  int
		kept  bool
		codes int
	}{
		{"y", exitOK, true, 1},
		{" yes\t", exitOK, true, 1},
		{"YES", exitOK, true, 1},
		{"", exitFail, false, maxCodes},
		{"n", exitFail, false, maxCodes},
		{"EOF", exitFail, false, 1},
		{"EIO", exitFail, false, 1},
	} {
		t.Run(strings.TrimSpace(c.line), func(t *testing.T) {
			j := newJoinRig(t)
			j.term.lines = []string{c.line}
			if code := j.runJoin(); code != c.code || exists(j.joinFile()) != c.kept || len(j.sids) != c.codes {
				t.Errorf("join exited %d, kept %t and registered %d codes (%s); want %d, %t and %d", code, exists(j.joinFile()), len(j.sids),
					j.errOut.String(), c.code, c.kept, c.codes)
			}
			if !c.kept && (len(j.posted) != 1 || !j.posted[0].Refused) {
				t.Errorf("message 3 is %+v, want 1 refusal", j.posted)
			}
		})
	}
}

func TestJoinEndsACodeAndItsQuestionOnTime(t *testing.T) {
	askEnds := testNow.Add(codeLife - askMargin)
	for _, c := range []struct {
		name            string
		rig             func(*joinRig)
		asked, atMargin bool
		codes, refusals int
		why             error
	}{
		{"an answer that arrives as the code ends is not taken", func(j *joinRig) { j.lateBy = codeLife - 2*time.Minute }, false, false,
			maxCodes, 0, errJoinCodes},
		{"the question closes 60 s before the code ends", func(*joinRig) {}, true, true, maxCodes, 1, errJoinCodes},
		{"the question closes when sync reads the code's end", func(j *joinRig) {
			j.term.onAsk = func() {
				b, err := wire.EncodeJoinAnswer(wire.JoinAnswer{SID: j.sids[0], Ended: true})
				must(t, err)
				j.deliver(spool.JoinAnswerName, b)
			}
		}, true, false, maxCodes, 1, errJoinCodes},
		{"the question closes when a later join replaces this one, and the join ends with no message 3", func(j *joinRig) {
			j.term.onAsk = func() { j.replaceOffer() }
		}, true, false, 1, 0, errJoinReplaced},
	} {
		t.Run(c.name, func(t *testing.T) {
			j := newJoinRig(t)
			j.term.lines = nil
			c.rig(j)
			var closed time.Time
			j.term.onClose = func() {
				if closed.IsZero() {
					closed = j.clock()
				}
			}
			if code := j.runJoin(); code != exitFail || !strings.Contains(j.errOut.String(), c.why.Error()) {
				t.Fatalf("join exited %d (%s), want 1 and %q", code, j.errOut.String(), c.why)
			}
			if asked := !closed.IsZero(); asked != c.asked || c.asked && closed.Equal(askEnds) != c.atMargin || c.asked && closed.After(askEnds) {
				t.Errorf("the question closed at %v, want asked %t, and at %v %t", closed, c.asked, askEnds, c.atMargin)
			}
			if got := len(j.term.shownCodes()); got != c.codes || len(j.posted) != c.refusals || exists(j.joinFile()) {
				t.Errorf("the join showed %d codes, posted %+v and kept %t; want %d codes, %d refusals and nothing kept", got, j.posted,
					exists(j.joinFile()), c.codes, c.refusals)
			}
		})
	}
}

var laterSID = bytes.Repeat([]byte{7}, wire.JoinSIDSize)

func (j *joinRig) replaceOffer() {
	path := j.path("outbox", spool.JoinOfferName)
	b, err := wire.EncodeJoinOffer(wire.JoinOffer{CoordinatorPin: testPin, CoordinatorURL: testCoordinator, Offer: []byte("a later offer"),
		SID: laterSID, YA: make([]byte, wire.JoinYSize)})
	must(j.t, err)
	tmp := path + ".later"
	must(j.t, os.WriteFile(tmp, b, 0o600))
	must(j.t, os.Rename(tmp, path))
}

func TestALaterJoinReplacesAJoinThatWaits(t *testing.T) {
	j := newJoinRig(t)
	first := j.env("")
	var firstErr strings.Builder
	first.Stdout, first.Stderr = io.Discard, &firstErr
	first.Join.Terminal = func() (Terminal, bool) { return &fakeTerminal{}, true }
	waiting, resume := make(chan struct{}), make(chan struct{})
	var parked sync.Once
	first.Join.Wait = func(ctx context.Context) error {
		parked.Do(func() { close(waiting); <-resume })
		return ctx.Err()
	}
	done := make(chan int)
	go func() {
		done <- Main(t.Context(), []string{"join", "--coordinator", testCoordinator, "--pin", testPin}, first)
	}()
	<-waiting
	firstCode := -1
	var resumed sync.Once
	j.onWait = func() {
		resumed.Do(func() { close(resume); firstCode = <-done })
	}
	if code := j.runJoin(); code != exitOK || !exists(j.joinFile()) {
		t.Errorf("the later join exited %d (%s) and kept %t; want 0 and its pending join", code, j.errOut.String(), exists(j.joinFile()))
	}
	if firstCode != exitFail || !strings.Contains(firstErr.String(), errJoinReplaced.Error()) {
		t.Errorf("the first join exited %d (%s); want 1 and %q", firstCode, firstErr.String(), errJoinReplaced)
	}
}

func TestALaterJoinDropsAJoinThatWasKept(t *testing.T) {
	j := newJoinRig(t)
	earlier := []string{j.joinFile(), j.path("outbox", spool.JoinOutcomeName)}
	if code := j.runJoin(); code != exitOK || !exists(earlier[0]) || !exists(earlier[1]) {
		t.Fatalf("the earlier join exited %d (%s); want 0, its pending join and its message 3", code, j.errOut.String())
	}
	j.again()
	var left []string
	var waited bool
	var once sync.Once
	j.onWait = func() {
		once.Do(func() {
			waited = true
			for _, p := range earlier {
				if exists(p) {
					left = append(left, filepath.Base(p))
				}
			}
		})
	}
	if code := j.runJoin(); code != exitOK || !waited {
		t.Fatalf("the later join exited %d (%s) and reached its first wait %t; want 0 and true", code, j.errOut.String(), waited)
	}
	if len(left) > 0 {
		t.Errorf("the later join registered beside the earlier one's %v; want none of its files", left)
	}
}

func TestAJoinThatALaterOneReplacedBeforeItsFirstCodeWritesNoMessage1(t *testing.T) {
	j := newJoinRig(t)
	j.join.Hostname = func() (string, error) {
		j.replaceOffer()
		return "web1", nil
	}
	if code := j.runJoin(); code != exitFail || !strings.Contains(j.errOut.String(), errJoinReplaced.Error()) {
		t.Errorf("join exited %d (%s); want 1 and %q", code, j.errOut.String(), errJoinReplaced)
	}
	if len(j.sids) != 1 || !bytes.Equal(j.sids[0], laterSID) || len(j.term.shownCodes()) != 0 {
		t.Errorf("sync saw the message 1 of %d codes and the join showed %q; want only the later join's and no code", len(j.sids),
			j.term.shownCodes())
	}
}

func TestARolledBackServerWithNothingAppliedJoins(t *testing.T) {
	j := newJoinRig(t)
	j.enrolled(testTenant).write(j.path("state", "rolled-back.json"), "{}")
	if code := j.runJoin(); code != exitOK || !exists(j.joinFile()) {
		t.Errorf("join exited %d (%s) and kept %t; want 0 and its pending join", code, j.errOut.String(), exists(j.joinFile()))
	}
	if o, err := hostanchor.DecodeOffer(j.dev.offer); err != nil || o.DelegatePub != nil || o.EKIssuer != "" {
		t.Errorf("the offer is %+v (%v); want no delegate key and no issuer", o, err)
	}
}

func TestJoinSendsNoTaWhenThePendingJoinIsNotWritten(t *testing.T) {
	j := newJoinRig(t)
	j.failWrite = j.joinFile()
	if code := j.runJoin(); code != exitFail || len(j.posted) != 1 || !j.posted[0].Refused {
		t.Errorf("join exited %d with message 3 %+v; want 1 and 1 refusal", code, j.posted)
	}
}

func TestJoinStopsBeforeItRegisters(t *testing.T) {
	same := func(j *joinRig) *joinRig { return j }
	for _, c := range []struct {
		name string
		rig  func(*joinRig) *joinRig
		args []string
		why  error
	}{
		{"with no terminal and no code file", func(j *joinRig) *joinRig { j.term = nil; return j }, nil, errJoinNoTerminal},
		{"with a code file, no terminal and no account check", func(j *joinRig) *joinRig { j.term = nil; return j },
			[]string{"--code-out", filepath.Join(t.TempDir(), "code")}, errJoinNoExpect},
		{"with an account check in lower case", same, []string{"--expect-account", strings.ToLower(exampleCheck)}, errJoinExpectForm},
		{"with an empty account check, which is not the absence of one", same, []string{"--expect-account", ""}, errJoinExpectForm},
		{"on an enrolled server", func(j *joinRig) *joinRig { j.enrolled(testTenant); return j }, nil, errJoinEnrolled},
		{"on a server that has applied a grants document under no enrolment", func(j *joinRig) *joinRig {
			j.withApplied()
			must(j.t, os.Remove(j.path("state", "enrolment.json")))
			return j
		}, nil, errJoinApplied},
		{"on a rolled-back server with a staged document", func(j *joinRig) *joinRig {
			j.withStaged().write(j.path("state", "rolled-back.json"), "{}")
			return j
		}, nil, errRolledBack},
		{"with a --self-addr that is no global address", same, []string{"--self-addr", "192.0.2.10", "--self-addr", "fe80::1"}, errSelfAddr},
		{"with a pin outside the pin grammar", same, []string{"--pin", "ca-sha256:" + strings.Repeat("A", 64)}, svc.ErrPinSyntax},
		{"with --code-stdout outside apply's one-shot unit", same, []string{"--code-stdout"}, errJoinCodeStdout},
	} {
		t.Run(c.name, func(t *testing.T) {
			j := c.rig(newJoinRig(t))
			if code := j.runJoin(c.args...); code != exitFail || !strings.Contains(j.errOut.String(), c.why.Error()) || exists(j.path("outbox", spool.JoinOfferName)) {
				t.Errorf("join exited %d (%s) and wrote message 1 %t; want 1, %q and no message 1", code, j.errOut.String(),
					exists(j.path("outbox", spool.JoinOfferName)), c.why)
			}
		})
	}
}

func TestJoinWithACodeFileAndNoTerminalAsksNothing(t *testing.T) {
	for _, c := range []struct {
		name        string
		rootRemoves bool
	}{
		{"the join removes its file", false},
		{"a file that root removed is no failure", true},
	} {
		t.Run(c.name, func(t *testing.T) {
			j := newJoinRig(t)
			j.term = nil
			must(t, os.Mkdir(j.paths.Etc, 0o755)) //nolint:gosec // G301: /etc/tilism-access as install makes it, which a join's code file may go in
			path := filepath.Join(j.paths.Etc, "code")
			var mode os.FileMode
			j.onWait = func() {
				if fi, err := os.Stat(path); err == nil {
					mode = fi.Mode().Perm()
					if c.rootRemoves && j.answered > 0 {
						must(t, os.Remove(path))
					}
				}
			}
			if code := j.runJoin("--code-out", path, "--expect-account", honestCheck(t)); code != exitOK || len(j.posted) != 1 || j.posted[0].Refused {
				t.Fatalf("join exited %d (%s) with message 3 %+v; want 0 and Ta", code, j.errOut.String(), j.posted)
			}
			if _, err := os.Lstat(path); mode != 0o600 || !errors.Is(err, fs.ErrNotExist) {
				t.Errorf("the code file was mode %04o while the join ran, and is %v after it; want 0600 and gone", mode, err)
			}
		})
	}
}

func TestJoinDeclinesAnAnswerFromAnotherAccountThanExpectAccountNames(t *testing.T) {
	for _, c := range []struct {
		name     string
		terminal bool
		expect   func(t *testing.T) string
		kept     bool
	}{
		{"another account on a terminal", true, func(*testing.T) string { return exampleCheck }, false},
		{"another account with a code file", false, func(*testing.T) string { return exampleCheck }, false},
		{"the owner's account on a terminal", true, honestCheck, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			j := newJoinRig(t)
			asked := false
			j.term.onAsk = func() { asked = true }
			args := []string{"--expect-account", c.expect(t)}
			said := j.term.text
			if !c.terminal {
				j.term, said = nil, j.errOut.String
				must(t, os.Mkdir(j.paths.Etc, 0o755)) //nolint:gosec // G301: /etc/tilism-access as install makes it, which a join's code file may go in
				args = append(args, "--code-out", filepath.Join(j.paths.Etc, "code"))
			}
			code := j.runJoin(args...)
			if c.kept {
				if code != exitOK || !asked || !exists(j.joinFile()) {
					t.Errorf("join exited %d (%s), asked root %t and kept %t; want 0, asked and kept", code, j.errOut.String(), asked, exists(j.joinFile()))
				}
				return
			}
			if code != exitFail || asked || exists(j.joinFile()) || len(j.sids) != maxCodes {
				t.Errorf("join exited %d, asked root %t, kept %t and registered %d codes (%s); want 1, no question, nothing kept and %d codes",
					code, asked, exists(j.joinFile()), len(j.sids), j.errOut.String(), maxCodes)
			}
			if len(j.posted) != 1 || !j.posted[0].Refused {
				t.Errorf("message 3 is %+v, want 1 refusal", j.posted)
			}
			if !strings.Contains(said(), "refused ("+refusalDeclined+": the answer is from the account with the account check "+honestCheck(t)) {
				t.Errorf("the join said %q, want the reason %s and the answer's check", said(), refusalDeclined)
			}
		})
	}
}

func TestTheCodeRelayFilesCodeLinesAndPassesTheRest(t *testing.T) {
	path := filepath.Join(t.TempDir(), "code")
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600) //nolint:gosec // G304: the test's own directory
	must(t, err)
	defer func() { _ = f.Close() }()
	var out strings.Builder
	r := &codeRelay{codes: &codeFile{f: f}, out: &out}
	for _, chunk := range []string{"4F7K-ABCD-", "EFGH\n4F7K-0123-4567\n{\"v\":1}", "\n"} {
		_, err := r.Write([]byte(chunk))
		must(t, err)
	}
	must(t, r.flush())
	b, err := os.ReadFile(path) //nolint:gosec // G304: the test's own file
	must(t, err)
	if string(b) != "4F7K-0123-4567\n" || out.String() != "{\"v\":1}\n" {
		t.Errorf("the code file holds %q and standard output %q; want the last code and the answer", b, out.String())
	}
}
