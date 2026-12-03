package console

import (
	"cmp"
	"context"
	"errors"
	"io"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/loopback"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	"github.com/tilism-labs/tilism-access/pkg/readauth"
)

const (
	site        = "https://console.example.com"
	otherSite   = "https://elsewhere.example.com"
	tenant      = "0b9c7a0e-5d41-4c1e-9a3b-2f6d8e1c4a77"
	coordinator = "https://coordinator.example.com:8443"
	token       = "eyJkIjoxfQ.c2ln" //nolint:gosec // G101: a made-up token that no console takes

	chal  = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"
	right = "4thf-4t1a"
	wrong = "0000-0000"
	typo  = "4THF 4T1A"

	actChal    = "/console?state={S}&chal=" + chal
	actRefused = "/console?state={S}&error=refused"
	actOther   = "/console?state={S}&chal=BBECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"
	otherState = "BBECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"
	badChal    = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh9"
	noRequest  = ""

	waitLong  = 30 * time.Second
	waitShort = 300 * time.Millisecond
	patience  = 10 * time.Second
)

var account = keys.Account{Tenant: tenant, URL: coordinator, Pin: "sha256:00"}

var block = []string{}

func doc(console string) policydoc.Doc {
	return policydoc.Doc{Tenant: tenant, Services: policydoc.Services{CoordinatorURL: coordinator, ConsoleURL: console}}
}

type fakes struct {
	heads   []policydoc.Doc
	codes   []string
	confirm bool
	token   string
	signErr error
	openErr error
	urls    chan string
	asked   chan struct{}
	gate    chan struct{}

	mu        sync.Mutex
	reads     int
	pinned    string
	asks      []CodeAsk
	purposes  []Purpose
	untils    []time.Time
	consoles  [][2]string
	signs     []TokenInput
	pins      []string
	signed    int
	held      bool
	holds     int
	waits     []time.Duration
	outOfTurn []string
}

func (f *fakes) flow(wait time.Duration) Flow {
	return Flow{Hold: f.hold, Open: f.open, Prompt: f, Wait: wait}
}

func (f *fakes) hold(_ context.Context, wait time.Duration) (Held, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.inTurn("a hold", false)
	f.held = true
	f.holds++
	f.waits = append(f.waits, wait)
	return f, nil
}

func (f *fakes) Asking(what string) string { return what }

func (f *fakes) Release() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.inTurn("a release", true)
	f.held = false
}

func (f *fakes) inTurn(what string, held bool) {
	if f.held != held {
		f.outOfTurn = append(f.outOfTurn, what)
	}
}

func (f *fakes) Account() keys.Account { return account }

func (f *fakes) Head(context.Context) (policydoc.Doc, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.inTurn("a read of the head", true)
	d := f.heads[min(f.reads, len(f.heads)-1)]
	f.reads++
	return d, nil
}

func (f *fakes) open(_ context.Context, url string) error {
	f.mu.Lock()
	f.inTurn("the browser", false)
	f.mu.Unlock()
	if f.openErr != nil {
		return f.openErr
	}
	f.urls <- url
	return nil
}

func (f *fakes) Code(ctx context.Context, ask CodeAsk) ([]byte, error) {
	f.mu.Lock()
	f.inTurn("a question for the code", false)
	f.asks = append(f.asks, CodeAsk{Again: ask.Again, TriesLeft: ask.TriesLeft})
	f.purposes = append(f.purposes, ask.Purpose)
	f.untils = append(f.untils, ask.Until)
	n := len(f.asks)
	f.mu.Unlock()
	f.asked <- struct{}{}
	if n > len(f.codes) {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	if f.gate != nil {
		select {
		case <-f.gate:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	return []byte(f.codes[n-1]), nil
}

func (f *fakes) NewConsole(_ context.Context, pinned, site string) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.inTurn("the question about a new console", false)
	f.consoles = append(f.consoles, [2]string{pinned, site})
	return f.confirm, nil
}

func (f *fakes) Opened(string, time.Time) {}

func (f *fakes) Touch(p Purpose, _ func(string) string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.purposes = append(f.purposes, p)
}

func (f *fakes) Signed(Purpose, time.Time) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.signed++
}

func (f *fakes) Sign(_ context.Context, in TokenInput) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.inTurn("a signature", true)
	f.signs = append(f.signs, in)
	return f.token, f.signErr
}

func (f *fakes) Pinned() (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.inTurn("a read of the pin", true)
	return f.pinned, nil
}

func (f *fakes) Pin(site string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.inTurn("a pin", true)
	f.pins = append(f.pins, site)
	f.pinned = site
	return nil
}

type probe struct{ method, target string }

type reply struct {
	status   int
	location string
	body     string
}

var opened = regexp.MustCompile(`^` + regexp.QuoteMeta(site) + `/signin/device\?port=([1-9][0-9]*)&state=([A-Za-z0-9_-]{43})$`)

var noRedirects = &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

func send(t *testing.T, port int, method, target, state string) reply {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), patience)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, "http://127.0.0.1:"+strconv.Itoa(port)+strings.ReplaceAll(target, "{S}", state), nil)
	if err != nil {
		t.Fatal(err)
	}
	res, err := noRedirects.Do(req)
	if err != nil {
		t.Errorf("%s %s: %v", method, target, err)
		return reply{}
	}
	defer func() { _ = res.Body.Close() }()
	body, err := io.ReadAll(res.Body)
	if err != nil {
		t.Errorf("%s %s: %v", method, target, err)
	}
	return reply{status: res.StatusCode, location: res.Header.Get("Location"), body: string(body)}
}

type outcome struct {
	res Result
	err error
}

func TestASignInActsOnlyOnItsOwnRequestsAndSignsOnlyAfterEveryCheckBeforeTheTouch(t *testing.T) {
	tests := []struct {
		name    string
		path    string
		heads   []policydoc.Doc
		pinned  string
		confirm bool
		codes   []string
		token   string
		signErr error
		openErr error
		probes  []probe
		act     string
		// then is "second" for a 2nd browser's request while the code is asked, "repeat" for a repeat of the acted-on request
		// then, "late" for 2 requests of other browsers after the token, "late repeat" for 2 repeats after it, and "cancel"
		// for the caller's cancel while the code is asked, or after the browser opened when act is noRequest.
		then string
		wait time.Duration

		wantErr      error
		wantShut     bool
		wantSite     string
		wantStatus   int
		wantAsks     []CodeAsk
		wantConsoles [][2]string
		wantPins     []string
		wantAnother  bool
	}{
		{name: "the right code for a pinned console signs the browser in", path: "/servers", pinned: site, act: actChal,
			wantSite: site, wantStatus: http.StatusSeeOther, wantAsks: first},
		{name: "a return path that is not in its grammar ends before the head is read", path: "//elsewhere.example.com",
			wantErr: ErrPath, wantShut: true},
		{name: "a head that names no console ends before the browser opens", heads: []policydoc.Doc{doc("")}, wantErr: ErrNoConsole, wantShut: true},
		{name: "a browser that can't be opened ends the sign-in", pinned: site, openErr: errOpen, wantErr: errOpen, wantShut: true, wantSite: site},
		{name: "a query with its fields in another order gets 400 and the sign-in goes on", pinned: site,
			probes: []probe{{http.MethodGet, "/console?chal=" + chal + "&state={S}"}}, act: actChal,
			wantSite: site, wantStatus: http.StatusSeeOther, wantAsks: first},
		{name: "another state gets 400 and the sign-in goes on", pinned: site,
			probes: []probe{{http.MethodGet, "/console?state=" + otherState + "&chal=" + chal}}, act: actChal,
			wantSite: site, wantStatus: http.StatusSeeOther, wantAsks: first},
		{name: "a challenge outside its grammar gets 400 and the sign-in goes on", pinned: site,
			probes: []probe{{http.MethodGet, "/console?state={S}&chal=" + badChal}}, act: actChal,
			wantSite: site, wantStatus: http.StatusSeeOther, wantAsks: first},
		{name: "a request that is not a GET gets 400 and the sign-in goes on", pinned: site,
			probes: []probe{{http.MethodPost, actChal}}, act: actChal,
			wantSite: site, wantStatus: http.StatusSeeOther, wantAsks: first},
		{name: "the path in another spelling gets 400 and the sign-in goes on", pinned: site,
			probes: []probe{{http.MethodGet, "/%63onsole?state={S}&chal=" + chal}}, act: actChal,
			wantSite: site, wantStatus: http.StatusSeeOther, wantAsks: first},
		{name: "the console's refused redirect ends the sign-in", pinned: site, act: actRefused,
			wantErr: ErrRefused, wantSite: site, wantStatus: http.StatusBadRequest},
		{name: "a 2nd request with the state and another challenge before the token ends both", pinned: site, codes: block, act: actChal, then: "second",
			wantErr: ErrTwoBrowsers, wantSite: site, wantStatus: http.StatusBadRequest, wantAsks: first},
		{name: "a repeat of the acted-on request before the token is the same sign-in and gets the same redirect", pinned: site, act: actChal, then: "repeat",
			wantSite: site, wantStatus: http.StatusSeeOther, wantAsks: first},
		{name: "requests with the state and another challenge after the token mark another browser and end nothing", pinned: site, act: actChal, then: "late",
			wantSite: site, wantStatus: http.StatusSeeOther, wantAsks: first, wantAnother: true},
		{name: "repeats after the token get the same redirect and mark no other browser", pinned: site, act: actChal, then: "late repeat",
			wantSite: site, wantStatus: http.StatusSeeOther, wantAsks: first},
		{name: "3 codes that differ end the sign-in", pinned: site, codes: []string{wrong, wrong, wrong}, act: actChal,
			wantErr: ErrCodesDiffer, wantSite: site, wantStatus: http.StatusBadRequest,
			wantAsks: []CodeAsk{{Again: AskFirst, TriesLeft: 3}, {Again: AskAfterMismatch, TriesLeft: 2}, {Again: AskAfterMismatch, TriesLeft: 1}}},
		{name: "the right code at the 2nd question signs", pinned: site, codes: []string{wrong, right}, act: actChal,
			wantSite: site, wantStatus: http.StatusSeeOther, wantAsks: []CodeAsk{{Again: AskFirst, TriesLeft: 3}, {Again: AskAfterMismatch, TriesLeft: 2}}},
		{name: "a typo counts for nothing", pinned: site, codes: []string{typo, wrong, wrong, right}, act: actChal,
			wantSite: site, wantStatus: http.StatusSeeOther, wantAsks: []CodeAsk{{Again: AskFirst, TriesLeft: 3}, {Again: AskAfterTypo, TriesLeft: 3},
				{Again: AskAfterMismatch, TriesLeft: 2}, {Again: AskAfterMismatch, TriesLeft: 1}}},
		{name: "a console that moved before the touch ends the sign-in", heads: []policydoc.Doc{doc(site), doc(otherSite)}, pinned: site, act: actChal,
			wantErr: ErrMoved, wantSite: site, wantStatus: http.StatusBadRequest, wantAsks: first},
		{name: "a new console that the owner declines ends before the browser opens", pinned: otherSite,
			wantErr: ErrDeclined, wantShut: true, wantSite: site, wantConsoles: [][2]string{{otherSite, site}}},
		{name: "a new console that the owner confirms is signed and pinned", pinned: otherSite, confirm: true, act: actChal,
			wantSite: site, wantStatus: http.StatusSeeOther, wantAsks: first, wantConsoles: [][2]string{{otherSite, site}}, wantPins: []string{site}},
		{name: "a device that pinned no console asks as for a new one", confirm: true, act: actChal,
			wantSite: site, wantStatus: http.StatusSeeOther, wantAsks: first, wantConsoles: [][2]string{{"", site}}, wantPins: []string{site}},
		{name: "an error of the signer ends the sign-in", pinned: site, signErr: errSign, act: actChal,
			wantErr: errSign, wantSite: site, wantStatus: http.StatusBadRequest, wantAsks: first},
		{name: "a token outside the travel form is not given to the browser", pinned: site, token: token + "\r\nSet-Cookie: x", act: actChal,
			wantErr: errBadToken, wantSite: site, wantStatus: http.StatusBadRequest, wantAsks: first},
		{name: "no browser in the wait ends the sign-in", pinned: site, act: noRequest, wait: waitShort, wantErr: ErrTimeout, wantSite: site},
		{name: "a code not typed in the wait ends the sign-in", pinned: site, codes: block, act: actChal, wait: waitShort,
			wantErr: ErrTimeout, wantSite: site, wantStatus: http.StatusBadRequest, wantAsks: first},
		{name: "the caller's end before any browser is a cancel", pinned: site, act: noRequest, then: "cancel",
			wantErr: ErrCancelled, wantSite: site},
		{name: "the caller's end while the code is asked is a cancel that signs nothing", pinned: site, codes: block, act: actChal, then: "cancel",
			wantErr: ErrCancelled, wantSite: site, wantStatus: http.StatusBadRequest, wantAsks: first},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := &fakes{heads: tt.heads, codes: tt.codes, confirm: tt.confirm, token: tt.token, signErr: tt.signErr, openErr: tt.openErr,
				pinned: tt.pinned, urls: make(chan string, 1), asked: make(chan struct{}, 8)}
			if f.heads == nil {
				f.heads = []policydoc.Doc{doc(site)}
			}
			if f.codes == nil {
				f.codes = []string{right}
			}
			if tt.then == "repeat" {
				f.gate = make(chan struct{})
			}
			if f.token == "" {
				f.token = token
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			done := make(chan outcome, 1)
			go func() {
				res, err := f.flow(cmp.Or(tt.wait, waitLong)).Run(ctx, tt.path)
				done <- outcome{res, err}
			}()

			var got outcome
			shut := false
			select {
			case url := <-f.urls:
				got = browse(t, f, tt.probes, tt.act, tt.then, tt.wantStatus, url, cancel, done)
			case got = <-done:
				shut = true
			case <-time.After(patience):
				t.Fatal("Run never opened the browser or ended")
			}
			if shut != tt.wantShut {
				t.Errorf("the run ended before a browser was shown the console: %v, want %v", shut, tt.wantShut)
			}
			path := cmp.Or(tt.path, DefaultPath)
			if !errors.Is(got.err, tt.wantErr) || (got.err == nil) != (tt.wantErr == nil) {
				t.Errorf("Run = %v, want %v", got.err, tt.wantErr)
			}
			if want := (Result{Site: tt.wantSite, Path: path, AnotherBrowser: tt.wantAnother}); got.res != want {
				t.Errorf("Run's result is %+v, want %+v", got.res, want)
			}

			f.mu.Lock()
			defer f.mu.Unlock()
			if errors.Is(tt.wantErr, ErrPath) && f.reads != 0 {
				t.Errorf("the head was read %d times for a path that is refused", f.reads)
			}
			if !slices.Equal(f.asks, tt.wantAsks) {
				t.Errorf("asked for the code %v, want %v", f.asks, tt.wantAsks)
			}
			if !slices.Equal(f.consoles, tt.wantConsoles) {
				t.Errorf("asked about new consoles %v, want %v", f.consoles, tt.wantConsoles)
			}
			if !slices.Equal(f.pins, tt.wantPins) {
				t.Errorf("pinned %v, want %v", f.pins, tt.wantPins)
			}
			// The state is read and written only under a hold, and nothing waits for the browser or the owner during one.
			if len(f.outOfTurn) > 0 || f.held || f.holds > 2 {
				t.Errorf("out of turn with the owner lock: %v, held at the end: %v, holds: %d, want none, false and at most 2", f.outOfTurn, f.held, f.holds)
			}
			if want := []time.Duration{keys.DefaultLockWait, DefaultHoldWait}[:min(f.holds, 2)]; !slices.Equal(f.waits, want) {
				t.Errorf("the holds may wait %v, want %v", f.waits, want)
			}
			signs := 0
			if tt.wantStatus == http.StatusSeeOther || errors.Is(tt.wantErr, errSign) || errors.Is(tt.wantErr, errBadToken) {
				signs = 1
			}
			if len(f.signs) != signs || (signs == 1 && !madeFor(f.signs[0], path)) {
				t.Errorf("signed %+v, want %d for %s, %s and the head before the touch", f.signs, signs, chal, path)
			}
			want := Purpose{Site: site, Tenant: tenant, Service: coordinator, Path: path, Life: readauth.Life}
			if len(f.purposes) != len(f.asks)+signs || slices.ContainsFunc(f.purposes, func(p Purpose) bool { return p != want }) {
				t.Errorf("showed %v, want %d of %v", f.purposes, len(f.asks)+signs, want)
			}
			if len(f.untils) > 0 && (f.untils[0].IsZero() || slices.ContainsFunc(f.untils, func(u time.Time) bool { return !u.Equal(f.untils[0]) })) {
				t.Errorf("the questions for the code end at %v, want 1 end of the wait", f.untils)
			}
			if signed := b2i(tt.wantStatus == http.StatusSeeOther); f.signed != signed {
				t.Errorf("said the browser was signed in %d times, want %d", f.signed, signed)
			}
		})
	}
}

var first = []CodeAsk{{Again: AskFirst, TriesLeft: 3}}

func browse(t *testing.T, f *fakes, probes []probe, act, then string, wantStatus int, url string, cancel func(), done chan outcome) outcome {
	t.Helper()
	m := opened.FindStringSubmatch(url)
	if m == nil {
		t.Fatalf("opened %q, which is not CONSOLE/signin/device?port=P&state=S", url)
	}
	port, _ := strconv.Atoi(m[1])
	state := m[2]
	if !inGrammar(state) {
		t.Fatalf("the state %q is not in the challenge grammar", state)
	}
	for _, p := range probes {
		if got := send(t, port, p.method, p.target, state); got.status != http.StatusBadRequest || got.body != loopback.OtherPage {
			t.Errorf("%s %s got %d %q, want 400 %q", p.method, p.target, got.status, got.body, loopback.OtherPage)
		}
	}
	if act == noRequest && then == "cancel" {
		cancel()
	}
	if act != noRequest {
		acted := make(chan reply, 1)
		go func() { acted <- send(t, port, http.MethodGet, act, state) }()
		if then == "second" || then == "repeat" || then == "cancel" {
			select {
			case <-f.asked:
			case <-time.After(patience):
				t.Fatal("the owner was never asked for the code")
			}
		}
		var repeated chan reply
		switch then {
		case "second":
			if got := send(t, port, http.MethodGet, actOther, state); got.status != http.StatusBadRequest || got.body != loopback.EndedPage {
				t.Errorf("the 2nd browser's request got %d %q, want 400 %q", got.status, got.body, loopback.EndedPage)
			}
		case "repeat":
			// The repeat is sent while the code is asked, and the code is typed only once it has had time to reach the flow.
			repeated = make(chan reply, 1)
			go func() { repeated <- send(t, port, http.MethodGet, actChal, state) }()
			time.Sleep(waitShort)
			close(f.gate)
		case "cancel":
			cancel()
		}
		got := <-acted
		if repeated != nil {
			if r := <-repeated; r != got {
				t.Errorf("the repeat got %+v, want the acted-on request's %+v", r, got)
			}
		}
		switch {
		case got.status != wantStatus:
			t.Errorf("the request got %d, want %d", got.status, wantStatus)
		case got.status == http.StatusSeeOther && got.location != site+"/signin/device/done#"+token:
			t.Errorf("the redirect went to %q", got.location)
		case got.status == http.StatusBadRequest && got.body != loopback.EndedPage:
			t.Errorf("the 400 page is %q, want %q", got.body, loopback.EndedPage)
		}
		switch then {
		case "late":
			for range 2 {
				if late := send(t, port, http.MethodGet, actOther, state); late.status != http.StatusBadRequest || late.body != loopback.EndedPage {
					t.Errorf("a late browser's request got %d %q, want 400 %q", late.status, late.body, loopback.EndedPage)
				}
			}
		case "late repeat":
			for range 2 {
				if late := send(t, port, http.MethodGet, actChal, state); late != got {
					t.Errorf("a late repeat got %+v, want the acted-on request's %+v", late, got)
				}
			}
		}
		if got.status == http.StatusSeeOther {
			cancel()
		}
	}
	select {
	case o := <-done:
		return o
	case <-time.After(patience):
		t.Fatal("Run never ended")
	}
	return outcome{}
}

func madeFor(in TokenInput, path string) bool {
	return in.Chal == chal && in.Site == site && in.Path == path && in.Account == account && in.Head.Services.ConsoleURL == site
}

var (
	errOpen = errors.New("no browser")
	errSign = errors.New("the key was not touched")
)

func inGrammar(s string) bool {
	_, ok := loopback.ParseChallenge(s)
	return ok
}

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}
