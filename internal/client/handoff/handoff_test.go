package handoff

import (
	"context"
	"errors"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tilism-labs/tilism-access/internal/client/loopback"
)

const (
	console   = "https://console.example.com"
	addTenant = "0b9c7a0e-5d41-4c1e-9a3b-2f6d8e1c4a77"
	chal      = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"
	otherCode = "BBECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"

	callback = "/callback?code=" + chal + "&identity=a%40example.com&provider=google&state={S}"

	waitLong  = 30 * time.Second
	waitShort = 300 * time.Millisecond
	patience  = 10 * time.Second
)

var opened = regexp.MustCompile(`^` + regexp.QuoteMeta(console) +
	`/signin/app\?client=cli&purpose=signup&code_challenge=` + chal + `&port=([1-9][0-9]*)&state=([A-Za-z0-9_-]{43})$`)

type reply struct {
	status int
	body   string
}

func send(t *testing.T, port int, target, state string) reply {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), patience)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://127.0.0.1:"+strconv.Itoa(port)+strings.ReplaceAll(target, "{S}", state), nil)
	if err != nil {
		t.Error(err)
		return reply{}
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		return reply{}
	}
	defer func() { _ = res.Body.Close() }()
	body, err := io.ReadAll(res.Body)
	if err != nil {
		t.Error(err)
	}
	return reply{status: res.StatusCode, body: string(body)}
}

func TestAHandOffGivesUseOnlyItsOwnCallbackAndAnswersTheBrowserAfterUse(t *testing.T) {
	errUse := errors.New("the sign-up was refused")
	tests := []struct {
		name   string
		probes []string
		then   string
		useErr error
		wait   time.Duration
		noAct  bool

		wantErr   error
		wantUses  int32
		wantReply reply
		wantCause error
	}{
		{name: "the callback gives use its code, provider and identity", wantUses: 1, wantReply: reply{200, donePage}},
		{name: "the console's route is not the hand-off's", probes: []string{"/console?state={S}&chal=" + chal},
			wantUses: 1, wantReply: reply{200, donePage}},
		{name: "another state is not the run's", probes: []string{"/callback?code=" + chal + "&provider=google&state=" + otherCode},
			wantUses: 1, wantReply: reply{200, donePage}},
		{name: "a second code in 1 query is not read", probes: []string{"/callback?code=" + chal + "&code=" + otherCode + "&provider=google&state={S}"},
			wantUses: 1, wantReply: reply{200, donePage}},
		{name: "a provider that the coordinator has not is not read", probes: []string{"/callback?code=" + chal + "&provider=microsoft&state={S}"},
			wantUses: 1, wantReply: reply{200, donePage}},
		{name: "a code of 42 characters is not read", probes: []string{"/callback?code=" + chal[:42] + "&provider=google&state={S}"},
			wantUses: 1, wantReply: reply{200, donePage}},
		{name: "a second code while use runs ends the run", then: "second",
			wantErr: loopback.ErrSecondRequest, wantUses: 1, wantReply: reply{400, loopback.EndedPage}, wantCause: loopback.ErrSecondRequest},
		{name: "a repeat is answered as the first, after use", then: "repeat", wantUses: 1, wantReply: reply{200, donePage}},
		{name: "use's error is the run's, and the browser hears only that it did not finish", useErr: errUse,
			wantErr: errUse, wantUses: 1, wantReply: reply{200, failedPage}},
		{name: "no callback within the wait ends the run", noAct: true, wait: 10 * time.Millisecond, wantErr: ErrHandoffTimeout},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var uses atomic.Int32
			var returned atomic.Bool
			started := make(chan struct{}, 1)
			causes := make(chan error, 1)
			var got Got
			use := func(ctx context.Context, g Got) error {
				uses.Add(1)
				got = g
				started <- struct{}{}
				switch tt.then {
				case "second":
					<-ctx.Done()
				case "repeat":
					time.Sleep(2 * waitShort)
				}
				causes <- context.Cause(ctx)
				returned.Store(true)
				return tt.useErr
			}
			replies := make(chan []reply, 1)
			var port int
			open := func(_ context.Context, u string) error {
				m := opened.FindStringSubmatch(u)
				if m == nil {
					t.Errorf("opened %q, which is not the hand-off page of a sign-up", u)
					replies <- nil
					return nil
				}
				port, _ = strconv.Atoi(m[1])
				go func() { replies <- browse(t, tt.probes, tt.then, tt.noAct, port, m[2], started, &returned) }()
				return nil
			}
			wait := tt.wait
			if wait == 0 {
				wait = waitLong
			}
			ctx, cancel := context.WithTimeout(t.Context(), patience)
			defer cancel()
			err := Run(ctx, Input{Console: console, Purpose: PurposeSignUp, Challenge: chal, Open: open, Wait: wait}, use)
			if !errors.Is(err, tt.wantErr) {
				t.Errorf("Run = %v, want %v", err, tt.wantErr)
			}
			rs := <-replies
			if n := uses.Load(); n != tt.wantUses {
				t.Errorf("use ran %d times, want %d", n, tt.wantUses)
			}
			for _, r := range rs {
				if r != tt.wantReply {
					t.Errorf("the browser got %+v, want %+v", r, tt.wantReply)
				}
			}
			if tt.wantUses > 0 {
				if cause := <-causes; !errors.Is(cause, tt.wantCause) {
					t.Errorf("use's ctx ended with %v, want %v", cause, tt.wantCause)
				}
				if want := (Got{Code: chal, Provider: "google", Identity: "a@example.com"}); got != want {
					t.Errorf("use got %+v, want %+v", got, want)
				}
			}
			if tt.noAct && send(t, port, callback, chal) != (reply{}) {
				t.Error("the listener still answers after the run ended")
			}
		})
	}
}

func browse(t *testing.T, probes []string, then string, noAct bool, port int, state string, started chan struct{}, returned *atomic.Bool) []reply {
	for _, p := range probes {
		if got := send(t, port, p, state); got != (reply{http.StatusBadRequest, loopback.OtherPage}) {
			t.Errorf("GET %s got %+v, want 400 %q", p, got, loopback.OtherPage)
		}
	}
	if noAct {
		return nil
	}
	acted := make(chan reply, 1)
	go func() { acted <- send(t, port, callback, state) }()
	select {
	case <-started:
	case <-time.After(patience):
		t.Error("use never ran")
		return nil
	}
	var more chan reply
	switch then {
	case "second":
		more = make(chan reply, 1)
		more <- send(t, port, "/callback?code="+otherCode+"&provider=google&state={S}", state)
	case "repeat":
		more = make(chan reply, 1)
		go func() { more <- send(t, port, callback, state) }()
	}
	got := []reply{<-acted}
	if more != nil {
		got = append(got, <-more)
	}
	for _, r := range got {
		if r.status == http.StatusOK && !returned.Load() {
			t.Error("the browser had its page before use returned")
		}
	}
	return got
}

func TestAnAppsURLNamesItsClientAndNoLoopback(t *testing.T) {
	add := Input{Console: console, Purpose: PurposeAdd, Tenant: addTenant, Run: "r1", Challenge: chal}
	for _, tt := range []struct {
		client string
		want   string
	}{
		{ClientMac, console + "/signin/app?client=mac&purpose=add&code_challenge=" + chal + "&tenant=" + addTenant + "&run=r1"},
		{ClientIPhone, console + "/signin/app?client=iphone&purpose=add&code_challenge=" + chal + "&tenant=" + addTenant + "&run=r1"},
		{"cli", ""},
	} {
		got, err := AppURL(add, tt.client)
		if got != tt.want || (err == nil) != (tt.want != "") || (err != nil && !errors.Is(err, ErrInput)) {
			t.Errorf("AppURL(%q) = %q, %v; want %q", tt.client, got, err, tt.want)
		}
	}
}

func TestURLChecksTheConsoleAndWritesTheFixedQuery(t *testing.T) {
	signUp := Input{Console: console, Purpose: PurposeSignUp, Challenge: chal, Open: func(context.Context, string) error { return nil }}
	add := signUp
	add.Purpose, add.Tenant, add.Run = PurposeAdd, addTenant, "r1"
	noTenant := add
	noTenant.Tenant = ""
	join := signUp
	join.Purpose = PurposeJoin
	tests := []struct {
		name    string
		console string
		in      Input
		want    string
	}{
		{"a sign-up", console, signUp, console + "/signin/app?client=cli&purpose=signup&code_challenge=" + chal + "&port=50123&state=" + chal},
		{"an add names its tenant and then its run, last", console, add, console + "/signin/app?client=cli&purpose=add&code_challenge=" + chal + "&port=50123&state=" + chal + "&tenant=" + addTenant + "&run=r1"},
		{"an add that names no tenant", console, noTenant, ""},
		{"a sign-in join, which runs only in the app", console, join, ""},
		{"a console origin with a path", console + "/signin", signUp, ""},
		{"a console origin over http", "http://console.example.com", signUp, ""},
		{"a console origin with a port above 65535", console + ":65536", signUp, ""},
	}
	for _, tt := range tests {
		in := tt.in
		in.Console = tt.console
		got, err := URL(in, 50123, chal)
		if got != tt.want || (err == nil) != (tt.want != "") || (err != nil && !errors.Is(err, ErrInput)) {
			t.Errorf("%s: URL = %q, %v; want %q", tt.name, got, err, tt.want)
		}
		if tt.want == "" {
			opens := 0
			in.Open, in.Wait = func(context.Context, string) error { opens++; return nil }, 10*time.Millisecond
			if err := Run(t.Context(), in, func(context.Context, Got) error { return nil }); !errors.Is(err, ErrInput) || opens != 0 {
				t.Errorf("%s: Run = %v with %d opens, want ErrInput and none", tt.name, err, opens)
			}
		}
	}
}
