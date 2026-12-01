package keys

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/client/jsondoc/jsondoctest"
	"github.com/tilism-labs/tilism-access/internal/client/machine"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

const (
	accountTenant = "123e4567-e89b-42d3-a456-426614174000"
	accountPin    = "sha256:0000000000000000000000000000000000000000000000000000000000000000"
	accountURL    = "https://coordinator.example.com:8443"
)

// onStdin is the token of a run that gives `--token-file -`, so the token and the setup's questions are both read from
// the world's typed lines.
const onStdin = "-"

func (w *world) initWithToken(t *testing.T, token string) error {
	t.Helper()
	m := machine.New(w.admin.Getenv)
	m.Out = w.out
	m.Setups[machine.Owner] = w.admin.OwnerSetup
	if token == onStdin {
		m.In = w.admin.In
		return m.Init(t.Context(), []string{"owner", "--token-file", "-"})
	}
	file := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(file, []byte(token), 0o600); err != nil {
		t.Fatal(err)
	}
	return m.Init(t.Context(), []string{"owner", "--token-file", file})
}

const confirmedHeading = "`tilism init owner --token-file FILE --confirm-tenant T --confirm-url U --confirm-pin P --json`"

func (w *world) initConfirmed(t *testing.T, token string, viaStdin bool, confirmed machine.ConfirmedAccount, extra ...string) error {
	t.Helper()
	w.admin.Terminal, w.admin.StderrTerminal = false, false
	m := machine.New(w.admin.Getenv)
	m.Out = w.out
	m.Setups[machine.Owner] = w.admin.OwnerSetup
	file := filepath.Join(t.TempDir(), "token")
	if viaStdin {
		file = onStdin
		pr, pw := io.Pipe()
		t.Cleanup(func() { _ = pr.Close() })
		go func() {
			_, _ = io.WriteString(pw, token)
			_ = pw.Close()
		}()
		m.In = pr
	} else if err := os.WriteFile(file, []byte(token), 0o600); err != nil {
		t.Fatal(err)
	}
	args := append([]string{"owner", "--token-file", file, "--confirm-tenant", confirmed.Tenant, "--confirm-url", confirmed.URL, "--confirm-pin", confirmed.Pin}, extra...)
	return m.Init(t.Context(), args)
}

var goodAccount = machine.ConfirmedAccount{Tenant: accountTenant, URL: accountURL, Pin: accountPin}

const goodToken = accountTenant + " " + accountURL + " " + accountPin

func TestInitOwnerWithAConfirmedAccountRefusals(t *testing.T) {
	another := func(change func(*machine.ConfirmedAccount)) machine.ConfirmedAccount {
		c := goodAccount
		change(&c)
		return c
	}
	spelled := machine.ConfirmedAccount{Tenant: accountTenant, URL: "https://coordinator.example.com:443", Pin: accountPin}
	tests := []struct {
		name        string
		token       string
		confirmed   machine.ConfirmedAccount
		noDeviceKey bool
		want        error
		mode        machine.State
	}{
		{name: "a tenant that is not the confirmed one", token: goodToken, want: errAccountMismatch,
			confirmed: another(func(c *machine.ConfirmedAccount) { c.Tenant = "123e4567-e89b-42d3-a456-426614174001" })},
		{name: "a URL that is not the confirmed one", token: goodToken, want: errAccountMismatch,
			confirmed: another(func(c *machine.ConfirmedAccount) { c.URL = "https://other.example.com" })},
		{name: "a pin that is not the confirmed one", token: goodToken, want: errAccountMismatch,
			confirmed: another(func(c *machine.ConfirmedAccount) { c.Pin = strings.TrimSuffix(accountPin, "0") + "1" })},
		{name: "a token in another spelling than the audience's, confirmed in that spelling", token: accountTenant + " " + spelled.URL + " " + accountPin,
			confirmed: spelled, want: errBadToken},
		{name: "a device with no owner key", token: goodToken, confirmed: goodAccount, noDeviceKey: true, want: errNoDeviceKey, mode: machine.Started},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			w := newWorld(t, "", presence)
			if !tc.noDeviceKey {
				w.withKey(t)
			}
			before := w.stateBytes(t)
			err := w.initConfirmed(t, tc.token, false, tc.confirmed, "--json")
			if !errors.Is(err, tc.want) {
				t.Fatalf("init owner with a confirmed account = %v, want %v", err, tc.want)
			}
			for _, value := range []string{accountTenant, accountURL, accountPin, tc.confirmed.Tenant, tc.confirmed.URL, tc.confirmed.Pin} {
				if strings.Contains(err.Error(), value) {
					t.Errorf("the refusal %q repeats %q", err, value)
				}
			}
			if after := w.stateBytes(t); !bytes.Equal(before, after) {
				t.Errorf("a refusal changed state.json from %q to %q", before, after)
			}
			if stored, _ := machine.Read(w.paths.Mode); stored[machine.Owner] != tc.mode || w.out.Len() != 0 {
				t.Errorf("a refusal left the mode %q and printed %q, want the mode %q and nothing printed", stored[machine.Owner], w.out, tc.mode)
			}
		})
	}
}

func TestInitOwnerWithAConfirmedAccountMatchesJSONMd(t *testing.T) {
	examples := jsondoctest.Examples(t, confirmedHeading)
	if len(examples) != 2 {
		t.Fatalf("the confirmed account section of cmd/tilism/JSON.md holds %d json examples, want 2", len(examples))
	}
	tests := []struct {
		name     string
		example  string
		prepare  func(t *testing.T, w *world)
		viaStdin bool
		want     error
		mode     machine.State
	}{
		{"the recovery keys wait", examples[0], func(t *testing.T, w *world) { w.withKey(t) }, true, machine.ErrSetupWaiting, machine.Started},
		{"the recovery keys were made first", examples[1], func(t *testing.T, w *world) { w.withSetupKeys(t) }, false, nil, machine.Done},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var doc struct {
				Account struct{ Tenant, URL, Pin string } `json:"account"`
			}
			if err := json.Unmarshal([]byte(tc.example), &doc); err != nil {
				t.Fatal(err)
			}
			acct := machine.ConfirmedAccount(doc.Account)
			w := newWorld(t, "", presence)
			tc.prepare(t, w)
			if err := w.initConfirmed(t, strings.Join([]string{acct.Tenant, acct.URL, acct.Pin}, " ")+"\n", tc.viaStdin, acct, "--json"); !errors.Is(err, tc.want) {
				t.Fatalf("init owner with a confirmed account = %v, want %v", err, tc.want)
			}
			if w.out.String() != tc.example {
				t.Errorf("init owner printed\n%s\nand the example of cmd/tilism/JSON.md is\n%s", w.out, tc.example)
			}
			if stored, _ := machine.Read(w.paths.Mode); stored[machine.Owner] != tc.mode || w.prompt.Len() != 0 {
				t.Errorf("the mode is %q and stderr holds %q, want the mode %q and nothing on stderr", stored[machine.Owner], w.prompt, tc.mode)
			}
			if s := w.ownerState(t); !s.NewAccount || s.Tenant != acct.Tenant || s.CoordinatorURL != acct.URL || s.CoordinatorPin != acct.Pin {
				t.Errorf("the state holds %+v, want the account of the example, made on this device", s)
			}
		})
	}
}

func TestInitOwnerWithAConfirmedAccountRecordsTheConsoleAndPrintsNothingOfIt(t *testing.T) {
	const console = "https://console.example.com"
	run := func(token string) (string, State) {
		w := newWorld(t, "", presence)
		w.withKey(t)
		if err := w.initConfirmed(t, token, false, goodAccount, "--json"); !errors.Is(err, machine.ErrSetupWaiting) {
			t.Fatalf("init owner with a confirmed account = %v, want it to wait for the recovery keys", err)
		}
		return w.out.String(), w.ownerState(t)
	}
	plain, _ := run(goodToken)
	printed, s := run(goodToken + " " + console)
	if printed != plain || strings.Contains(printed, console) || s.ConsoleURL != console {
		t.Errorf("a token with a console printed %q beside %q and recorded the console %q, want the same document and the console %q recorded", printed, plain, s.ConsoleURL, console)
	}
}

func TestInitOwnerAfterAConfirmedAccountMakesTheRecoveryKeysAndFinishes(t *testing.T) {
	w := newWorld(t, pressEnter, presence)
	w.withKey(t)
	if err := w.initConfirmed(t, goodToken, false, goodAccount); !errors.Is(err, machine.ErrSetupWaiting) || !strings.Contains(w.out.String(), machine.BackupWaiting) {
		t.Fatalf("the import = %v and printed %q, want it to wait for the recovery keys and say so", err, w.out)
	}
	w.admin.Terminal, w.admin.StderrTerminal = true, true
	if err := w.initOwner(t); err != nil {
		t.Fatalf("init owner in a terminal after the import = %v, want it to finish", err)
	}
	stored, _ := machine.Read(w.paths.Mode)
	if s := w.ownerState(t); stored[machine.Owner] != machine.Done || len(s.SetupWaits()) != 0 || s.Tenant != accountTenant || !slices.Equal(w.keygens, recoveryLabels[:]) {
		t.Errorf("mode %v, state %+v, keygens %v; want owner done, nothing awaited, the account kept and the 2 recovery keys made", stored, s, w.keygens)
	}
}

func consoleOfLength(n int) string {
	const labels = 3
	return "https://" + strings.Repeat(strings.Repeat("a", 60)+".", labels) + strings.Repeat("b", n-len("https://")-labels*61)
}

func TestInitOwnerWithATokenMakesThisDeviceTheOneThatMadeTheAccount(t *testing.T) {
	good := accountTenant + " " + accountURL + " " + accountPin
	tests := []struct {
		name       string
		token      string
		answer     string
		noTerminal bool
		prepare    func(t *testing.T, w *world)
		want       error
	}{
		{"an account token on a device with its keys", good, "y", false, func(t *testing.T, w *world) { w.withSetupKeys(t) }, nil},
		{"no answer to the account", good, "", false, nil, errAccountNotConfirmed},
		{"no terminal to confirm in", good, "y", true, nil, errAccountNoTerminal},
		{"a token on stdin, where the y/N is read too", onStdin, "SECRET-JUNK\ny", false, nil, errAccountTokenOnStdin},
		{"words that are no token", "SECRET-JUNK", "y", false, nil, errBadToken},
		{"a service in another spelling than the audience's", accountTenant + " https://coordinator.example.com:443 " + accountPin, "y", false, nil, errBadToken},
		{"a token whose pin is a CA pin", accountTenant + " https://coordinator.example.com ca-sha256:" + strings.Repeat("0", 64), "y", false,
			func(t *testing.T, w *world) { w.withSetupKeys(t) }, nil},
		{"a token that carries a root beside its pin", good + " -----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n", "y", false, nil, errBadToken},
		{"a token with a console", good + " https://console.example.com", "y", false, func(t *testing.T, w *world) { w.withSetupKeys(t) }, nil},
		{"a console of the longest length", good + " " + consoleOfLength(policydoc.MaxConsoleURL), "y", false, func(t *testing.T, w *world) { w.withSetupKeys(t) }, nil},
		{"a console 1 byte too long", good + " " + consoleOfLength(policydoc.MaxConsoleURL+1), "y", false, nil, errBadConsole},
		{"a console that is not a service URL", good + " http://SECRET.example.com", "y", false, nil, errBadConsole},
		{"a console in another spelling than its 1 spelling", good + " https://console.example.com:443", "y", false, nil, errBadConsole},
		{"a token of 5 words", good + " https://console.example.com SECRET", "y", false, nil, errBadToken},
		{"white space at either end", " \n" + good + " https://console.example.com\n", "y", false, func(t *testing.T, w *world) { w.withSetupKeys(t) }, nil},
		{"a tab between the words", accountTenant + "\t" + accountURL + " " + accountPin, "y", false, nil, errBadToken},
		{"2 spaces between the words", accountTenant + " " + accountURL + "  " + accountPin, "y", false, nil, errBadToken},
		{"a line break before the console", good + "\nhttps://console.example.com", "y", false, nil, errBadToken},
		{"a device of another account", good, "y", false, func(t *testing.T, w *world) {
			w.withSetupKeys(t)
			s := w.ownerState(t)
			s.Tenant, s.CoordinatorURL, s.CoordinatorPin = "123e4567-e89b-42d3-a456-426614174001", "https://other.example.com", accountPin
			if err := Save(w.paths.Owner, s); err != nil {
				t.Fatal(err)
			}
		}, errAccountSet},
		{"a device whose policy is published", good, "y", false, func(t *testing.T, w *world) {
			w.withSetupKeys(t)
			s := w.ownerState(t)
			s.Published, s.Head = true, &Head{Version: 1, Hash: "sha256:00", Threshold: 1}
			if err := Save(w.paths.Owner, s); err != nil {
				t.Fatal(err)
			}
		}, errAccountSet},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			w := newWorld(t, tc.answer, presence)
			w.admin.Terminal = !tc.noTerminal
			if tc.prepare != nil {
				tc.prepare(t, w)
			}
			err := w.initWithToken(t, tc.token)
			if (err != nil) != (tc.want != nil) || !errors.Is(err, tc.want) || (err != nil && strings.Contains(err.Error(), "SECRET")) {
				t.Fatalf("init owner --token-file = %v, want %v and no word of the token", err, tc.want)
			}
			s := w.ownerState(t)
			if err == nil {
				words := strings.Fields(tc.token)
				console := ""
				if len(words) == 4 {
					console = words[3]
				}
				if s.Tenant != words[0] || s.CoordinatorURL != words[1] || s.CoordinatorPin != words[2] || !s.NewAccount || s.ConsoleURL != console {
					t.Errorf("the state holds %+v, want the account of the token %q, its console %q and NewAccount", s, words, console)
				}
				for _, shown := range words {
					if !strings.Contains(w.prompt.String(), shown) {
						t.Errorf("the question %q does not show %s", w.prompt, shown)
					}
				}
			} else if s.NewAccount || s.ConsoleURL != "" || len(w.keygens) != 0 {
				t.Errorf("a refusal left NewAccount %v and the console %q and made %v keys", s.NewAccount, s.ConsoleURL, w.keygens)
			}
			if left, _ := io.ReadAll(w.admin.In); tc.token == onStdin && string(left) != "SECRET-JUNK\ny\n" {
				t.Errorf("a token on stdin was refused after stdin was read, which left %q", left)
			}
		})
	}
}

func (w *world) savedAccountWithConsole(t *testing.T, console string) {
	t.Helper()
	s := w.ownerState(t)
	s.Tenant, s.CoordinatorURL, s.CoordinatorPin, s.ConsoleURL, s.NewAccount = accountTenant, accountURL, accountPin, console, true
	if err := Save(w.paths.Owner, s); err != nil {
		t.Fatal(err)
	}
}

func TestInitOwnerWithTheSameAccountAgainKeepsItsConsole(t *testing.T) {
	const recorded, other = "https://console.example.com", "https://secret.example.com"
	routes := []struct {
		name string
		run  func(w *world, t *testing.T, token string) error
	}{
		{"the terminal", func(w *world, t *testing.T, token string) error { return w.initWithToken(t, token) }},
		{"the app's confirmed import", func(w *world, t *testing.T, token string) error {
			return w.initConfirmed(t, token, false, goodAccount)
		}},
	}
	tests := []struct {
		name  string
		token string
		want  error
	}{
		{"the console that it was recorded with", goodToken + " " + recorded, nil},
		{"another console", goodToken + " " + other, errConsoleSet},
		{"no console", goodToken, errConsoleSet},
	}
	for _, route := range routes {
		for _, tc := range tests {
			t.Run(route.name+"/"+tc.name, func(t *testing.T) {
				w := newWorld(t, "y", presence)
				w.withSetupKeys(t)
				w.savedAccountWithConsole(t, recorded)
				before := w.stateBytes(t)
				err := route.run(w, t, tc.token)
				if !errors.Is(err, tc.want) || (err != nil && (strings.Contains(err.Error(), recorded) || strings.Contains(err.Error(), "secret"))) {
					t.Fatalf("init owner --token-file = %v, want %v and no console in it", err, tc.want)
				}
				if after := w.stateBytes(t); err != nil && !bytes.Equal(before, after) {
					t.Errorf("a refusal changed state.json from %q to %q", before, after)
				}
			})
		}
	}
}

func TestInitOwnerRefusesAnotherConsoleBeforeItMakesTheRecoveryKeys(t *testing.T) {
	const recorded = "https://console.example.com"
	tests := []struct {
		name  string
		token string
	}{
		{"another console", goodToken + " https://secret.example.com"},
		{"no console", goodToken},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			w := newWorld(t, "y\n"+pressEnter, presence)
			w.withKey(t)
			w.savedAccountWithConsole(t, recorded)
			if !w.ownerState(t).WaitsForBackup() {
				t.Fatal("the state does not wait for its recovery keys, so the row holds nothing")
			}
			before := w.stateBytes(t)
			if err := w.initWithToken(t, tc.token); !errors.Is(err, errConsoleSet) {
				t.Fatalf("init owner --token-file = %v, want %v", err, errConsoleSet)
			}
			if after := w.stateBytes(t); len(w.keygens) != 0 || !bytes.Equal(before, after) {
				t.Errorf("the refusal made the keys %v and left state.json as %q, want no key and %q", w.keygens, after, before)
			}
		})
	}
}

func TestInitOwnerWithNoTokenPrintsTheAnchorFlagsAndWaits(t *testing.T) {
	w := newWorld(t, "", presence)
	saved := w.withSetupKeys(t)
	w.initOwnerKeys(t)
	want := "Your keys are ready. To make your account, give your operator these flags for tlmaccess-coordinator tenant create:\n" +
		"--anchor-key '" + saved[0].Pub + "' --anchor-key '" + saved[1].Pub + "' --anchor-key '" + saved[2].Pub + "' --anchor-recovery-key '" + saved[1].Pub + "' --anchor-recovery-key '" + saved[2].Pub + "' --anchor-read-key '" + w.ownerState(t).ReadKey + "' --anchor-threshold 1\n" +
		"The operator sends back an account token. Then run: tilism init owner --token-file FILE\n"
	if w.out.String() != want {
		t.Errorf("init owner with no token printed %q, want %q", w.out, want)
	}
	if stored, _ := machine.Read(w.paths.Mode); stored[machine.Owner] != machine.Started || w.ownerState(t).NewAccount {
		t.Errorf("mode file = %v and NewAccount %v, want owner started and no account yet", stored, w.ownerState(t).NewAccount)
	}
}

func TestAnchorFlagsRefuseAnAnchorThatACoordinatorRefuses(t *testing.T) {
	w := newWorld(t, "", presence)
	w.withSetupKeys(t)
	full := w.ownerState(t)
	for _, c := range []struct {
		name   string
		change func(*State)
		is     error
		next   string
	}{
		{"a state with no read key", func(s *State) { s.ReadKey = "" }, policydoc.ErrKey, "--state DIR"},
		{"a state with no recovery key", func(s *State) { s.Keys = s.Keys[:1] }, errAnchorNoRecoveryKey, "Run tilism init owner in a terminal"},
	} {
		t.Run(c.name, func(t *testing.T) {
			s := full
			s.Keys = slices.Clone(full.Keys)
			c.change(&s)
			flags, err := AnchorFlags(s)
			if !errors.Is(err, c.is) || flags != "" || !strings.Contains(err.Error(), c.next) {
				t.Errorf("AnchorFlags = %q, %v, want no flags and an error wrapping %v that says %q", flags, err, c.is, c.next)
			}
		})
	}
}

func TestInitOwnerTokenAfterTheKeys(t *testing.T) {
	token := accountTenant + " " + accountURL + " " + accountPin
	t.Run("a token resumes from the saved keys", func(t *testing.T) {
		w := newWorld(t, "y", presence)
		saved := w.withSetupKeys(t)
		w.initOwnerKeys(t)
		if err := w.initWithToken(t, token); err != nil {
			t.Fatal(err)
		}
		s := w.ownerState(t)
		stored, _ := machine.Read(w.paths.Mode)
		if !reflect.DeepEqual(s.Keys, saved) || len(w.keygens) != 0 || s.Tenant != accountTenant || !s.NewAccount || stored[machine.Owner] != machine.Done {
			t.Errorf("keys %+v, keygens %v, state %+v, mode %v; want the saved keys, no keygen, the account recorded and owner done",
				s.Keys, w.keygens, s, stored)
		}
		if !strings.Contains(w.prompt.String(), "Is that your account? [y/N]") {
			t.Errorf("the resume never asked the person to confirm the account: %q", w.prompt)
		}
	})
	t.Run("a token on an owner whose setup is done is refused", func(t *testing.T) {
		w := newWorld(t, "y", presence)
		w.withSetupKeys(t)
		w.initOwnerKeys(t)
		if err := w.initWithToken(t, token); err != nil {
			t.Fatal(err)
		}
		before := w.ownerState(t)
		other := "123e4567-e89b-42d3-a456-426614174001 https://other.example.com " + accountPin
		err := w.initWithToken(t, other)
		if !errors.Is(err, machine.ErrUsage) || !strings.Contains(err.Error(), "tilism --state DIR") {
			t.Fatalf("a second token = %v, want a usage error that names another state directory", err)
		}
		if after := w.ownerState(t); !reflect.DeepEqual(after, before) {
			t.Errorf("the refused token changed the state to %+v from %+v", after, before)
		}
	})
}

func (w *world) recordedAccount(t *testing.T) {
	t.Helper()
	w.withSetupKeys(t)
	s := w.ownerState(t)
	s.Tenant, s.CoordinatorURL, s.CoordinatorPin, s.NewAccount = accountTenant, accountURL, accountPin, true
	if err := Save(w.paths.Owner, s); err != nil {
		t.Fatal(err)
	}
}

func TestInitOwnerWithNoTokenFinishesASetupWhoseAccountIsRecorded(t *testing.T) {
	w := newWorld(t, "", presence)
	w.recordedAccount(t)
	if err := w.initOwner(t); err != nil {
		t.Fatalf("init owner with the account recorded and no token = %v, want it to finish", err)
	}
	if stored, _ := machine.Read(w.paths.Mode); stored[machine.Owner] != machine.Done || w.out.Len() != 0 {
		t.Errorf("mode file = %v and output %q, want owner done and nothing printed", stored, w.out)
	}
}

func TestAccountAndBackupPresenceTellWhatOwnerSetupStillLacks(t *testing.T) {
	w := newWorld(t, "", presence)
	steps := []struct {
		name            string
		prepare         func()
		account, backup machine.Presence
	}{
		{"no owner state", func() {}, machine.Unknown, machine.Unknown},
		{"only the first key", func() { w.withKey(t) }, machine.Unknown, machine.Unknown},
		{"the setup's keys and no account", func() { w.withSetupKeys(t) }, machine.Absent, machine.Present},
		{"an account recorded", func() { w.recordedAccount(t) }, machine.Present, machine.Present},
		{"the first key and an account", func() {
			w.withKey(t)
			w.setState(t, func(s *State) { s.Tenant = accountTenant })
		}, machine.Present, machine.Absent},
	}
	for _, step := range steps {
		step.prepare()
		if account, backup := AccountPresence(w.paths.Owner), BackupPresence(w.paths.Owner); account != step.account || backup != step.backup {
			t.Errorf("with %s the probes say account %v and backup %v, want %v and %v", step.name, account, backup, step.account, step.backup)
		}
	}
}
