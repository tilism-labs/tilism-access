package revert

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"iter"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/host/generation"
	"github.com/tilism-labs/tilism-access/internal/host/platform"
	"github.com/tilism-labs/tilism-access/internal/host/platform/freebsd"
	"github.com/tilism-labs/tilism-access/internal/host/platform/linux"
	"github.com/tilism-labs/tilism-access/internal/host/render"
	"github.com/tilism-labs/tilism-access/internal/host/rootowned"
	"github.com/tilism-labs/tilism-access/internal/host/rootowned/rootownedtest"
	"github.com/tilism-labs/tilism-access/internal/host/runner"
	"github.com/tilism-labs/tilism-access/internal/host/runner/runnertest"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
)

func TestMain(m *testing.M) {
	cleanup, err := rootownedtest.UseFixtureRoot(rootowned.Problem)
	if err != nil {
		panic(err)
	}
	code := m.Run()
	cleanup()
	os.Exit(code)
}

var errBoom = errors.New("boom")

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func key(n byte) ssh.PublicKey {
	s, err := ssh.NewSignerFromKey(ed25519.NewKeyFromSeed(bytes.Repeat([]byte{n}, ed25519.SeedSize)))
	if err != nil {
		panic(err)
	}
	return s.PublicKey()
}

func line(n byte) string { return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key(n)))) }

const testTenant = "0b1f4c9e-7a3d-4e52-9c86-3d2a1f0e5b74"

const (
	adminKey            = 1
	unconfirmedAdminKey = 2
	revokedKey          = 9
)

var (
	confirmedHash   = bundle.RecordID([]byte("the confirmed document"))
	unconfirmedHash = bundle.RecordID([]byte("the unconfirmed document"))
	t0              = time.Unix(1_800_000_000, 0)
	b0              = platform.Boot{ID: "3f2e1d0c-4b5a-4968-8776-655443322110", Since: 1000 * time.Second}
)

func at(d time.Duration) platform.Boot { return platform.Boot{ID: b0.ID, Since: b0.Since + d} }

func input(t *testing.T, version uint64, admins ...byte) render.Input {
	t.Helper()
	accounts, err := bundle.NewEntries(bundle.Entry[bundle.Account]{Name: "deploy", Value: bundle.Account{AdminPrincipals: bundle.NewList("adm@s2")}})
	must(t, err)
	lines := make([]string, len(admins))
	for i, a := range admins {
		lines[i] = line(a)
	}
	g := bundle.Grants{Tenant: testTenant, Server: "s2", Version: version, Expires: 2_000_000_000, AdminKeys: bundle.NewList(lines...), AdminThreshold: 1, Accounts: accounts}
	in := hostFacts()
	in.Grants = g
	return in
}

func hostFacts() render.Input {
	return render.Input{Now: t0, Zone: time.UTC, Live: "/var/lib/elsewhere/current"}
}

func revocation(t *testing.T, signer byte) bundle.Stored {
	t.Helper()
	add := bundle.NewList(bundle.Target{Key: line(revokedKey)})
	_, raw, err := bundle.NewRevocationDraft(bundle.KindRevokeOwner, bundle.Revocation{Tenant: testTenant, Role: "owner", Scope: "server:s2", TS: 1, Add: add})
	must(t, err)
	return bundle.Stored{ID: bundle.RecordID(raw), Namespace: bundle.NamespaceRevokeOwner, Signers: []ssh.PublicKey{key(signer)}, Load: func() ([]byte, error) { return raw, nil }}
}

type fakeState struct {
	rig    *rig
	landed []string
	undone [][]string
}

func (s *fakeState) Confirmed(_ context.Context, hash string) (bundle.Grants, error) {
	if s.rig.broken == "confirmed" || hash != confirmedHash {
		return bundle.Grants{}, errBoom
	}
	return input(s.rig.t, 7, adminKey).Grants, nil
}

func (r *rig) facts(context.Context, bundle.Grants) (render.Input, error) {
	if r.broken == "facts" {
		return render.Input{}, errBoom
	}
	return hostFacts(), nil
}

func (s *fakeState) Records(context.Context) iter.Seq2[bundle.Stored, error] {
	rec := revocation(s.rig.t, s.rig.signer)
	if s.rig.broken == "records" {
		return func(yield func(bundle.Stored, error) bool) { yield(bundle.Stored{}, errBoom) }
	}
	return func(yield func(bundle.Stored, error) bool) { yield(rec, nil) }
}

func (s *fakeState) ThresholdFloor(context.Context) (int, error) { return 0, nil }

func (s *fakeState) AppliedCurrent(context.Context) (bundle.Current, bool, error) {
	return bundle.Current{}, true, nil
}

func (s *fakeState) Land(_ context.Context, hash string, reverted []string) error {
	if s.rig.broken == "land" {
		return errBoom
	}
	s.landed, s.undone = append(s.landed, hash), append(s.undone, reverted)
	return nil
}

type host struct {
	*runnertest.Fake
	rig *rig
}

func (h host) Remove(path string) error {
	if h.rig.broken == "remove" && strings.HasSuffix(path, RecordName) {
		return errBoom
	}
	return h.Fake.Remove(path)
}

func (h host) WriteFile(path string, data []byte, mode os.FileMode) error {
	if h.rig.broken == "krl" && filepath.Base(path) == render.KRLFile {
		return errBoom
	}
	return h.Fake.WriteFile(path, data, mode)
}

type rig struct {
	t        *testing.T
	guard    *Guard
	store    *generation.Store
	pub      *generation.Publisher
	fake     *runnertest.Fake
	state    *fakeState
	stateDir string
	storeDir string
	broken   string
	signer   byte
}

func systemd(t *testing.T) platform.Platform {
	t.Helper()
	return platformOf(t, linux.OS(func(string) bool { return true }), "run/systemd/system")
}

func platformOf(t *testing.T, o platform.OS, files ...string) platform.Platform {
	t.Helper()
	p, err := platform.DecodeProfile(o.Variants[0].Profile)
	must(t, err)
	host := fstest.MapFS{}
	for _, f := range files {
		host[f] = &fstest.MapFile{}
	}
	return o.Variants[0].New(p, host, host)
}

func tempDir(t *testing.T) string {
	t.Helper()
	d := t.TempDir()
	must(t, os.Chmod(d, 0o755)) //nolint:gosec // G302: the fixture must be traversable
	return d
}

func newRig(t *testing.T, plat platform.Platform) *rig {
	t.Helper()
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		if os.Getenv("TILISM_BUILD_IMAGE") == "1" {
			t.Fatal("ssh-keygen is not in the build image")
		}
		t.Skip("no ssh-keygen")
	}
	r := &rig{t: t, stateDir: tempDir(t), storeDir: tempDir(t), signer: adminKey}
	r.state = &fakeState{rig: r}
	real := runner.New()
	r.fake = &runnertest.Fake{Script: func(c runner.Cmd) ([]byte, error) {
		switch {
		case r.broken == "timer" && c.Name == "systemd-run":
			return []byte("no bus"), errBoom
		case r.broken == "sshd" && c.Name == "sshd":
			return []byte("/etc/ssh/sshd_config line 1: bad"), errBoom
		case c.Name == "ssh-keygen":
			return runnertest.RunReal(real, c)
		}
		return nil, nil
	}}
	store, err := generation.New(r.storeDir)
	must(t, err)
	r.store = store
	reload := func(context.Context) error { return nil }
	config := fstest.MapFS{"etc/ssh/sshd_config": {Data: []byte("Include /etc/ssh/sshd_config.d/*.conf\n")}}
	r.pub, err = generation.NewPublisher(store, host{r.fake, r}, reload, config, platform.Profile{SSHDConfig: "/etc/ssh/sshd_config", DropIn: "/etc/ssh/sshd_config.d/10-tlmaccess.conf"})
	must(t, err)
	r.guard, err = New(r.stateDir, host{r.fake, r}, plat, r.pub, r.state, r.facts)
	must(t, err)
	return r
}

func (r *rig) goBad(within time.Duration) Record {
	r.t.Helper()
	rec, err := r.guard.Arm(r.t.Context(), b0, within, confirmedHash, unconfirmedHash)
	must(r.t, err)
	bad := input(r.t, 8, adminKey, unconfirmedAdminKey)
	bad.Revoked, err = bundle.RevokeFrom(bad.Grants, r.state.Records(r.t.Context()), bad.Now)
	must(r.t, err)
	if len(bad.Revoked.Keys()) == 0 {
		r.t.Fatal("the fixture's record revokes no key")
	}
	_, err = r.pub.Publish(r.t.Context(), "bad", "", bad)
	must(r.t, err)
	return rec
}

func (r *rig) live() string {
	r.t.Helper()
	name, err := r.store.Live()
	must(r.t, err)
	return name
}

func (r *rig) revoked() bool {
	r.t.Helper()
	file := filepath.Join(r.t.TempDir(), "key.pub")
	must(r.t, os.WriteFile(file, []byte(line(revokedKey)+"\n"), 0o600))
	krl := filepath.Join(r.storeDir, "current", render.KRLFile)
	out, _ := exec.CommandContext(r.t.Context(), "ssh-keygen", "-Q", "-f", krl, file).CombinedOutput() //nolint:gosec // G204: fixed arguments and test paths
	return strings.Contains(string(out), "REVOKED")
}

func (r *rig) held() bool {
	r.t.Helper()
	_, held, err := r.guard.Read(r.t.Context())
	must(r.t, err)
	return held
}

func TestEveryFailedStepOfARevertLeavesTheRevocationsInForceAndTheNextRunFinishesIt(t *testing.T) {
	for _, c := range []struct {
		name    string
		broken  string
		swapped bool
		signer  byte
	}{
		{"confirmed", "confirmed", false, 0}, {"facts", "facts", false, 0}, {"records", "records", false, 0}, {"krl", "krl", false, 0}, {"sshd", "sshd", false, 0},
		{"land", "land", true, 0}, {"remove", "remove", true, 0},
		{"a plain entry signed only by a key of the unconfirmed document, retried after Land", "remove", true, unconfirmedAdminKey},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t, systemd(t))
			if c.signer != 0 {
				r.signer = c.signer
			}
			r.goBad(time.Minute)
			r.broken = c.broken
			if res, err := r.guard.Revert(t.Context()); err == nil || res.Reverted {
				t.Fatalf("Revert = %+v, %v; want a failure", res, err)
			}
			if swapped := r.live() != "bad"; swapped != c.swapped || !r.revoked() || !r.held() {
				t.Errorf("after the failure: swapped %v (want %v), revocations listed %v, record held %v", swapped, c.swapped, r.revoked(), r.held())
			}
			r.broken = ""
			if res, err := r.guard.Revert(t.Context()); err != nil || !res.Reverted {
				t.Fatalf("the next Revert = %+v, %v", res, err)
			}
			if r.live() == "bad" || !r.revoked() || r.held() || r.state.landed[len(r.state.landed)-1] != confirmedHash || !slices.Equal(r.state.undone[len(r.state.undone)-1], []string{unconfirmedHash}) {
				t.Errorf("after the next run: live %q, revocations listed %v, record held %v, landed %v", r.live(), r.revoked(), r.held(), r.state.landed)
			}
		})
	}
}

func TestAChangeIsDueOnceItsSpanPassesOnTheBootClockOrTheBootCannotBeCompared(t *testing.T) {
	for _, c := range []struct {
		name   string
		now    platform.Boot
		marked bool
		due600 bool
	}{
		{"the same boot 599 s on", at(599 * time.Second), false, false},
		{"the same boot 600 s on", at(600 * time.Second), false, true},
		{"another boot", platform.Boot{ID: "a1b2c3d4-e5f6-4789-8abc-def012345678", Since: b0.Since + time.Second}, false, true},
		{"a boot that cannot be read", platform.Boot{}, false, true},
		{"a boot clock below its reading at the arm", at(-time.Second), false, true},
		{"a change that the owner's revert marked", at(time.Second), true, true},
	} {
		for _, window := range []time.Duration{0, 600 * time.Second} {
			t.Run(fmt.Sprintf("%s, window %d", c.name, window/time.Second), func(t *testing.T) {
				r := newRig(t, systemd(t))
				r.goBad(window)
				if c.marked {
					must(t, r.guard.MarkReverting(t.Context()))
				}
				want := window == 0 || c.due600
				if res, err := r.guard.RevertIfExpired(t.Context(), c.now); err != nil || res.Reverted != want || (r.live() != "bad") != want {
					t.Errorf("RevertIfExpired = %+v, %v, live %q; want Reverted %v", res, err, r.live(), want)
				}
			})
		}
	}
}

func TestARevertRunsOnceAndNeverAfterConfirm(t *testing.T) {
	for _, c := range []struct {
		name    string
		confirm bool
		want    []bool
	}{
		{"a revert, and a second call", false, []bool{true, false}},
		{"a change that was confirmed", true, []bool{false}},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t, systemd(t))
			r.goBad(time.Minute)
			if c.confirm {
				must(t, r.guard.Confirm(t.Context()))
			}
			for i, want := range c.want {
				res, err := r.guard.RevertIfExpired(t.Context(), at(time.Minute))
				if err != nil || res.Reverted != want || !slices.Equal(res.Unconfirmed, map[bool][]string{true: {unconfirmedHash}}[want]) {
					t.Fatalf("call %d: RevertIfExpired = %+v, %v; want Reverted %v and the reverted document's hash %v", i+1, res, err, want, want)
				}
			}
			if reverted := r.live() != "bad"; reverted != c.want[0] || len(r.state.landed) != map[bool]int{true: 1, false: 0}[c.want[0]] {
				t.Errorf("live %q, landed %v; want a revert %v", r.live(), r.state.landed, c.want[0])
			}
		})
	}
}

func TestArmRefusesWhatCannotBeArmed(t *testing.T) {
	for _, c := range []struct {
		name        string
		within      time.Duration
		applied     string
		unconfirmed string
		waiting     bool
		at          time.Duration
		want        error
	}{
		{"half a second", time.Second / 2, confirmedHash, unconfirmedHash, false, 0, ErrWindow},
		{"a negative window", -time.Minute, confirmedHash, unconfirmedHash, false, 0, ErrWindow},
		{"a window of an hour and a second", time.Hour + time.Second, confirmedHash, unconfirmedHash, false, 0, ErrWindow},
		{"a host with no applied document", time.Minute, "", unconfirmedHash, false, 0, ErrNoConfirmed},
		{"an applied hash that is not one", time.Minute, "sha256:abc", unconfirmedHash, false, 0, ErrNoConfirmed},
		{"a document to arm that is not named by a hash", time.Minute, confirmedHash, "the next one", false, 0, nil},
		{"a document that the record of the change that waits already names", time.Minute, confirmedHash, unconfirmedHash, true, time.Second, nil},
		{"a change that waits and is past its deadline", time.Minute, confirmedHash, unconfirmedHash, true, time.Minute, ErrExpired},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t, systemd(t))
			var before Record
			if c.waiting {
				var err error
				before, err = r.guard.Arm(t.Context(), b0, time.Minute, confirmedHash, unconfirmedHash)
				must(t, err)
			}
			ran := r.fake.Log()
			_, err := r.guard.Arm(t.Context(), at(c.at), c.within, c.applied, c.unconfirmed)
			got, held, rerr := r.guard.Read(t.Context())
			if err == nil || (c.want != nil && !errors.Is(err, c.want)) || rerr != nil || held != c.waiting || !reflect.DeepEqual(got, before) || r.fake.Log() != ran {
				t.Errorf("Arm = %v, record %+v (held %v, %v), ran %q; want %v with the record as it was (%+v) and nothing done", err, got, held, rerr, r.fake.Log(), c.want, before)
			}
		})
	}
}

func TestArmKeepsTheConfirmedDocumentAndEveryUnconfirmedOneOfAChangeThatAlreadyWaits(t *testing.T) {
	r := newRig(t, systemd(t))
	first, err := r.guard.Arm(t.Context(), b0, time.Minute, confirmedHash, unconfirmedHash)
	must(t, err)
	next := bundle.RecordID([]byte("the second change"))
	second, err := r.guard.Arm(t.Context(), at(30*time.Second), time.Minute, unconfirmedHash, next)
	must(t, err)
	got, held, err := r.guard.Read(t.Context())
	both := []string{unconfirmedHash, next}
	if err != nil || !held || !reflect.DeepEqual(got, second) || second.Confirmed != first.Confirmed || !slices.Equal(second.Unconfirmed, both) {
		t.Errorf("record %+v, held %v, %v; want the second %+v, back to %s, naming %v", got, held, err, second, first.Confirmed, both)
	}
	if res, err := r.guard.Revert(t.Context()); err != nil || !slices.Equal(res.Unconfirmed, both) || !slices.Equal(r.state.undone[0], both) {
		t.Errorf("Revert = %+v, %v, Land told %v; want both documents, oldest first", res, err, r.state.undone)
	}
}

func TestAChangeThatJoinsAWindowKeepsItsDeadline(t *testing.T) {
	next := bundle.RecordID([]byte("the second change"))
	for _, second := range []time.Duration{time.Hour, 0} {
		t.Run(fmt.Sprintf("a join that asks for %v", second), func(t *testing.T) {
			r := newRig(t, systemd(t))
			first, err := r.guard.Arm(t.Context(), b0, time.Hour, confirmedHash, unconfirmedHash)
			must(t, err)
			joined, err := r.guard.Arm(t.Context(), at(3000*time.Second), second, unconfirmedHash, next)
			must(t, err)
			kept := first
			kept.Unconfirmed = []string{unconfirmedHash, next}
			if timers := strings.Count(r.fake.Log(), "systemd-run"); !reflect.DeepEqual(joined, kept) || timers != 1 {
				t.Errorf("the join holds %+v after %d timers; want the first's window, %+v, and its 1 timer", joined, timers, kept)
			}
			if res, err := r.guard.RevertIfExpired(t.Context(), at(time.Hour)); err != nil || !res.Reverted {
				t.Errorf("RevertIfExpired at the first's hour = %+v, %v; want the change reverted", res, err)
			}
		})
	}
}

func TestDisarmTakesBackOnlyTheLastArmedDocument(t *testing.T) {
	next := bundle.RecordID([]byte("the second change"))
	type arm struct {
		hash   string
		within time.Duration
	}
	for _, c := range []struct {
		name   string
		arms   []arm
		disarm string
		left   int
	}{
		{"the only change, and the timer's run after it", []arm{{unconfirmedHash, time.Minute}}, unconfirmedHash, -1},
		{"a window of 0 armed over the owner's hour", []arm{{unconfirmedHash, time.Hour}, {next, 0}}, next, 0},
		{"a document that is not the last armed", []arm{{unconfirmedHash, time.Minute}, {next, time.Minute}}, unconfirmedHash, 1},
		{"no change waits", nil, unconfirmedHash, -1},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t, systemd(t))
			prev := confirmedHash
			recs := make([]Record, len(c.arms))
			for i, a := range c.arms {
				var err error
				recs[i], err = r.guard.Arm(t.Context(), b0, a.within, prev, a.hash)
				must(t, err)
				prev = a.hash
			}
			held, err := r.guard.Disarm(t.Context(), c.disarm)
			got, stillHeld, rerr := r.guard.Read(t.Context())
			var want Record
			if c.left >= 0 {
				want = recs[c.left]
			}
			if err != nil || rerr != nil || held != (c.left >= 0) || stillHeld != held || !reflect.DeepEqual(got, want) {
				t.Fatalf("Disarm = %v, %v; record %+v (held %v, %v); want %+v", held, err, got, stillHeld, rerr, want)
			}
			if held && !strings.Contains(r.fake.Log(), "--unit=tlmaccess-revert-"+got.ID) {
				t.Errorf("no timer was armed for the record that is left, %s:\n%s", got.ID, r.fake.Log())
			}
			if res, err := r.guard.RevertIfExpired(t.Context(), at(time.Hour)); err != nil || res.Reverted != held {
				t.Errorf("the timer's run = %+v, %v; want a revert only of a change that is left", res, err)
			}
		})
	}
}

// recordLimits is sized by hand for maxUnconfirmed hashes, and a record that Arm writes but Read refuses would leave the
// deadline of the change that waits unenforced.
func TestARecordAtTheUnconfirmedCapReadsBack(t *testing.T) {
	r := newRig(t, systemd(t))
	prev := confirmedHash
	for i := range maxUnconfirmed {
		next := bundle.RecordID(fmt.Appendf(nil, "change %d", i))
		_, err := r.guard.Arm(t.Context(), at(time.Duration(i)*time.Second), time.Hour, prev, next)
		must(t, err)
		prev = next
	}
	must(t, r.guard.MarkReverting(t.Context()))
	got, held, err := r.guard.Read(t.Context())
	if err != nil || !held || len(got.Unconfirmed) != maxUnconfirmed || !got.Due || got.Window != int64(maxWindow/time.Second) {
		t.Errorf("Read = %d hashes, held %v, %v; want the record Arm wrote, with all %d", len(got.Unconfirmed), held, err, maxUnconfirmed)
	}
}

// A window of 0 arms nothing: the record is expired at once, and the run that made it confirms or reverts it.
func TestArmArmsTheTimerOrTheWatchdogThatThePlatformHas(t *testing.T) {
	for _, c := range []struct {
		name   string
		plat   func(*testing.T) platform.Platform
		within time.Duration
		want   []string
	}{
		{"systemd", systemd, time.Minute, []string{`combined "systemd-run" "--quiet" "--collect" "--on-active=61s" "-p" "AccuracySec=1s" "--unit=tlmaccess-revert-%s" "systemctl" "start" "tlmaccess-apply.service"`}},
		{"a host without systemd", func(t *testing.T) platform.Platform { return platformOf(t, freebsd.OS()) }, time.Minute,
			[]string{`start "tlmaccess-apply" "watchdog" "-id" "%s"`, "  setsid", "proc release"}},
		{"systemd, with no window", systemd, 0, nil},
		{"a host without systemd, with no window", func(t *testing.T) platform.Platform { return platformOf(t, freebsd.OS()) }, 0, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t, c.plat(t))
			rec, err := r.guard.Arm(t.Context(), b0, c.within, confirmedHash, unconfirmedHash)
			must(t, err)
			for _, want := range c.want {
				if want = strings.Replace(want, "%s", rec.ID, 1); !strings.Contains(r.fake.Log(), want) {
					t.Errorf("the log lacks %q:\n%s", want, r.fake.Log())
				}
			}
			if c.want == nil && (strings.Contains(r.fake.Log(), "systemd-run") || strings.Contains(r.fake.Log(), "watchdog")) || rec.Window != int64(c.within/time.Second) || (c.within == 0) != rec.Expired(b0) {
				t.Errorf("record %+v, ran %q; want a window of %v, and with no window no command and a record that is expired the moment it is armed", rec, r.fake.Log(), c.within)
			}
		})
	}
}

// A change that is not armed is not applied, so the record that Arm wrote for it must not stay to revert a change that
// never happened.
func TestAnArmThatCannotArmItsTimerLeavesNoRecord(t *testing.T) {
	r := newRig(t, systemd(t))
	r.broken = "timer"
	if _, err := r.guard.Arm(t.Context(), b0, time.Minute, confirmedHash, unconfirmedHash); err == nil {
		t.Fatal("Arm succeeded with no timer")
	}
	if r.held() {
		t.Error("a record is left for a change that was not armed")
	}
}

func TestNewRefusesWhatCannotRevert(t *testing.T) {
	r := newRig(t, systemd(t))
	for name, c := range map[string]struct {
		dir  string
		pub  *generation.Publisher
		want bool
	}{"a directory that is not clean": {r.stateDir + "/../x", r.pub, false}, "no publisher": {r.stateDir, nil, false}, "a good guard": {r.stateDir, r.pub, true}} {
		if _, err := New(c.dir, r.fake, systemd(t), c.pub, r.state, r.facts); (err == nil) != c.want || (err != nil && !errors.Is(err, ErrBadGuard)) {
			t.Errorf("%s: New = %v; want success %v", name, err, c.want)
		}
	}
}
