package generation

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/tilism-labs/tilism-access/internal/host/lockout/lockouttest"
	"github.com/tilism-labs/tilism-access/internal/host/platform"
	"github.com/tilism-labs/tilism-access/internal/host/render"
	"github.com/tilism-labs/tilism-access/internal/host/runner"
	"github.com/tilism-labs/tilism-access/internal/host/runner/runnertest"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
)

const testTenant = "0b1f4c9e-7a3d-4e52-9c86-3d2a1f0e5b74"

func input(t *testing.T) render.Input {
	t.Helper()
	accounts, err := bundle.NewEntries(bundle.Entry[bundle.Account]{Name: "deploy", Value: bundle.Account{AdminPrincipals: bundle.NewList("adm@s2")}})
	must(t, err)
	g := bundle.Grants{
		Tenant: testTenant, Server: "s2", Version: 7, Expires: 2_000_000_000,
		AdminKeys: bundle.NewList(strings.TrimSpace(string(line(3))) + " k3"), AdminThreshold: 1, Accounts: accounts,
	}
	return render.Input{Grants: g, Now: time.Unix(1_800_000_000, 0), Zone: time.UTC, Live: "/var/lib/elsewhere/current"}
}

var errReload = errors.New("sshd is down")

type reloads struct{ calls, fail int }

func (r *reloads) reload(context.Context) error {
	r.calls++
	if r.calls <= r.fail {
		return errReload
	}
	return nil
}

func finish(t *testing.T, p *Publisher) {
	t.Helper()
	if danger, err := p.FinishReload(t.Context()); err != nil || danger != "" {
		t.Fatalf("FinishReload = %q, %v", danger, err)
	}
}

func newPublisher(t *testing.T, s *Store, w stub, r *reloads) *Publisher {
	t.Helper()
	p, err := NewPublisher(s, w.fake(), r.reload, debianHost(t), platform.Profile{SSHDConfig: sshdConfig, DropIn: dropIn})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestPublishChecksTheStagedFilesThenSwapsAndReloadsOnce(t *testing.T) {
	s := newStore(t)
	var staged string
	w := working()
	w.worsen = func(c runner.Cmd, out []byte, err error) ([]byte, error) {
		if c.Name == "sshd" && slices.Contains(c.Args, "-f") {
			cfg, rerr := os.ReadFile(c.Args[2])
			must(t, rerr)
			for l := range strings.SplitSeq(string(cfg), "\n") {
				if file, found := strings.CutPrefix(l, "Include "+s.dir); found {
					b, rerr := os.ReadFile(s.dir + file) //nolint:gosec // G304: as above
					must(t, rerr)
					staged = string(b)
				}
			}
		}
		return out, err
	}
	r := &reloads{}
	p := newPublisher(t, s, w, r)
	const doc = "sha256:0d0c"
	dangers, err := p.Publish(t.Context(), "g1", doc, input(t))
	if err != nil || len(dangers) != 0 {
		t.Fatalf("Publish = %v, %v", dangers, err)
	}
	if live, _ := s.Live(); live != "g1" {
		t.Errorf("live = %q", live)
	}
	if got, err := s.LiveDocument(); got != doc || err != nil {
		t.Errorf("LiveDocument = %q, %v; want the document that Publish was given", got, err)
	}
	if pending, err := s.ReloadPending(); pending || err != nil || r.calls != 1 {
		t.Errorf("reload pending %v (%v), reloads %d; want none pending and 1 reload", pending, err, r.calls)
	}
	dir := filepath.Join(s.dir, genDir, "g1.staging")
	if !strings.Contains(staged, dir+"/keys/%u") || strings.Contains(staged, liveLink+"/") {
		t.Errorf("sshd -t read a drop-in that names the live link and not the staged files:\n%s", staged)
	}
	shipped, err := os.ReadFile(filepath.Join(s.dir, genDir, "g1", render.DropInFile))
	if want := "AuthorizedKeysFile " + filepath.Join(s.dir, liveLink) + "/keys/%u"; err != nil || !strings.Contains(string(shipped), want) {
		t.Errorf("the drop-in that went live is %q, %v; want %q in it", shipped, err, want)
	}
	must(t, s.Integrity())
}

func TestTheLiveGenerationSaysWhetherItWasRenderedAtOrAfterTheExpiry(t *testing.T) {
	for _, tc := range []struct {
		name string
		now  int64
		want bool
	}{
		{"rendered before the expiry", 1_999_999_999, false},
		{"rendered at the expiry", 2_000_000_000, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newStore(t)
			p := newPublisher(t, s, working(), &reloads{})
			in := input(t)
			in.Now = time.Unix(tc.now, 0)
			if _, err := p.Publish(t.Context(), "g1", "sha256:0d0c", in); err != nil {
				t.Fatal(err)
			}
			if got, err := s.LiveRendered(); got != (Rendered{Document: "sha256:0d0c", Expired: tc.want}) || err != nil {
				t.Errorf("LiveRendered = %+v, %v; want the document and Expired %v", got, err, tc.want)
			}
		})
	}
}

func TestAManifestWithNoExpiredKeyReadsAsNotExpired(t *testing.T) {
	s := newStore(t)
	putLive(t, s, "g1")
	if got, err := s.LiveRendered(); got != (Rendered{}) || err != nil {
		t.Errorf("LiveRendered = %+v, %v; want the zero value and no error", got, err)
	}
}

func TestAMarkerLeftByACrashOrAFailedReloadIsFinishedByTheNextRun(t *testing.T) {
	for _, tc := range []struct {
		name  string
		crash string
		fail  int
	}{
		{"a crash after the marker, before the swap", "marked", 0},
		{"a crash after the swap, before the reload", "after-swap", 0},
		{"a reload that fails", "", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newStore(t)
			r := &reloads{}
			p := newPublisher(t, s, working(), r)
			if _, err := p.Publish(t.Context(), "g0", "", input(t)); err != nil {
				t.Fatal(err)
			}
			r.calls, r.fail = 0, tc.fail
			s.crash = crashAt(tc.crash, 1)
			if _, err := p.Publish(t.Context(), "g1", "", input(t)); err == nil {
				t.Fatal("the run was meant to fail")
			}
			if pending, _ := s.ReloadPending(); !pending {
				t.Fatal("no marker is left for the next run")
			}

			s = reopen(t, s.dir)
			again := &reloads{}
			finish(t, newPublisher(t, s, working(), again))
			if pending, _ := s.ReloadPending(); pending || again.calls != 1 {
				t.Errorf("after FinishReload: marker %v, %d reloads; want none and 1", pending, again.calls)
			}
		})
	}
}

func TestFinishReloadDoesNothingWithoutAMarker(t *testing.T) {
	r := &reloads{}
	p := newPublisher(t, newStore(t), working(), r)
	finish(t, p)
	if r.calls != 0 {
		t.Errorf("sshd was reloaded %d times with no marker", r.calls)
	}
}

func TestNewPublisherRefusesWhatItCannotCheckWith(t *testing.T) {
	s, f, reload, host := newStore(t), working().fake(), (&reloads{}).reload, debianHost(t)
	profile := platform.Profile{SSHDConfig: sshdConfig, DropIn: dropIn}
	storeAt := func(dir string) *Store {
		st, err := New(dir)
		must(t, err)
		return st
	}
	for _, tc := range []struct {
		name string
		got  func() (*Publisher, error)
	}{
		{"no store", func() (*Publisher, error) { return NewPublisher(nil, f, reload, host, profile) }},
		{"no runner", func() (*Publisher, error) { return NewPublisher(s, nil, reload, host, profile) }},
		{"no reload", func() (*Publisher, error) { return NewPublisher(s, f, nil, host, profile) }},
		{"no host files", func() (*Publisher, error) { return NewPublisher(s, f, reload, nil, profile) }},
		{"a profile with no drop-in path", func() (*Publisher, error) {
			return NewPublisher(s, f, reload, host, platform.Profile{SSHDConfig: sshdConfig})
		}},
		{"a store path that is 2 words", func() (*Publisher, error) { return NewPublisher(storeAt("/var/lib/a b"), f, reload, host, profile) }},
		{"a store path that is a glob", func() (*Publisher, error) { return NewPublisher(storeAt("/var/lib/a*"), f, reload, host, profile) }},
	} {
		if _, err := tc.got(); !errors.Is(err, ErrBadPublisher) {
			t.Errorf("%s: NewPublisher = %v, want ErrBadPublisher", tc.name, err)
		}
	}
}

func claimOwner(t *testing.T, s *Store, g string, field func(*entry) *uint32, real int) {
	t.Helper()
	p := filepath.Join(s.dir, genDir, g, manifestFile)
	raw, err := os.ReadFile(p) //nolint:gosec // G304: the manifest of the generation under test
	must(t, err)
	var m manifest
	must(t, json.Unmarshal(raw, &m))
	e := m.Dirs["keys"]
	if got := field(&e); int(*got) != real {
		t.Fatalf("the manifest records id %d for keys/, want the real %d", *got, real)
	}
	*field(&e)++
	m.Dirs["keys"] = e
	raw, err = json.Marshal(m)
	must(t, err)
	must(t, os.WriteFile(p, raw, 0o644)) //nolint:gosec // G306: a test fixture
}

var damage = []struct {
	name string
	do   func(t *testing.T, s *Store, g string)
}{
	{"a file with other contents", func(t *testing.T, s *Store, g string) {
		must(t, os.WriteFile(filepath.Join(s.dir, genDir, g, "keys", "deploy"), []byte("cert-authority evil\n"), 0o644)) //nolint:gosec // G306: a test fixture
	}},
	{"a file with another mode", func(t *testing.T, s *Store, g string) {
		must(t, os.Chmod(filepath.Join(s.dir, genDir, g, "keys", "deploy"), 0o600))
	}},
	{"a directory with another mode", func(t *testing.T, s *Store, g string) {
		must(t, os.Chmod(filepath.Join(s.dir, genDir, g, "keys"), 0o700)) //nolint:gosec // G302: a directory that the owner can enter
	}},
	{"a directory with another owner", func(t *testing.T, s *Store, g string) {
		claimOwner(t, s, g, func(e *entry) *uint32 { return &e.UID }, os.Getuid())
	}},
	{"a directory with another group", func(t *testing.T, s *Store, g string) {
		claimOwner(t, s, g, func(e *entry) *uint32 { return &e.GID }, os.Getgid())
	}},
	{"a file that is gone", func(t *testing.T, s *Store, g string) {
		must(t, os.Remove(filepath.Join(s.dir, genDir, g, render.KRLFile)))
	}},
	{"a keys file that the manifest does not name", func(t *testing.T, s *Store, g string) {
		must(t, os.WriteFile(filepath.Join(s.dir, genDir, g, "keys", "evil"), []byte("x\n"), 0o644)) //nolint:gosec // G306: a test fixture
	}},
	{"a link in place of a file", func(t *testing.T, s *Store, g string) {
		p := filepath.Join(s.dir, genDir, g, "keys", "deploy")
		must(t, os.Remove(p))
		must(t, os.Symlink(filepath.Join(s.dir, genDir, g, render.DropInFile), p))
	}},
	{"a pipe in place of a file, which reading would wait on", func(t *testing.T, s *Store, g string) {
		p := filepath.Join(s.dir, genDir, g, "keys", "deploy")
		must(t, os.Remove(p))
		must(t, syscall.Mkfifo(p, 0o644))
	}},
	{"no manifest", func(t *testing.T, s *Store, g string) {
		must(t, os.Remove(filepath.Join(s.dir, genDir, g, manifestFile)))
	}},
	{"a pipe in place of the manifest, which reading would wait on", func(t *testing.T, s *Store, g string) {
		p := filepath.Join(s.dir, genDir, g, manifestFile)
		must(t, os.Remove(p))
		must(t, syscall.Mkfifo(p, 0o644))
	}},
	{"a link in place of the manifest, to a copy that is intact", func(t *testing.T, s *Store, g string) {
		p := filepath.Join(s.dir, genDir, g, manifestFile)
		copied, err := os.ReadFile(p) //nolint:gosec // G304: the manifest that Install just wrote
		must(t, err)
		must(t, os.WriteFile(filepath.Join(s.dir, "manifest-copy"), copied, 0o644)) //nolint:gosec // G306: a test fixture
		must(t, os.Remove(p))
		must(t, os.Symlink(filepath.Join("..", "..", "manifest-copy"), p))
	}},
	{"a live link moved to another generation that is intact", func(t *testing.T, s *Store, _ string) {
		must(t, s.Install("old", Rendered{}, bundle.Revoked{}.Things(), content("old"), noCheck))
		relink(t, s, liveLink, "gen/old")
	}},
	{"no record of the last swap", func(t *testing.T, s *Store, _ string) {
		must(t, os.Remove(filepath.Join(s.dir, genDir, publishedFile)))
	}},
	{"a pipe in place of the record of the last swap, which reading would wait on", func(t *testing.T, s *Store, _ string) {
		p := filepath.Join(s.dir, genDir, publishedFile)
		must(t, os.Remove(p))
		must(t, syscall.Mkfifo(p, 0o644))
	}},
	{"a live link that is gone", func(t *testing.T, s *Store, _ string) { must(t, os.Remove(filepath.Join(s.dir, liveLink))) }},
	{"a live link to nothing", func(t *testing.T, s *Store, _ string) { relink(t, s, liveLink, "gen/gone") }},
}

func TestIntegrityFindsEachWayTheLiveGenerationCanDiffer(t *testing.T) {
	for _, tc := range damage {
		t.Run(tc.name, func(t *testing.T) {
			s := newStore(t)
			if _, err := newPublisher(t, s, working(), &reloads{}).Publish(t.Context(), "g1", "", input(t)); err != nil {
				t.Fatal(err)
			}
			must(t, s.Integrity())
			tc.do(t, s, "g1")
			got := make(chan error, 1)
			go func() { got <- s.Integrity() }()
			select {
			case err := <-got:
				if !errors.Is(err, ErrDamaged) {
					t.Errorf("Integrity = %v, want ErrDamaged", err)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("Integrity is waiting on a file that is not a regular one")
			}
		})
	}
}

func TestHealRendersTheAppliedDocumentAgainOnlyWhenTheLiveGenerationIsDamaged(t *testing.T) {
	const fresh, unlinked = -2, -3
	for _, tc := range []struct {
		name        string
		damage      int
		applied     bool
		aerr        error
		wantLive    string
		wantCall    int
		wantProblem bool
	}{
		{"an intact generation", -1, true, nil, "g1", 0, false},
		{"a damaged generation", 0, true, nil, "h1", 1, true},
		{"a damaged host that has applied nothing", 0, false, nil, "g1", 1, true},
		{"a damaged generation whose state cannot be read", 0, true, errors.New("state unreadable"), "g1", 1, true},
		{"a host with no generation that has applied nothing", fresh, false, nil, "", 1, false},
		{"a host with no generation that has applied nothing and a drop-in link", unlinked, false, nil, "", 1, true},
		{"a host with no generation that has applied a document", fresh, true, nil, "h1", 1, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newStore(t)
			r := &reloads{}
			p := newPublisher(t, s, working(), r)
			link := filepath.Join(t.TempDir(), "10-tlmaccess.conf")
			if tc.damage == unlinked {
				must(t, os.Symlink(filepath.Join(s.dir, liveLink, render.DropInFile), link))
				var err error
				p, err = NewPublisher(s, working().fake(), r.reload, rootFS(false), platform.Profile{SSHDConfig: sshdConfig, DropIn: link})
				must(t, err)
			}
			if tc.damage >= -1 {
				if _, err := p.Publish(t.Context(), "g1", "", input(t)); err != nil {
					t.Fatal(err)
				}
			}
			if tc.damage >= 0 {
				damage[tc.damage].do(t, s, "g1")
			}
			calls := 0
			problem, err := p.Heal(t.Context(), "h1", func() (string, render.Input, bool, error) {
				calls++
				return "", input(t), tc.applied, tc.aerr
			})
			if !errors.Is(err, tc.aerr) || calls != tc.wantCall || (problem != "") != tc.wantProblem {
				t.Errorf("Heal = %q, %v after %d reads; want a problem %v, error %v, %d reads", problem, err, calls, tc.wantProblem, tc.aerr, tc.wantCall)
			}
			if live, _ := s.Live(); live != tc.wantLive {
				t.Errorf("live = %q, want %q", live, tc.wantLive)
			}
			if _, err := os.Lstat(link); tc.damage == unlinked && (err == nil || r.calls != 1) {
				t.Errorf("the drop-in link to no generation is there: %v, after %d reloads; want it removed and 1 reload", err == nil, r.calls)
			}
			if tc.wantLive == "h1" {
				must(t, s.Integrity())
				if got, err := os.ReadFile(filepath.Join(s.dir, genDir, "h1", "keys", "deploy")); err != nil || strings.Contains(string(got), "evil") {
					t.Errorf("the new generation's keys file is %q, %v: it was not rendered from the document", got, err)
				}
			}
		})
	}
}

func TestAnUnreadableSshdConfigSkipsSshdTOnlyForTheDropInThatIsAlreadyLive(t *testing.T) {
	const unreadable, notIncluded = "Include \"/etc/ssh/extra dir/*.conf\"\n", "Port 22\n"
	narrowing := func(in *render.Input) { in.SyncDropped = true }
	for _, tc := range []struct {
		name       string
		config     string
		liveG1     bool
		change     func(*render.Input)
		liveRefuse bool
		wantLive   string
		wantErr    error
	}{
		{"a narrowing that leaves the drop-in as it is", unreadable, true, narrowing, false, "g2", nil},
		{"a narrowing on a live config that sshd -t refuses", unreadable, true, narrowing, true, "g2", nil},
		{"a drop-in that is not the live one", unreadable, true, func(in *render.Input) { in.Static = []string{"/srv/keys/%u"} }, false, "g1", ErrSshdConfig},
		{"a host with no generation live", unreadable, false, func(*render.Input) {}, false, "", ErrSshdConfig},
		{"a main config that never includes the drop-in", notIncluded, true, narrowing, false, "g1", ErrSshdConfig},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newStore(t)
			if tc.liveG1 {
				if _, err := newPublisher(t, s, working(), &reloads{}).Publish(t.Context(), "g1", "", input(t)); err != nil {
					t.Fatal(err)
				}
			}
			w, r := working(), &reloads{}
			w.worsen = func(c runner.Cmd, out []byte, err error) ([]byte, error) {
				if tc.liveRefuse && c.Name == "sshd" && slices.Equal(c.Args, []string{"-t"}) {
					return []byte("/etc/ssh/sshd_config line 3: Bad configuration option"), runnertest.Exit{Code: 255}
				}
				return out, err
			}
			p, err := NewPublisher(s, w.fake(), r.reload, hostFiles(t, map[string]string{sshdConfig: tc.config}, nil), platform.Profile{SSHDConfig: sshdConfig, DropIn: dropIn})
			must(t, err)
			in := input(t)
			tc.change(&in)
			dangers, err := p.Publish(t.Context(), "g2", "", in)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("Publish = %v, want %v", err, tc.wantErr)
			}
			if live, _ := s.Live(); live != tc.wantLive {
				t.Errorf("live = %q, want %q", live, tc.wantLive)
			}
			has := func(notice string) bool {
				return slices.ContainsFunc(dangers, func(d string) bool { return strings.Contains(d, notice) })
			}
			landed := tc.wantErr == nil
			if has("sshd -t was skipped") != landed {
				t.Errorf("dangers = %q, want a skip notice only when the publish landed", dangers)
			}
			if !landed {
				return
			}
			must(t, s.Integrity())
			pending, _ := s.ReloadPending()
			if has("sshd was not reloaded") != tc.liveRefuse || pending != tc.liveRefuse || (r.calls == 0) != tc.liveRefuse {
				t.Errorf("a live config that sshd -t refuses: %v; danger %v, marker kept %v, %d reloads (dangers %q)", tc.liveRefuse, has("sshd was not reloaded"), pending, r.calls, dangers)
			}
		})
	}
}

func TestPublishWideningNeverTakesTheSkipOfAConfigThatCannotBeRead(t *testing.T) {
	s := newStore(t)
	if _, err := newPublisher(t, s, working(), &reloads{}).Publish(t.Context(), "g1", "", input(t)); err != nil {
		t.Fatal(err)
	}
	unreadable := hostFiles(t, map[string]string{sshdConfig: "Include \"/etc/ssh/a b/*.conf\"\n"}, nil)
	p, err := NewPublisher(s, working().fake(), (&reloads{}).reload, unreadable, platform.Profile{SSHDConfig: sshdConfig, DropIn: dropIn})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.PublishWidening(t.Context(), "g2", "", input(t)); !errors.Is(err, ErrSshdConfig) {
		t.Fatalf("PublishWidening = %v, want %v", err, ErrSshdConfig)
	}
	_, err = os.Lstat(filepath.Join(s.dir, genDir, "g2"))
	if live, _ := s.Live(); live != "g1" || !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("after the refusal, live = %q and the stat of g2 = %v; want g1 live and no g2", live, err)
	}
}

func TestPublishLandsAGenerationWhoseRevokedKeysAnotherLineWinsAndSaysSo(t *testing.T) {
	w := working()
	w.worsen = func(c runner.Cmd, out []byte, err error) ([]byte, error) {
		answer, ok, aerr := lockouttest.Answer(c)
		if !ok {
			return out, err
		}
		return append([]byte("revokedkeys /etc/ssh/revoked.krl\n"), answer...), aerr
	}
	dangers, err := newPublisher(t, newStore(t), w, &reloads{}).Publish(t.Context(), "g1", "", input(t))
	if err != nil || !slices.ContainsFunc(dangers, func(d string) bool { return strings.Contains(d, "revocations are not in force for deploy") }) {
		t.Errorf("Publish = %q, %v; want it to land and say that revocations are not in force for deploy", dangers, err)
	}
}
