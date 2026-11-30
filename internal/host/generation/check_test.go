package generation

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/host/lockout/lockouttest"
	"github.com/tilism-labs/tilism-access/internal/host/regfile"
	"github.com/tilism-labs/tilism-access/internal/host/render"
	"github.com/tilism-labs/tilism-access/internal/host/runner"
	"github.com/tilism-labs/tilism-access/internal/host/runner/runnertest"
	"github.com/tilism-labs/tilism-access/internal/host/sshdconf"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
)

func pub(n byte) ssh.PublicKey {
	s, err := ssh.NewSignerFromKey(ed25519.NewKeyFromSeed(bytes.Repeat([]byte{n}, ed25519.SeedSize)))
	if err != nil {
		panic(err)
	}
	return s.PublicKey()
}

func line(n byte) []byte { return ssh.MarshalAuthorizedKey(pub(n)) }

const (
	live         = "/var/lib/tlmaccess/current"
	sshdConfig   = "/etc/ssh/sshd_config"
	dropIn       = "/etc/ssh/sshd_config.d/10-tlmaccess.conf"
	debianConfig = "Port 22\nInclude /etc/ssh/sshd_config.d/*.conf\nUsePAM yes\n"
)

func hostFiles(t *testing.T, files map[string]string, setup func(root string)) fs.FS {
	t.Helper()
	root := t.TempDir()
	for p, text := range files {
		must(t, os.MkdirAll(filepath.Join(root, filepath.Dir(p)), 0o755))  //nolint:gosec // G301: a test fixture
		must(t, os.WriteFile(filepath.Join(root, p), []byte(text), 0o644)) //nolint:gosec // G306: a test fixture
	}
	if setup != nil {
		setup(root)
	}
	return regfile.FS(root)
}

func debianHost(t *testing.T) fs.FS {
	t.Helper()
	return hostFiles(t, map[string]string{sshdConfig: debianConfig, "/etc/ssh/sshd_config.d/20-other.conf": "X11Forwarding no\n"}, func(root string) {
		must(t, os.Symlink(filepath.Join(root, "var/lib/tlmaccess/current/10-tlmaccess.conf"), filepath.Join(root, dropIn)))
	})
}

func krlOutput() render.Output {
	return render.Output{
		Files: map[string]render.File{render.DropInFile: {Data: []byte("AuthorizedKeysFile " + live + "/keys/%u\nRevokedKeys " + live + "/revoked.krl\n"), Mode: render.FileMode}},
		KRL: render.KRL{
			Version: 7,
			Passes:  []render.KRLPass{{Spec: line(1)}, {CA: line(2), Spec: []byte("serial: 5\nid: ok\n")}},
			Checks:  []render.KRLCheck{{Key: line(1), Revoked: true}, {Key: line(3)}},
			Listed:  []render.KRLListed{{CA: ssh.FingerprintSHA256(pub(2)), Line: "id: ok"}},
		},
	}
}

type stub struct {
	revoked [][]byte
	listing string
	worsen  func(c runner.Cmd, out []byte, err error) ([]byte, error)
}

func (s stub) answer(c runner.Cmd) ([]byte, error) {
	var out []byte
	var err error
	switch {
	case c.Name == "ssh-keygen" && c.Args[0] == "-k":
		if werr := os.WriteFile(c.Args[slices.Index(c.Args, "-f")+1], []byte("krl\n"), 0o600); werr != nil {
			return nil, werr
		}
	case c.Name == "ssh-keygen" && c.Args[1] == "-l":
		out = []byte(s.listing)
	case c.Name == "ssh-keygen":
		for _, p := range c.Args[3:] {
			key, rerr := os.ReadFile(p) //nolint:gosec // G304: a key file that the check under test wrote
			if rerr != nil {
				return nil, rerr
			}
			verdict := "ok"
			if slices.ContainsFunc(s.revoked, func(r []byte) bool { return bytes.Equal(r, key) }) {
				verdict, err = "REVOKED", runnertest.Exit{Code: 1}
			}
			out = append(out, p+" ("+p+"): "+verdict+"\n"...)
		}
	default:
		if answer, ok, aerr := lockouttest.Answer(c); ok {
			out, err = answer, aerr
		}
	}
	if s.worsen != nil {
		return s.worsen(c, out, err)
	}
	return out, err
}

func (s stub) fake() *runnertest.Fake { return &runnertest.Fake{Script: s.answer} }

func working() stub {
	return stub{revoked: [][]byte{line(1)}, listing: "# KRL version 7\n\n# CA key ssh-ed25519 " + ssh.FingerprintSHA256(pub(2)) + "\nserial: 5\nid: ok\n"}
}

func install(t *testing.T, s *Store, f Runner, out render.Output, host fs.FS) error {
	t.Helper()
	files := Files{}
	for p, file := range out.Files {
		files[p] = File{Data: file.Data, Mode: file.Mode}
	}
	c := &checker{run: f, store: s, out: out, live: live, sshd: sshdconf.Reader{FS: host, Main: sshdConfig, DropIn: dropIn}}
	return s.Install("b", Rendered{}, bundle.Revoked{}.Things(), files, func(dir string) error { return c.check(context.Background(), dir) })
}

func TestACheckBuildsTheListWithEachPassAndAsksSshdKeygenAndSshd(t *testing.T) {
	s := newStore(t)
	f := working().fake()
	f.Subst = [][2]string{{s.dir, "$STORE"}}
	f.Rewrite = []runnertest.Rewrite{{Re: regexp.MustCompile(`\.check-[0-9a-f]{16}`), To: ".check-RANDOM"}}
	must(t, install(t, s, f, krlOutput(), debianHost(t)))
	runnertest.Golden(t, "check", f.Log())
	if got := names(t, filepath.Join(s.dir, genDir, "b")); !slices.Equal(got, []string{"10-tlmaccess.conf", "manifest.json", render.RevokedFile, "revoked.krl"}) {
		t.Errorf("the generation holds %v: a check must leave no file of its own", got)
	}
	if fi, err := os.Stat(filepath.Join(s.dir, genDir, "b", render.KRLFile)); err != nil || fi.Mode().Perm() != render.FileMode {
		t.Errorf("the KRL is %v, %v; want mode %v", fi, err, render.FileMode)
	}
}

func TestAGenerationThatFailsACheckIsNeverNamed(t *testing.T) {
	failing := func(match func(runner.Cmd) bool, out string, code int) func(runner.Cmd, []byte, error) ([]byte, error) {
		return func(c runner.Cmd, o []byte, e error) ([]byte, error) {
			if match(c) {
				return []byte(out), runnertest.Exit{Code: code}
			}
			return o, e
		}
	}
	is := func(name string, args ...string) func(runner.Cmd) bool {
		return func(c runner.Cmd) bool { return c.Name == name && slices.Equal(c.Args[:len(args)], args) }
	}
	for _, tc := range []struct {
		name   string
		worsen func(runner.Cmd, []byte, error) ([]byte, error)
		want   error
	}{
		{"the first pass does not build", failing(is("ssh-keygen", "-k", "-f"), "no spec", 255), ErrKRL},
		{"the pass of a CA does not build", failing(is("ssh-keygen", "-k", "-u"), "no CA", 255), ErrKRL},
		{"a list that cannot be read", failing(is("ssh-keygen", "-Q", "-f"), "Invalid KRL file", 255), ErrKRL},
		{"a revoked key that the list does not revoke", func(c runner.Cmd, o []byte, e error) ([]byte, error) {
			if is("ssh-keygen", "-Q", "-f")(c) {
				return bytes.ReplaceAll(o, []byte("REVOKED"), []byte("ok")), nil
			}
			return o, e
		}, ErrKRL},
		{"the control key that the list revokes", func(c runner.Cmd, o []byte, e error) ([]byte, error) {
			if is("ssh-keygen", "-Q", "-f")(c) {
				return bytes.ReplaceAll(o, []byte(": ok"), []byte(": REVOKED")), runnertest.Exit{Code: 1}
			}
			return o, e
		}, ErrKRL},
		{"an ID that the listing lacks", func(c runner.Cmd, o []byte, e error) ([]byte, error) {
			if is("ssh-keygen", "-Q", "-l")(c) {
				return []byte("# CA key ssh-ed25519 " + ssh.FingerprintSHA256(pub(3)) + "\nid: ok\n\n# CA key ssh-ed25519 " + ssh.FingerprintSHA256(pub(2)) + "\nserial: 5\n"), nil
			}
			return o, e
		}, ErrKRL},
		{"a drop-in that sshd -t refuses", failing(is("sshd", "-t"), "Bad configuration option", 255), ErrSshdConfig},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newStore(t)
			w := working()
			w.worsen = tc.worsen
			err := install(t, s, w.fake(), krlOutput(), debianHost(t))
			if !errors.Is(err, tc.want) {
				t.Fatalf("Install = %v, want %v", err, tc.want)
			}
			if err := s.swap("b"); !errors.Is(err, ErrNoGeneration) {
				t.Errorf("swap of the failed generation = %v, want ErrNoGeneration", err)
			}
			staged, _ := filepath.Glob(filepath.Join(s.dir, genDir, "b.staging", checkPrefix+"*"))
			if len(staged) != 0 {
				t.Errorf("the failed check left %v", staged)
			}
		})
	}
}

func TestAnSshdRefusalKeepsTheLineAndTheReasonWhateverTheLengthOfThePath(t *testing.T) {
	out := []byte("/var/lib/tlmaccess/gen/g2.staging/" + checkPrefix + "0123456789abcdef line 12: Bad configuration option: Foo\n")
	err := sshdFailure(out, runnertest.Exit{Code: 255})
	if !errors.Is(err, ErrSshdConfig) || !strings.Contains(err.Error(), "line 12") || !strings.Contains(err.Error(), "Bad configuration option") {
		t.Errorf("sshdFailure = %v; want the line and the reason", err)
	}
}

func TestOnlyAnSshdThatExitedNonZeroRefusedTheConfiguration(t *testing.T) {
	for _, c := range []struct {
		name    string
		err     error
		refused bool
	}{
		{"an exit of 1", runnertest.Exit{Code: 1}, true},
		{"a process that a timeout killed", runnertest.Exit{Code: -1}, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			err := sshdFailure([]byte("sshd: no verdict\n"), c.err)
			if !errors.Is(err, ErrSshdConfig) || errors.Is(err, ErrSshdRefused) != c.refused {
				t.Errorf("sshdFailure = %v; want ErrSshdConfig, and ErrSshdRefused %v", err, c.refused)
			}
		})
	}
}

func TestTheListingReaderHoldsNoLineLongerThanItsBoundAndEndsTheSectionAtOne(t *testing.T) {
	want := render.KRLListed{CA: "SHA256:ca", Line: "id: a"}
	w := newListingReader([]render.KRLListed{want})
	for _, chunk := range []string{"# CA key ssh-ed25519 SHA256:ca\n", strings.Repeat("x", 3*maxListingLine), strings.Repeat("y", maxListingLine)} {
		_, err := w.Write([]byte(chunk))
		must(t, err)
	}
	if len(w.line) > maxListingLine {
		t.Errorf("the reader holds %d bytes of 1 line, want at most %d", len(w.line), maxListingLine)
	}
	_, err := w.Write([]byte("\nid: a\n"))
	must(t, err)
	if _, lacking := w.missing([]render.KRLListed{want}); !lacking {
		t.Error("an ID after a line past the bound was credited to the CA before it")
	}
}

func bigOutput() render.Output {
	out := krlOutput()
	var keys, ids bytes.Buffer
	out.KRL.Checks = nil
	for i := range 2*runner.MaxKRLQuery + 3 {
		key := ssh.MarshalAuthorizedKey(pubFromSeed(i))
		keys.Write(key)
		out.KRL.Checks = append(out.KRL.Checks, render.KRLCheck{Key: key, Revoked: true})
	}
	out.KRL.Checks = append(out.KRL.Checks, render.KRLCheck{Key: line(3)})
	out.KRL.Listed = nil
	for i := range 9_000 {
		id := fmt.Sprintf("%0128d", i)
		ids.WriteString("id: " + id + "\n")
		out.KRL.Listed = append(out.KRL.Listed, render.KRLListed{CA: ssh.FingerprintSHA256(pub(2)), Line: "id: " + id})
	}
	out.KRL.Passes = []render.KRLPass{{Spec: keys.Bytes()}, {CA: line(2), Spec: ids.Bytes()}}
	return out
}

func pubFromSeed(i int) ssh.PublicKey {
	seed := make([]byte, ed25519.SeedSize)
	copy(seed, fmt.Sprintf("seed-%d", i))
	s, err := ssh.NewSignerFromKey(ed25519.NewKeyFromSeed(seed))
	if err != nil {
		panic(err)
	}
	return s.PublicKey()
}

func TestTheRealSSHKeygenBuildsTheListAndAnswersTheChecks(t *testing.T) {
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		if os.Getenv("TILISM_BUILD_IMAGE") == "1" {
			t.Fatal("ssh-keygen is not in the build image")
		}
		t.Skip("no ssh-keygen")
	}
	s := newStore(t)
	out := bigOutput()
	c := &checker{run: runner.New(), store: s, out: out, live: live}
	dir := filepath.Join(s.dir, "staged")
	must(t, os.Mkdir(dir, 0o755)) //nolint:gosec // G301: the fixture must be traversable
	krl := filepath.Join(dir, render.KRLFile)
	ctx := context.Background()
	must(t, c.buildKRL(ctx, dir, krl))
	must(t, c.probes(ctx, dir, krl))
	if len(out.KRL.Listed)*(len("id: ")+128+1) <= 1<<20 {
		t.Fatal("the fixture's listing is not past what Combined keeps, so it would not show that the listing is streamed")
	}
	must(t, c.listing(ctx, krl))
	floor := filepath.Join(s.dir, "floor")
	must(t, os.Mkdir(floor, 0o755)) //nolint:gosec // G301: the fixture must be traversable
	must(t, RequireKRLListing(ctx, c.run, floor))
	if got := names(t, floor); len(got) != 0 {
		t.Errorf("the floor check left %v", got)
	}
	if got := names(t, dir); !slices.Equal(got, []string{render.KRLFile}) {
		t.Errorf("the staged directory holds %v", got)
	}
}
