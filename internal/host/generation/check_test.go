package generation

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/host/krl"
	"github.com/tilism-labs/tilism-access/internal/host/lockout/lockouttest"
	"github.com/tilism-labs/tilism-access/internal/host/regfile"
	"github.com/tilism-labs/tilism-access/internal/host/render"
	"github.com/tilism-labs/tilism-access/internal/host/runner"
	"github.com/tilism-labs/tilism-access/internal/host/runner/runnertest"
	"github.com/tilism-labs/tilism-access/internal/host/sshdconf"
	tlnames "github.com/tilism-labs/tilism-access/internal/names"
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

func krlList() krl.List {
	return krl.List{Version: 7, KeyHashes: []krl.KeyHash{krl.HashOf(pub(1))}, CAs: []krl.CA{{Key: pub(2), Serials: []krl.Range{{Lo: 5, Hi: 5}}, IDs: []string{"ok"}}}}
}

func krlOutput() render.Output {
	return render.Output{
		Files:     map[string]render.File{render.DropInFile: {Data: []byte("AuthorizedKeysFile " + live + "/keys/%u\nRevokedKeys " + live + "/revoked.krl\n"), Mode: render.FileMode}},
		KRL:       krlList(),
		KRLChecks: []render.KRLCheck{{Key: pub(1), Revoked: true}, {Key: pub(3)}},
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
	return stub{revoked: [][]byte{line(1)}, listing: "# KRL version 0\n# Generated at 19700101T000000\n\n"}
}

type mangled struct {
	*runnertest.Fake
	mangle func([]byte) []byte
}

func (m mangled) WriteFile(path string, data []byte, mode os.FileMode) error {
	if filepath.Base(path) == render.KRLFile {
		data = m.mangle(data)
	}
	return m.Fake.WriteFile(path, data, mode)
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

func TestACheckWritesTheListReadsItBackAndAsksSSHKeygenAndSshd(t *testing.T) {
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
	other := krlList()
	other.CAs[0].IDs = nil
	otherBytes, err := krl.Marshal(other)
	must(t, err)
	is := func(name string, args ...string) func(runner.Cmd) bool {
		return func(c runner.Cmd) bool { return c.Name == name && slices.Equal(c.Args[:len(args)], args) }
	}
	failing := func(match func(runner.Cmd) bool, out string) func(runner.Cmd, []byte, error) ([]byte, error) {
		return func(c runner.Cmd, o []byte, e error) ([]byte, error) {
			if match(c) {
				return []byte(out), runnertest.Exit{Code: 255}
			}
			return o, e
		}
	}
	answering := func(from, to string, code int) func(runner.Cmd, []byte, error) ([]byte, error) {
		return func(c runner.Cmd, o []byte, e error) ([]byte, error) {
			if is("ssh-keygen", "-Q", "-f")(c) {
				return bytes.ReplaceAll(o, []byte(from), []byte(to)), runnertest.Exit{Code: code}
			}
			return o, e
		}
	}
	carried := krl.KeyHash(sha256.Sum256([]byte("a carried key")))
	for _, tc := range []struct {
		name   string
		list   func(*krl.List)
		mangle func([]byte) []byte
		worsen func(runner.Cmd, []byte, error) ([]byte, error)
		want   error
	}{
		{"a list that the writer refuses", func(l *krl.List) { l.CAs[0].Serials = []krl.Range{{Lo: 0, Hi: 0}} }, nil, nil, ErrKRL},
		{"a list on disk that does not read as one", nil, func(b []byte) []byte { return b[:len(b)-1] }, nil, ErrKRL},
		{"a list on disk that revokes less than the render", nil, func([]byte) []byte { return otherBytes }, nil, ErrKRL},
		{"a list that ssh-keygen cannot load", nil, nil, failing(is("ssh-keygen", "-Q", "-l"), "Invalid KRL file"), ErrKRL},
		{"a revoked key that the list does not revoke", nil, nil, answering("REVOKED", "ok", 0), ErrKRL},
		{"a key carried by its fingerprint that the listing does not show", func(l *krl.List) { l.KeyHashes = append(l.KeyHashes, carried) }, nil, nil, ErrKRL},
		{"the control key that the list revokes", nil, nil, answering(": ok", ": REVOKED", 1), ErrKRL},
		{"a drop-in that sshd -t refuses", nil, nil, failing(is("sshd", "-t"), "Bad configuration option"), ErrSshdConfig},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newStore(t)
			w := working()
			w.worsen = tc.worsen
			out := krlOutput()
			if tc.list != nil {
				tc.list(&out.KRL)
				out.KRLListed = slices.DeleteFunc(slices.Clone(out.KRL.KeyHashes), func(h krl.KeyHash) bool { return h != carried })
			}
			var run Runner = w.fake()
			if tc.mangle != nil {
				run = mangled{Fake: w.fake(), mangle: tc.mangle}
			}
			err := install(t, s, run, out, debianHost(t))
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

func requireSSHKeygen(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		if os.Getenv("TILISM_BUILD_IMAGE") == "1" {
			t.Fatal("ssh-keygen is not in the build image")
		}
		t.Skip("no ssh-keygen")
	}
}

func realChecker(t *testing.T, out render.Output) (*checker, string) {
	t.Helper()
	requireSSHKeygen(t)
	s := newStore(t)
	dir := filepath.Join(s.dir, "staged")
	must(t, os.Mkdir(dir, 0o755)) //nolint:gosec // G301: the fixture must be traversable
	return &checker{run: runner.New(), store: s, out: out, live: live}, dir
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

func fido(t *testing.T, k ssh.PublicKey, app string) ssh.PublicKey {
	t.Helper()
	var plain struct {
		Name  string
		Point []byte
	}
	must(t, ssh.Unmarshal(k.Marshal(), &plain))
	key, err := ssh.ParsePublicKey(ssh.Marshal(struct {
		Name        string
		Point       []byte
		Application string
	}{ssh.KeyAlgoSKED25519, plain.Point, app}))
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func TestTheRealSSHKeygenChecksTheLargestListOfV02sRooms(t *testing.T) {
	const (
		revokedKeys          = 2_400 + 2_400 + 600
		documentForms        = bundle.MaxDocumentKeys
		narrowingSerials     = 2_400
		delegations          = 64
		serialsPerDelegation = 600
	)
	out := krlOutput()
	out.KRL, out.KRLChecks = krl.List{Version: 7}, nil
	for i := range revokedKeys {
		key := pubFromSeed(i)
		for _, k := range []ssh.PublicKey{key, fido(t, key, "ssh:")} {
			out.KRL.KeyHashes = append(out.KRL.KeyHashes, krl.HashOf(k))
			out.KRLChecks = append(out.KRLChecks, render.KRLCheck{Key: k, Revoked: true})
		}
	}
	for i := range documentForms {
		key := pubFromSeed(revokedKeys + delegations + i)
		out.KRL.KeyHashes = append(out.KRL.KeyHashes, krl.HashOf(key))
		out.KRLChecks = append(out.KRLChecks, render.KRLCheck{Key: key, Revoked: true})
	}
	out.KRLChecks = append(out.KRLChecks, render.KRLCheck{Key: pub(3)})
	var counter uint64
	serials := func(n int) []krl.Range {
		rs := make([]krl.Range, n)
		for i := range rs {
			counter++
			h := sha256.Sum256(binary.BigEndian.AppendUint64(nil, counter))
			s := 1 + binary.BigEndian.Uint64(h[:])%math.MaxUint64
			rs[i] = krl.Range{Lo: s, Hi: s}
		}
		return rs
	}
	out.KRL.CAs = append(out.KRL.CAs, krl.CA{Key: pub(4), Serials: serials(narrowingSerials)})
	for d := range delegations {
		out.KRL.CAs = append(out.KRL.CAs, krl.CA{Key: pubFromSeed(revokedKeys + d), Serials: serials(serialsPerDelegation)})
	}
	out.KRL = out.KRL.Canonical()
	things := len(out.KRL.KeyHashes)
	for _, ca := range out.KRL.CAs {
		things += len(ca.Serials)
	}
	if things != bundle.MaxRevoked {
		t.Fatalf("the list holds %d things, want bundle.MaxRevoked's %d", things, bundle.MaxRevoked)
	}
	c, dir := realChecker(t, out)
	start := time.Now()
	must(t, c.checkKRL(t.Context(), dir))
	t.Logf("the KRL steps of a check wrote, loaded and asked a list of %d things, with %d keys to probe, in %v", things, len(out.KRLChecks), time.Since(start))
	if got := names(t, dir); !slices.Equal(got, []string{render.KRLFile}) {
		t.Errorf("the staged directory holds %v: a check must leave no file of its own", got)
	}
}

func TestTheRealSSHKeygenRefusesToLoadAListThatTheGoReaderWouldTake(t *testing.T) {
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecCA, err := ssh.NewPublicKey(&ecKey.PublicKey)
	must(t, err)
	ecPoint, err := ecKey.PublicKey.Bytes()
	must(t, err)
	smallX, err := hex.DecodeString("04" + strings.Repeat("0", 63) + "5" + "459243b9aa581806fe913bce99817ade11ca503c64d9a3c533415c083248fbcc")
	must(t, err)
	app := func(s string) []byte { return ssh.Marshal(struct{ S string }{s}) }
	for _, row := range []struct {
		name     string
		ca       ssh.PublicKey
		good, to []byte
	}{
		{"an ECDSA CA whose point has a small x", ecCA, ecPoint, smallX},
		{"a FIDO CA whose application holds a NUL", fido(t, pub(4), "ssh:ab"), app("ssh:ab"), app("ssh:\x00b")},
	} {
		t.Run(row.name, func(t *testing.T) {
			data, err := krl.Marshal(krl.List{CAs: []krl.CA{{Key: row.ca, Serials: []krl.Range{{Lo: 5, Hi: 5}}}}})
			must(t, err)
			if bytes.Count(data, row.good) != 1 {
				t.Fatalf("the list holds the CA's bytes %d times, want 1", bytes.Count(data, row.good))
			}
			data = bytes.Replace(data, row.good, row.to, 1)
			if _, err := krl.Parse(data); !errors.Is(err, tlnames.ErrKey) {
				t.Fatalf("krl.Parse = %v, want a refusal by names.KeyType alone", err)
			}
			c, dir := realChecker(t, render.Output{})
			list := filepath.Join(dir, render.KRLFile)
			must(t, os.WriteFile(list, data, 0o600))
			if err := c.loadKRL(t.Context(), list); !errors.Is(err, ErrKRL) {
				t.Errorf("loadKRL = %v, want ErrKRL", err)
			}
		})
	}
}

func TestTheRealSSHKeygenProbeCatchesAKeyThatOpenSSHHashesAnotherWay(t *testing.T) {
	key := fido(t, pub(1), "ssh:\x00")
	out := krlOutput()
	out.KRL = krl.List{Version: 7, KeyHashes: []krl.KeyHash{krl.HashOf(key)}}
	out.KRLChecks = []render.KRLCheck{{Key: key, Revoked: true}, {Key: pub(3)}}
	c, dir := realChecker(t, out)
	if err := c.checkKRL(t.Context(), dir); !errors.Is(err, ErrKRL) || !strings.Contains(fmt.Sprint(err), "must say REVOKED") {
		t.Errorf("checkKRL = %v, want ErrKRL for a revoked key that the list says is not revoked", err)
	}
}

func TestTheRealSSHKeygenPassesTheFloorCheckAndLeavesNothing(t *testing.T) {
	requireSSHKeygen(t)
	floor := filepath.Join(newStore(t).dir, "floor")
	must(t, os.Mkdir(floor, 0o755)) //nolint:gosec // G301: the fixture must be traversable
	must(t, RequireKRLListing(context.Background(), runner.New(), floor))
	if got := names(t, floor); len(got) != 0 {
		t.Errorf("the floor check left %v", got)
	}
}
