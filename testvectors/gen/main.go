// Command gen makes the shared test-vector corpus with the real ssh-keygen of every pinned OpenSSH version. It only
// adds, and it writes the tree only after every container has answered, so a run that fails leaves the tree as it found
// it.
package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"os/signal"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/testvectors"
)

func main() { os.Exit(realMain()) }

func realMain() int {
	root := flag.String("root", "testvectors", "the corpus directory")
	jobs := flag.Int("j", 4, "containers to run at once")
	flag.Parse()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	if err := run(ctx, *root, *jobs); err != nil {
		fmt.Fprintln(os.Stderr, "vectors:", err)
		return 1
	}
	return 0
}

type rec struct {
	id, namespace, reason, source, want string
	passphrase, publicKey               string
	files, openssh                      map[string]string
	pub, msg, sig                       []byte
	hashes                              []string
}

type gen struct {
	root     string
	compose  runner
	versions []testvectors.Version
	jobs     int
	scratch  string

	writes map[string][]byte
}

func run(ctx context.Context, root string, jobs int) error {
	versions, err := testvectors.Versions()
	if err != nil {
		return err
	}
	scratch, err := os.MkdirTemp("", "tlmaccess-testvectors-")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(scratch) }()
	c := compose{file: filepath.Join(root, "gen", "compose.yaml"), project: "tlmaccess-testvectors"}
	if err := c.build(ctx, scratch); err != nil {
		return err
	}
	g := &gen{root: root, compose: c, versions: versions, jobs: jobs, scratch: scratch, writes: map[string][]byte{}}
	return g.generate(ctx)
}

// generate writes last, so that a run that fails before the writes leaves the tree as it found it.
func (g *gen) generate(ctx context.Context) error {
	if err := g.probe(ctx); err != nil {
		return err
	}
	fams := map[string][]*rec{}
	var err error
	if fams[family], err = g.sshsig(ctx); err != nil {
		return err
	}
	for _, f := range docFamilies() {
		if fams[f.name], err = g.docs(ctx, f); err != nil {
			return err
		}
	}
	if fams[recoveryFamily], err = g.recoverykey(ctx); err != nil {
		return err
	}
	if fams[auditFamily], err = g.auditlog(ctx); err != nil {
		return err
	}
	if fams[hostCertFamily], err = g.hostCertCases(); err != nil {
		return err
	}
	if fams[hostJoinFamily], err = g.hostJoinCases(); err != nil {
		return err
	}
	if fams[closureFamily], err = g.closureCases(); err != nil {
		return err
	}
	signerCases, err := g.signerCases()
	if err != nil {
		return err
	}
	pushCases, err := g.pushCases(fams["bundle"])
	if err != nil {
		return err
	}
	revocationCases, err := g.revocationCases(ctx)
	if err != nil {
		return err
	}
	return g.flush(fams, signerCases, pushCases, revocationCases)
}

func (g *gen) stage(files map[string][]byte, modes map[string]os.FileMode) (string, error) {
	dir, err := os.MkdirTemp(g.scratch, "w")
	if err != nil {
		return "", err
	}
	for name, b := range files {
		mode := os.FileMode(0o600)
		if m, ok := modes[name]; ok {
			mode = m
		}
		if err := os.WriteFile(filepath.Join(dir, name), b, mode); err != nil {
			return "", err
		}
	}
	return dir, nil
}

func (g *gen) each(parent context.Context, tasks []func(context.Context) error) error {
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	var (
		wg    sync.WaitGroup
		mu    sync.Mutex
		first error
		sem   = make(chan struct{}, max(g.jobs, 1))
	)
	for _, task := range tasks {
		sem <- struct{}{}
		if ctx.Err() != nil {
			<-sem
			break
		}
		wg.Add(1)
		go func() {
			defer func() { <-sem; wg.Done() }()
			if err := task(ctx); err != nil {
				mu.Lock()
				if first == nil {
					first = err
					cancel()
				}
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if first != nil {
		return first
	}
	return parent.Err()
}

func (g *gen) probe(ctx context.Context) error {
	var tasks []func(context.Context) error
	for _, v := range g.versions {
		tasks = append(tasks, func(ctx context.Context) error { return g.probeVersion(ctx, v) })
	}
	return g.each(ctx, tasks)
}

func (g *gen) probeVersion(ctx context.Context, v testvectors.Version) error {
	work, err := g.stage(nil, nil)
	if err != nil {
		return err
	}
	res, err := g.compose.run(ctx, v.Service, work, nil, "ssh", "-V")
	if err != nil {
		return err
	}
	if got, _ := testvectors.OpenSSHID(string(res.stderr)); got != v.ID {
		return fmt.Errorf("%s: ssh -V says %q, and README.md says %s", v.Service, bytes.TrimSpace(res.stderr), v.ID)
	}
	key, pub, err := g.readKey("ed25519")
	if err != nil {
		return err
	}
	msg := []byte("probe")
	sig, err := g.sign(ctx, v, "ed25519", key, pub, msg, signNamespace, "sha256")
	if err != nil {
		return fmt.Errorf("%s: %w", v.ID, err)
	}
	hash, err := hashAlgOf(sig)
	if err != nil {
		return fmt.Errorf("%s: %w", v.ID, err)
	}
	if (hash == "sha256") != v.HashAlg {
		return fmt.Errorf("%s: signed with %s when asked for sha256, and README.md says -O hashalg is %t", v.ID, hash, v.HashAlg)
	}
	r := &rec{namespace: signNamespace, pub: pub, msg: msg, sig: sig}
	for _, probe := range []struct {
		msg        []byte
		want, what string
	}{
		{msg, testvectors.Accept, "a signature it made"},
		{[]byte("another message"), testvectors.Refuse, "that signature over another message"},
	} {
		r.msg = probe.msg
		got, err := g.verify(ctx, v, r)
		if err != nil {
			return fmt.Errorf("%s: %w", v.ID, err)
		}
		if got != probe.want {
			return fmt.Errorf("%s: ssh-keygen -Y verify says %s to %s, and a verdict from it would mean nothing", v.ID, got, probe.what)
		}
	}
	return nil
}

func (g *gen) sign(ctx context.Context, v testvectors.Version, name string, key, pub, msg []byte, namespace, hash string) ([]byte, error) {
	// Older versions load the public file beside the private key too.
	work, err := g.stage(map[string][]byte{"key": key, "key.pub": pub}, nil)
	if err != nil {
		return nil, err
	}
	args := []string{"ssh-keygen", "-Y", "sign", "-f", "key", "-n", namespace}
	if v.HashAlg || hash != "sha512" {
		args = append(args, "-O", "hashalg="+hash)
	}
	res, err := g.compose.run(ctx, v.Service, work, msg, args...)
	if err != nil {
		return nil, err
	}
	if res.exit != 0 {
		return nil, fmt.Errorf("ssh-keygen -Y sign with %s on %s: exit %d: %s", name, v.ID, res.exit, bytes.TrimSpace(res.stderr))
	}
	return res.stdout, nil
}

// verify returns accept for exit 0 and refuse for the exit status 255 or 1 that ssh-keygen gives a signature it does
// not take.
func (g *gen) verify(ctx context.Context, v testvectors.Version, r *rec) (string, error) {
	allowed, err := allowedSigners(r.pub, r.namespace)
	if err != nil {
		return "", err
	}
	work, err := g.stage(map[string][]byte{"allowed_signers": allowed, "sig": r.sig}, nil)
	if err != nil {
		return "", err
	}
	res, err := g.compose.run(ctx, v.Service, work, r.msg,
		"ssh-keygen", "-Y", "verify", "-f", "allowed_signers", "-I", principal, "-n", r.namespace, "-s", "sig")
	if err != nil {
		return "", err
	}
	switch res.exit {
	case 0:
		return testvectors.Accept, nil
	case 1, 255:
		return testvectors.Refuse, nil
	}
	return "", fmt.Errorf("ssh-keygen -Y verify on %s: exit %d: %s", v.ID, res.exit, bytes.TrimSpace(res.stderr))
}

// flush writes the files and then the manifest of each family, last, so that a run that fails part way never leaves a
// manifest that names a file that is not there.
func (g *gen) flush(fams map[string][]*rec, signerCases []testvectors.SignerEntry, pushCases []testvectors.PushEntry, revocationCases []testvectors.RevocationEntry) error {
	manifests := map[string][]byte{}
	slices.SortFunc(signerCases, func(a, b testvectors.SignerEntry) int { return strings.Compare(a.ID, b.ID) })
	signerManifest, err := canon.Encode(testvectors.SignerManifest{Cases: canon.NewList(signerCases...)})
	if err != nil {
		return err
	}
	manifests[path.Join(signerFamily, "manifest.json")] = signerManifest
	slices.SortFunc(pushCases, func(a, b testvectors.PushEntry) int { return strings.Compare(a.ID, b.ID) })
	pushManifest, err := canon.Encode(testvectors.PushManifest{Cases: canon.NewList(pushCases...)})
	if err != nil {
		return err
	}
	manifests[path.Join(pushFamily, "manifest.json")] = pushManifest
	slices.SortFunc(revocationCases, func(a, b testvectors.RevocationEntry) int { return strings.Compare(a.ID, b.ID) })
	revocationManifest, err := canon.Encode(testvectors.RevocationManifest{Cases: canon.NewList(revocationCases...)})
	if err != nil {
		return err
	}
	manifests[path.Join(testvectors.RevocationFamily, "manifest.json")] = revocationManifest
	for fam, recs := range fams {
		manifest, err := encodeManifest(recs)
		if err != nil {
			return err
		}
		manifests[path.Join(fam, "manifest.json")] = manifest
	}
	var written int
	put := func(name string, b []byte) error {
		dst := filepath.Join(g.root, filepath.FromSlash(name))
		if old, err := os.ReadFile(dst); err == nil && bytes.Equal(old, b) { //nolint:gosec // G304: a path under the corpus directory
			return nil
		} else if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		if err := os.MkdirAll(filepath.Dir(dst), 0o750); err != nil {
			return err
		}
		written++
		return os.WriteFile(dst, b, 0o644) //nolint:gosec // G306: corpus files are public
	}
	for _, files := range []map[string][]byte{g.writes, manifests} {
		for _, name := range slices.Sorted(maps.Keys(files)) {
			if err := put(name, files[name]); err != nil {
				return err
			}
		}
	}
	for _, fam := range slices.Sorted(maps.Keys(fams)) {
		fmt.Printf("%s: %d cases\n", fam, len(fams[fam]))
	}
	fmt.Printf("%s: %d cases\n", signerFamily, len(signerCases))
	fmt.Printf("%s: %d cases\n", pushFamily, len(pushCases))
	fmt.Printf("%s: %d cases\n", testvectors.RevocationFamily, len(revocationCases))
	fmt.Printf("%d files written\n", written)
	return nil
}

func encodeManifest(recs []*rec) ([]byte, error) {
	slices.SortFunc(recs, func(a, b *rec) int { return strings.Compare(a.id, b.id) })
	entries := make([]testvectors.Entry, 0, len(recs))
	for _, r := range recs {
		e, err := r.entry()
		if err != nil {
			return nil, err
		}
		entries = append(entries, e)
	}
	return canon.Encode(testvectors.Manifest{Cases: canon.NewList(entries...)})
}

func (r *rec) entry() (testvectors.Entry, error) {
	pairs := func(m map[string]string) []canon.Entry[string] {
		out := make([]canon.Entry[string], 0, len(m))
		for k, v := range m {
			out = append(out, canon.Entry[string]{Name: k, Value: v})
		}
		return out
	}
	files, err := canon.NewEntries(pairs(r.files)...)
	if err != nil {
		return testvectors.Entry{}, err
	}
	openssh, err := canon.NewEntries(pairs(r.openssh)...)
	if err != nil {
		return testvectors.Entry{}, err
	}
	return testvectors.Entry{Files: files, Hashes: canon.NewList(r.hashes...), ID: r.id, Namespace: r.namespace, OpenSSH: openssh,
		Passphrase: r.passphrase, PublicKey: r.publicKey, Reason: r.reason, Source: r.source, Want: r.want}, nil
}
