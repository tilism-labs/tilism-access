package main

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/sshsigtest"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
	"github.com/tilism-labs/tilism-access/testvectors"
)

// ciVersion is the OpenSSH that signs the documents of the bundle and policydoc families: the version of the build image.
// Signing them on every version would only repeat the sshsig family.
const ciVersion = "OpenSSH_10.0p2"

func (g *gen) ciVersion(family string) (testvectors.Version, error) {
	for _, v := range g.versions {
		if v.ID == ciVersion {
			return v, nil
		}
	}
	return testvectors.Version{}, fmt.Errorf("%s: README.md has no row for %s, the version that makes its files", family, ciVersion)
}

const tenantID = "0b1f4c9e-7a3d-4e52-9c86-3d2a1f0e5b74"

type docFamily struct {
	name  string
	rows  func() []docRow
	parse func(namespace string, raw []byte) error
}

type docRow struct {
	id         string
	signer, ns string
	reason     string
	build      func(m *docMaterial) ([]byte, error)
}

func docFamilies() []docFamily { return []docFamily{bundleFamily(), policyFamily()} }

type docMaterial struct {
	ctx   context.Context //nolint:containedctx // a build is a call to the container, which takes the run's context
	g     *gen
	v     testvectors.Version
	lines map[string]string
	certs map[bool]string
}

func (m *docMaterial) key(name string) string { return m.lines[name] }

// seedKey returns the line of an ed25519 key that is made from n. Nothing holds the private half, since nothing signs
// with these.
func seedKey(n int) string {
	seed := sha256.Sum256([]byte("tlmaccess testvectors key " + strconv.Itoa(n)))
	pub, err := ssh.NewPublicKey(ed25519.NewKeyFromSeed(seed[:]).Public())
	if err != nil {
		panic(err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub))) + " k" + strconv.Itoa(n)
}

func seedP384Key(n int) string {
	s := sshsigtest.P384("tlmaccess testvectors p384 key " + strconv.Itoa(n))
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(s.PublicKey()))) + " p" + strconv.Itoa(n)
}

func (m *docMaterial) cert(host bool) (string, error) {
	if c, ok := m.certs[host]; ok {
		return c, nil
	}
	ca, caPub, err := m.g.readKey("ed25519")
	if err != nil {
		return "", err
	}
	_, hostPub, err := m.g.readKey("ecdsa-p256")
	if err != nil {
		return "", err
	}
	work, err := m.g.stage(map[string][]byte{"ca": ca, "ca.pub": caPub, "host.pub": hostPub}, nil)
	if err != nil {
		return "", err
	}
	args := []string{"ssh-keygen", "-q", "-s", "ca", "-I", "s2", "-n", "s2"}
	if host {
		args = append(args, "-h")
	}
	args = append(args, "host.pub")
	res, err := m.g.compose.run(m.ctx, m.v.Service, work, nil, args...)
	if err != nil {
		return "", err
	}
	if res.exit != 0 {
		return "", fmt.Errorf("ssh-keygen -s on %s: exit %d: %s", m.v.ID, res.exit, res.stderr)
	}
	b, err := os.ReadFile(filepath.Join(work, "host-cert.pub")) //nolint:gosec // G304: a file in the directory this run made
	if err != nil {
		return "", err
	}
	m.certs[host] = strings.TrimSpace(string(b))
	return m.certs[host], nil
}

// encode returns the canonical bytes of v, which is what the signer signs. It does not hold the document to the rules of
// the format, so that a row can make a document that breaks one.
func encode(v any) ([]byte, error) { return canon.Encode(v) }

func (g *gen) docs(ctx context.Context, f docFamily) ([]*rec, error) {
	recs, err := g.existing(f.name)
	if err != nil {
		return nil, err
	}
	have := map[string]bool{}
	for _, r := range recs {
		have[r.id] = true
	}
	var missing []docRow
	for _, row := range f.rows() {
		if !have[row.id] {
			missing = append(missing, row)
		}
	}
	if len(missing) == 0 {
		return recs, nil
	}
	v, err := g.ciVersion(f.name)
	if err != nil {
		return nil, err
	}
	m := &docMaterial{ctx: ctx, g: g, v: v, lines: map[string]string{}, certs: map[bool]string{}}
	for _, name := range append([]string{"ed25519-other"}, fixedKeys...) {
		_, pub, err := g.readKey(name)
		if err != nil {
			return nil, err
		}
		m.lines[name] = strings.TrimSpace(string(pub))
	}
	var (
		mu    sync.Mutex
		added []*rec
		tasks []func(context.Context) error
	)
	for _, row := range missing {
		raw, err := row.build(m)
		if err != nil {
			return nil, fmt.Errorf("case %s: %w", row.id, err)
		}
		priv, pub, err := g.readKey(row.signer)
		if err != nil {
			return nil, err
		}
		tasks = append(tasks, func(ctx context.Context) error {
			sig, err := g.sign(ctx, v, row.signer, priv, pub, raw, row.ns, "sha512")
			if err != nil {
				return fmt.Errorf("case %s: %w", row.id, err)
			}
			keys, err := sshsig.ParseKeys([]string{string(pub)})
			if err != nil {
				return err
			}
			if _, err := sshsig.Verify(keys, row.ns, raw, sig); err != nil {
				return fmt.Errorf("case %s: Go does not accept the signature that ssh-keygen made: %w", row.id, err)
			}
			perr := f.parse(row.ns, raw)
			if perr == nil && row.reason != "" {
				return fmt.Errorf("case %s is declared to give the reason %q, and the parser accepts it", row.id, row.reason)
			}
			if perr != nil && row.reason == "" {
				return fmt.Errorf("case %s is declared to be accepted: %w", row.id, perr)
			}
			want := testvectors.Accept
			if perr != nil {
				want = testvectors.Refuse
			}
			mu.Lock()
			defer mu.Unlock()
			added = append(added, &rec{id: row.id, namespace: row.ns, source: testvectors.SourceSSHKeygen, want: want, reason: row.reason,
				files: map[string]string{"pub": "../keys/" + row.signer + ".pub", "msg": "msg/" + row.id + ".json", "sig": "sig/" + row.id + ".sig"},
				pub:   pub, msg: raw, sig: sig})
			return nil
		})
	}
	if err := g.each(ctx, tasks); err != nil {
		return nil, err
	}
	for _, r := range added {
		g.writes[f.name+"/"+r.files["msg"]] = r.msg
		g.writes[f.name+"/"+r.files["sig"]] = r.sig
	}
	return append(recs, added...), nil
}
