package main

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/sshsigtest"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
	"github.com/tilism-labs/tilism-access/testvectors"
)

const (
	signNamespace = "tlmaccess-test"
	principal     = "signer@example.com"
	family        = "sshsig"
)

var fixedKeys = []string{"ed25519", "ecdsa-p256", "ecdsa-p384", "ecdsa-p521", "rsa-2048"}

const (
	msgInterop  = "msg/interop.txt"
	msgRefusal  = "msg/refusal.txt"
	msgTampered = "msg/tampered.txt"
)

var messages = map[string]string{
	msgInterop:  "interop payload",
	msgRefusal:  "refusal table",
	msgTampered: "tampered",
}

func allowedSigners(pub []byte, namespace string) ([]byte, error) {
	if strings.ContainsAny(namespace, "\" \t\r\n,") {
		return nil, fmt.Errorf("namespace %q cannot be written into an allowed_signers file", namespace)
	}
	k, _, _, _, err := ssh.ParseAuthorizedKey(pub)
	if err != nil {
		return nil, fmt.Errorf("public key: %w", err)
	}
	return []byte(principal + ` namespaces="` + namespace + `" ` + string(ssh.MarshalAuthorizedKey(k))), nil
}

func hashAlgOf(armored []byte) (string, error) {
	blob, err := sshsigtest.Blob(armored)
	if err != nil {
		return "", err
	}
	if len(blob) < 10 || string(blob[:6]) != "SSHSIG" {
		return "", errors.New("not an SSHSIG blob")
	}
	rest, field := blob[10:], []byte(nil)
	for range 4 {
		if len(rest) < 4 {
			return "", errors.New("blob cut short")
		}
		n := int64(binary.BigEndian.Uint32(rest))
		if n > int64(len(rest)-4) {
			return "", errors.New("blob cut short")
		}
		field, rest = rest[4:4+n], rest[4+n:]
	}
	return string(field), nil
}

func tilism(r *rec) (string, error) {
	keys, err := sshsig.ParseKeys([]string{string(r.pub)})
	if err != nil {
		return "", err
	}
	_, verr := sshsig.Verify(keys, r.namespace, r.msg, r.sig)
	if verr == nil {
		return testvectors.Accept, nil
	}
	return testvectors.Refuse, nil
}

func (g *gen) existing(family string) ([]*rec, error) {
	fsys := os.DirFS(g.root)
	if _, err := fs.Stat(fsys, family+"/manifest.json"); errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	cases, err := testvectors.LoadFS(fsys, family)
	if err != nil {
		return nil, err
	}
	out := make([]*rec, 0, len(cases))
	for _, c := range cases {
		r := &rec{id: c.ID, namespace: c.Namespace, reason: c.Reason, source: c.Source, want: c.Want,
			passphrase: c.Passphrase, publicKey: c.PublicKey,
			files: map[string]string{}, openssh: map[string]string{},
			pub: c.File("pub"), msg: c.File("msg"), sig: c.File("sig")}
		for f := range c.Files.All() {
			r.files[f.Name] = f.Value
		}
		for o := range c.OpenSSH.All() {
			r.openssh[o.Name] = o.Value
		}
		for _, h := range c.Hashes.All() {
			r.hashes = append(r.hashes, h)
		}
		out = append(out, r)
	}
	return out, nil
}

func (g *gen) readKey(name string) (priv, pub []byte, err error) {
	priv, err = os.ReadFile(filepath.Join(g.root, "keys", name)) //nolint:gosec // G304: a path under the corpus directory, and name is a literal of this program
	if err != nil {
		return nil, nil, err
	}
	pub, err = os.ReadFile(filepath.Join(g.root, "keys", name+".pub")) //nolint:gosec // G304: as above
	return priv, pub, err
}

func (g *gen) sshsig(ctx context.Context) ([]*rec, error) {
	recs, err := g.existing(family)
	if err != nil {
		return nil, err
	}
	have := map[string]bool{}
	for _, r := range recs {
		have[r.id] = true
	}
	var (
		mu    sync.Mutex
		added []*rec
		tasks []func(context.Context) error
	)
	addMsg := func(p string) { g.writes[family+"/"+p] = []byte(messages[p]) }
	addMsg(msgInterop)

	for _, name := range fixedKeys {
		priv, pub, err := g.readKey(name)
		if err != nil {
			return nil, err
		}
		for _, v := range g.versions {
			for _, hash := range []string{"sha512", "sha256"} {
				if hash == "sha256" && !v.HashAlg {
					continue
				}
				id := name + "-" + hash + "-" + v.ID
				if have[id] {
					continue
				}
				tasks = append(tasks, func(ctx context.Context) error {
					sig, err := g.sign(ctx, v, name, priv, pub, []byte(messages[msgInterop]), signNamespace, hash)
					if err != nil {
						return err
					}
					got, err := hashAlgOf(sig)
					if err != nil {
						return fmt.Errorf("%s: %w", id, err)
					}
					if got != hash {
						return fmt.Errorf("%s: ssh-keygen signed with %s, not %s", id, got, hash)
					}
					mu.Lock()
					defer mu.Unlock()
					added = append(added, &rec{id: id, namespace: signNamespace, source: testvectors.SourceSSHKeygen, openssh: map[string]string{},
						files: map[string]string{"pub": "../keys/" + name + ".pub", "msg": msgInterop, "sig": "sig/" + id + ".sig"},
						pub:   pub, msg: []byte(messages[msgInterop]), sig: sig})
					return nil
				})
			}
		}
	}
	if err := g.each(ctx, tasks); err != nil {
		return nil, err
	}

	m, err := g.material()
	if err != nil {
		return nil, err
	}
	expect := map[string]string{}
	for _, row := range authoredRows() {
		if have[row.id] {
			continue
		}
		r, err := m.build(row)
		if err != nil {
			return nil, fmt.Errorf("case %s: %w", row.id, err)
		}
		addMsg(row.msg)
		if row.key == "" {
			g.writes[family+"/"+r.files["pub"]] = r.pub
		}
		expect[row.id] = row.reason
		added = append(added, r)
	}

	// A row declares its verdict and has to get it, so that a verifier that changed does not write its new answer into
	// the corpus unnoticed.
	for _, r := range added {
		if r.want, err = tilism(r); err != nil {
			return nil, err
		}
		declared, isRow := expect[r.id]
		switch {
		case isRow && (declared == "") != (r.want == testvectors.Accept):
			return nil, fmt.Errorf("case %s: sshsig.Verify says %s, and the case is declared to give the reason %q", r.id, r.want, declared)
		case !isRow && r.want != testvectors.Accept:
			return nil, fmt.Errorf("case %s: sshsig refuses what ssh-keygen signed, which needs a row in authored.go that names the reason", r.id)
		}
		r.reason = declared
	}
	recs = append(recs, added...)
	for _, r := range added {
		g.writes[family+"/"+r.files["sig"]] = r.sig
	}

	var fill []func(context.Context) error
	for _, r := range recs {
		for _, v := range g.versions {
			if _, ok := r.openssh[v.ID]; ok {
				continue
			}
			fill = append(fill, func(ctx context.Context) error {
				verdict, err := g.verify(ctx, v, r)
				if err != nil {
					return fmt.Errorf("case %s: %w", r.id, err)
				}
				mu.Lock()
				r.openssh[v.ID] = verdict
				mu.Unlock()
				return nil
			})
		}
	}
	if err := g.each(ctx, fill); err != nil {
		return nil, err
	}
	return recs, nil
}
