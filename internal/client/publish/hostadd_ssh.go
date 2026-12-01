package publish

import (
	"context"
	"io"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/client/enrol"
	"github.com/tilism-labs/tilism-access/internal/client/hosts"
	"github.com/tilism-labs/tilism-access/internal/hostanchor"
	"github.com/tilism-labs/tilism-access/internal/sigdoc"
)

type sshReach struct {
	out          io.Writer
	name, target string
	cfg          enrol.ProbeConfig
	fingerprint  string
	release      enrol.Release
	verifier     func(context.Context) (sigdoc.Verifier, error)
	session      *enrol.Session
}

func newSSHReach(ad *addition) *sshReach {
	p, paths := ad.p, ad.paths
	return &sshReach{
		out: p.Admin.Out, name: ad.a.Name, target: ad.target, cfg: ad.cfg, fingerprint: ad.a.Fingerprint,
		release:  enrol.Release{Dir: ad.a.Release, Keys: ad.a.Keys, Scratch: ad.cfg.Scratch},
		verifier: func(ctx context.Context) (sigdoc.Verifier, error) { return p.verifier(ctx, paths) },
	}
}

// readKey reads the host's key over ssh and pins nothing, because the pin is decided under the lock against the record and
// head that it holds. With presentedOnly it is [enrol.ProbePresented], which logs in to nothing.
func (r *sshReach) readKey(ctx context.Context, presentedOnly bool) (hosts.Seen, error) {
	say(r.out, "Reading the host key of %s at %s.\n", r.name, r.target)
	read := enrol.Probe
	if presentedOnly {
		read = enrol.ProbePresented
	}
	return read(ctx, r.cfg, r.target, r.fingerprint)
}

func (r *sshReach) enrol(ctx context.Context, pinned ssh.PublicKey, anchor hostanchor.Anchor) (hostanchor.Enrolled, error) {
	session, err := enrol.OpenSession(r.cfg, r.target, pinned)
	if err != nil {
		return hostanchor.Enrolled{}, err
	}
	r.session = session
	release := r.release
	if release.Dir != "" {
		v, err := r.verifier(ctx)
		if err != nil {
			return hostanchor.Enrolled{}, err
		}
		release.Verifier = v
	}
	installed, err := enrol.Install(ctx, session, release)
	if err != nil {
		return hostanchor.Enrolled{}, err
	}
	if installed.Fresh {
		say(r.out, "Installed tilism access on %s, which is %s.\n", r.name, installed.Target)
	} else {
		say(r.out, "%s has tilism access, and is %s.\n", r.name, installed.Target)
	}
	return enrol.Enroll(ctx, session, anchor)
}

func (r *sshReach) nudge(ctx context.Context) {
	if err := enrol.Pull(ctx, r.session); err != nil {
		say(r.out, "Could not ask %s to pull now, and it fetches on its own interval: %v\n", r.name, err)
		return
	}
	say(r.out, "Asked %s to pull.\n", r.name)
}

func (r *sshReach) close() error {
	if r.session == nil {
		return nil
	}
	return r.session.Close()
}
