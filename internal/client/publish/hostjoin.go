package publish

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/client/hosts"
	"github.com/tilism-labs/tilism-access/internal/client/policy"
	"github.com/tilism-labs/tilism-access/internal/hostanchor"
	"github.com/tilism-labs/tilism-access/internal/names"
)

// HostJoin is a server join that the owner's device has verified, which [Publisher.JoinHost] takes through the
// remaining steps and the 1 approval.
type HostJoin struct {
	Name string
	// Offer is the offer of message 1, which a Ta that verified bound to the code that the owner typed.
	Offer hostanchor.Offer
	// Addrs are the addresses that the owner confirmed, in the owner's order. The host certificate names them after Name, and
	// the first is the host part of the break-glass target.
	Addrs []string
	// Anchor is the anchor that the answer carried, which the server holds as its pending join. It must be the anchor that
	// this device makes for Name from the head that it follows ([addition.anchorFor]).
	Anchor hostanchor.Anchor
	// Wait bounds the wait for the server's report ([JoinPublish.AwaitReport]); 0 is host add's 90 seconds.
	Wait time.Duration
	CAChoice
}

// joinBuildFloor is the lowest build of the host service that a server may join with. Release prep raises it whenever a
// release fixes a host-side flaw.
const joinBuildFloor = "0.1.0"

var (
	ErrNameTaken = errors.New("publish: the policy has a server of that name already")
	// ErrJoinAnchor is a join whose answer carried another anchor than the one this device would send the server now, such
	// as one made before another device published the server's first document.
	ErrJoinAnchor = errors.New("publish: the server holds another anchor than this device would send it now, so the join must start again")
	// ErrOldBuild is an offer whose build is below [joinBuildFloor], or whose version is not Semantic Versioning 2.0.0.
	ErrOldBuild = errors.New("publish: the server installed a release older than this device accepts")
)

// JoinHost publishes the server that a host join confirmed, in 1 approval, pinning the offer's host key by [hosts.PinCode]
// and never by known_hosts or a fingerprint. The first refusal is returned with nothing signed, and otherwise JoinHost
// returns the publish, whose report the caller waits for ([JoinPublish.AwaitReport]) once it has recorded that the publish
// landed. A refusal after the anchor was sent leaves the server holding a pending join, which the caller ends with the
// coordinator.
func (p Publisher) JoinHost(ctx context.Context, j HostJoin) (JoinPublish, error) {
	if err := checkLife(p.Life); err != nil {
		return JoinPublish{}, err
	}
	if err := checkHostName(j.Name); err != nil {
		return JoinPublish{}, err
	}
	if err := j.Check(); err != nil {
		return JoinPublish{}, err
	}
	ad := &addition{p: p, a: HostAdd{Name: j.Name, CAChoice: j.CAChoice}, join: &j}
	if err := ad.readJoinLocally(); err != nil {
		return JoinPublish{}, err
	}
	out, err := ad.reachAndEnrol(ctx, joinReach{join: j})
	return JoinPublish{ad: ad, out: out}, err
}

type JoinPublish struct {
	ad  *addition
	out Enrolled
}

// AwaitReport waits at most the join's Wait for the server's report. It is nil once the server reports that it applied
// the published policy, a [refusedReport] when its report refused it, and a [LookError] when no such report came in the
// wait.
func (j JoinPublish) AwaitReport(ctx context.Context) error {
	return j.ad.awaitReport(ctx, j.out)
}

func (ad *addition) readJoinLocally() error {
	if err := ad.readState(); err != nil {
		return err
	}
	data, err := policy.ReadFile(filepath.Join(ad.paths.Owner, policy.FileName))
	if err != nil {
		return fmt.Errorf("reading %s: %w", policy.FileName, err)
	}
	f, err := decodeFile(data)
	if err != nil {
		return err
	}
	if _, named := f.Hosts.Get(ad.a.Name); named {
		return fmt.Errorf("%w: %s names %s", ErrNameTaken, policy.FileName, canon.Quote([]byte(ad.a.Name)))
	}
	ad.breakGlassKeys = f.BreakGlass.Len() > 0
	_, err = hosts.Load(ad.paths.Owner)
	return err
}

// checkJoined returns the target of the server's entry at the first confirmed address: root@ADDR for a server that lets root
// in, and install_user@ADDR for one that only tilism's root account reaches. Such a server with no install user that can be a
// target's user is [ErrBreakGlassAccount] in a policy with break-glass keys, and has no target otherwise. A join with no
// confirmed address has no target.
func (j HostJoin) checkJoined(rootAccount string, breakGlassKeys bool) (target string, err error) {
	switch {
	case rootAccount == "" && len(j.Addrs) > 0:
		target = "root@" + j.Addrs[0]
	case rootAccount != "":
		var ok bool
		if target, ok = j.installTarget(); !ok && breakGlassKeys {
			return "", fmt.Errorf("%w: only %s reaches root on %s, and the join has no account of yours there with an address to give your emergency keys to. Run the install with sudo from your own account on %s, so your emergency keys have an account there",
				ErrBreakGlassAccount, names.TilismRootAccount, j.Name, j.Name)
		}
	}
	if !buildAtLeast(j.Offer.Build, joinBuildFloor) {
		return "", fmt.Errorf("%w: %s reports the build %s, and this device accepts %s or later. Copy the install command again and run it on %s",
			ErrOldBuild, j.Name, canon.Quote([]byte(j.Offer.Build)), joinBuildFloor, j.Name)
	}
	return target, nil
}

// installTarget is the offer's install user at the first confirmed address, the target of a server that only tilism's root
// account reaches. It is false when the join has no such address or [hostanchor.ValidInstallUser] refuses the user.
func (j HostJoin) installTarget() (string, bool) {
	user := j.Offer.InstallUser
	if !hostanchor.ValidInstallUser(user) || len(j.Addrs) == 0 {
		return "", false
	}
	return user + "@" + j.Addrs[0], true
}

type joinReach struct{ join HostJoin }

// readKey is the offer's host key, which the code bound, so that [hosts.Hosts.Decide] pins it as [hosts.PinCode].
func (r joinReach) readKey(context.Context, bool) (hosts.Seen, error) {
	return hosts.Seen{Key: r.join.Offer.HostPub, Code: true}, nil
}

// enrol returns the offer as the enrol answer. The server takes only the anchor that the answer carried, so an anchor that
// differs from it is [ErrJoinAnchor].
func (r joinReach) enrol(_ context.Context, _ ssh.PublicKey, anchor hostanchor.Anchor) (hostanchor.Enrolled, error) {
	want, err := hostanchor.Encode(r.join.Anchor)
	if err != nil {
		return hostanchor.Enrolled{}, fmt.Errorf("the anchor that the answer carried: %w", err)
	}
	got, err := hostanchor.Encode(anchor)
	if err != nil {
		return hostanchor.Enrolled{}, err
	}
	if !bytes.Equal(got, want) {
		return hostanchor.Enrolled{}, fmt.Errorf("%w: host %s", ErrJoinAnchor, canon.Quote([]byte(r.join.Name)))
	}
	o := r.join.Offer
	// An offer's install_user is any account name, but an Enrolled holds only one that [hostanchor.DecodeEnrolled] takes, as
	// the host passes on only such a user.
	user := o.InstallUser
	if !hostanchor.ValidInstallUser(user) {
		user = ""
	}
	return hostanchor.Enrolled{HostPub: o.HostPub, ReportPub: o.ReportPub, DelegatePub: o.DelegatePub, CA: o.CA, EKIssuer: o.EKIssuer,
		RootLogin: o.RootLogin, RootLoginWhy: o.RootLoginWhy, InstallUser: user, KRLListing: o.KRLListing}, nil
}

func (joinReach) nudge(context.Context) {}

func (joinReach) close() error { return nil }
