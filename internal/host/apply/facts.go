package apply

import (
	"bytes"
	"cmp"
	"context"
	"fmt"
	"slices"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/host/render"
	"github.com/tilism-labs/tilism-access/internal/host/rootreach"
	"github.com/tilism-labs/tilism-access/internal/host/verify"
	"github.com/tilism-labs/tilism-access/internal/hostcert"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
)

// maxHostCert bounds the read of the host certificate that the live generation serves, far above any certificate's line.
const maxHostCert = 64 << 10

// facts is what every render of the host reads besides the document and the revocations, the pipeline's and a revert's
// alike. It reads the host as it is, so its caller must bring the accounts to the document first.
func (p *Pipeline) facts(ctx context.Context, g bundle.Grants) (render.Input, error) {
	rec, err := p.cfg.Store.Accounts(ctx)
	if err != nil {
		return render.Input{}, err
	}
	scanCtx, cancel := context.WithTimeout(ctx, cmp.Or(p.scanTimeout, scanBound))
	defer cancel()
	// A scan that passes its deadline counts every account as reaching root, so a render of the records that the run
	// holds, and a revert, still land while the name service is down.
	reach, err := p.cfg.RootReach.Scan(scanCtx, accountsOf(g), roleSudo(g))
	if err != nil {
		return render.Input{}, fmt.Errorf("apply: the accounts that reach root: %w", err)
	}
	p.danger(reach.Dangers...)
	// A render of a cut scan holds routine access narrower than the host needs. The marker is made ahead of the render so
	// that the next run whose scan finishes renders again.
	p.scanCut = reach.Cut
	if reach.Cut {
		if err := p.cfg.Store.MarkUnrendered(ctx); err != nil {
			p.danger("the render of a scan that was cut short is not marked to be rendered again, so it stays until the next record, document or revert: " + err.Error())
		}
	}
	routine := make(map[string]bool, len(rec.Created))
	for _, a := range rec.Created {
		routine[a] = true
	}
	return render.Input{Now: p.mark, Zone: time.Local, Seeds: reach.Seeds, RoutineAccounts: routine, HostCert: p.hostCert(g)}, nil
}

func accountsOf(g bundle.Grants) []string {
	var out []string
	for a := range g.Accounts.All() {
		out = append(out, a.Name)
	}
	for r := range g.Roles.All() {
		out = append(out, r.Value.Account)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func roleSudo(g bundle.Grants) rootreach.RoleSudo {
	out := rootreach.RoleSudo{}
	add := func(account, as string, cmds bundle.List[string]) {
		for _, c := range cmds.All() {
			if out[account] == nil {
				out[account] = map[string][]string{}
			}
			out[account][as] = append(out[account][as], c)
		}
	}
	for r := range g.Roles.All() {
		add(r.Value.Account, "root", r.Value.Sudo)
		for as := range r.Value.SudoAs.All() {
			add(r.Value.Account, as.Name, as.Value)
		}
	}
	return out
}

func (p *Pipeline) inputOf(ctx context.Context, doc bundle.Parsed) (render.Input, error) {
	g, err := grantsOf(doc)
	if err != nil {
		return render.Input{}, err
	}
	return p.grantsInput(ctx, g)
}

func (p *Pipeline) grantsInput(ctx context.Context, g bundle.Grants) (render.Input, error) {
	in, err := p.facts(ctx, g)
	if err != nil {
		return render.Input{}, err
	}
	in.Grants = g
	if in.Revoked, err = verify.Revocations(ctx, p.cfg.Store, p.cfg.Generations, g, p.mark); err != nil {
		return render.Input{}, fmt.Errorf("apply: %w", err)
	}
	return in, nil
}

// grantsOf is the grants of doc. A document of another kind is an error here and never the zero grants, which would
// render nothing and revoke nothing.
func grantsOf(doc bundle.Parsed) (bundle.Grants, error) {
	g, ok := doc.Grants()
	if !ok {
		return bundle.Grants{}, fmt.Errorf("apply: the document is %v, not a grants document", doc.Kind())
	}
	return g, nil
}

// hostCert is the host certificate that the render of g serves, and only one that hostcert.CheckHostCert accepts at the
// time mark: g's own, or the live generation's when g keeps it or g's own is refused. Anything else is none.
func (p *Pipeline) hostCert(g bundle.Grants) []byte {
	admins, _ := bundle.NamespaceKeys(g, bundle.NamespaceGrants)
	var refused error
	switch {
	case g.HostCertKeep:
	case g.HostCert == "":
		return nil
	default:
		if refused = p.checkHostCert(g.HostCert, admins); refused == nil {
			return []byte(g.HostCert + "\n")
		}
	}
	live := p.liveHostCert(admins)
	if refused != nil && live != nil {
		p.danger("the document's host certificate is not served (" + refused.Error() + "), so the one served before is kept")
	}
	return live
}

// liveHostCert is the certificate that the live generation serves, if it still passes the check under admins, the keys
// of the document being rendered. The check is repeated because the new document may have dropped the admin key that
// signed it, and the certificate may have expired.
func (p *Pipeline) liveHostCert(admins []ssh.PublicKey) []byte {
	b, ok, err := p.cfg.Generations.LiveFile(render.HostCertFile, maxHostCert)
	if err != nil {
		p.danger("the host certificate of the live generation cannot be read, so none is served: " + err.Error())
	}
	if err != nil || !ok {
		return nil
	}
	line := string(bytes.TrimSuffix(b, []byte("\n")))
	if p.checkHostCert(line, admins) != nil {
		return nil
	}
	return []byte(line + "\n")
}

func (p *Pipeline) checkHostCert(line string, admins []ssh.PublicKey) error {
	return hostcert.CheckHostCert(line, p.cfg.HostKey, admins, p.mark)
}
