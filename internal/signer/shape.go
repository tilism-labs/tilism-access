package signer

import (
	"bytes"
	"fmt"

	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/hostreport"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

// Document is 1 SSHSIG payload of a batch: the preimage that the helper signs and Msg, the message that it commits to.
// The helper is given both so that it can describe the message to the owner before it signs.
type Document struct{ Data, Msg []byte }

// checkPublish holds the documents of 1 publish to the owner's batch shape: a policy, exactly its key list, a tied
// bundle and a host key document for each distinct server, and the certificate bytes. That a later policy continues an
// earlier one, and that the owner meant to sign, are the caller's checks.
func checkPublish(p Publish, first bool) error {
	_, err := checkPublishGrants(p, first)
	return err
}

// checkPublishGrants is [checkPublish] that also returns the grants document of each bundle, in the order of p.Bundles. A
// bundle is decoded once, here.
func checkPublishGrants(p Publish, first bool) ([]bundle.Grants, error) {
	if err := checkDocument("the policy", p.Policy, policydoc.Namespace); err != nil {
		return nil, err
	}
	draft, err := policydoc.ParseDraft(p.Policy.Msg)
	if err != nil {
		return nil, fmt.Errorf("%w: the policy: %w", ErrShape, err)
	}
	doc := draft.DraftDoc()
	if (doc.Version == 1) != first {
		return nil, fmt.Errorf("%w: the policy is version %d, and this is not a publish of that version", ErrShape, doc.Version)
	}
	if err := checkDocument("the key list", p.KeyList, policydoc.KeyListNamespace); err != nil {
		return nil, err
	}
	want, err := policydoc.EncodeKeyList(policydoc.NewKeyList(doc, policydoc.Hash(p.Policy.Msg)))
	if err != nil {
		return nil, fmt.Errorf("%w: the policy's keys make no key list: %w", ErrShape, err)
	}
	if !bytes.Equal(want, p.KeyList.Msg) {
		return nil, fmt.Errorf("%w: the key list is not the one of this policy", ErrShape)
	}
	seen := make(map[string]bool, len(p.Bundles))
	grants := make([]bundle.Grants, len(p.Bundles))
	for i, b := range p.Bundles {
		if grants[i], err = checkBundle(doc, b, seen); err != nil {
			return nil, err
		}
	}
	// A host key document is for a server of the policy and 1 for each, so more of them than the policy has servers
	// is refused before the first is decoded.
	if len(p.HostKeys) > doc.Hosts.Len() {
		return nil, fmt.Errorf("%w: %d host key documents, and the policy has %d servers", ErrShape, len(p.HostKeys), doc.Hosts.Len())
	}
	seen = make(map[string]bool, len(p.HostKeys))
	for _, k := range p.HostKeys {
		if err := checkHostKey(doc, k, seen); err != nil {
			return nil, err
		}
	}
	return grants, refusePlain(p.LoginCert)
}

// checkDocument holds d to be the preimage of its own message in ns. That 1 comparison covers the namespace, the
// algorithm and the binding, so no preimage of another namespace or of another message passes.
func checkDocument(what string, d Document, ns string) error {
	if !bytes.Equal(d.Data, sshsig.Preimage(ns, d.Msg)) {
		return fmt.Errorf("%w: %s is not the SSHSIG preimage of its message in %s", ErrShape, what, ns)
	}
	return nil
}

// checkBundle holds b to be tied to the policy ([CheckBundleTie]) and to be the batch's only bundle for its server,
// since a second one for the same server is a document the policy did not call for.
func checkBundle(doc policydoc.Doc, b Document, seen map[string]bool) (bundle.Grants, error) {
	if err := checkDocument("a bundle", b, bundle.NamespaceGrants); err != nil {
		return bundle.Grants{}, err
	}
	draft, err := bundle.ParseDraft(bundle.KindGrants, b.Msg)
	if err != nil {
		return bundle.Grants{}, fmt.Errorf("%w: a bundle: %w", ErrShape, err)
	}
	g, _ := draft.DraftGrants()
	if err := CheckBundleTie(doc, g); err != nil {
		return bundle.Grants{}, err
	}
	return g, claimServer(seen, "bundle", g.Server)
}

// checkHostKey holds k to be a host key document for the policy's tenant and for a server of the policy that no earlier
// host key document of the batch is for. A document for a server that the policy does not name is one that the owner
// never saw approved.
func checkHostKey(doc policydoc.Doc, k Document, seen map[string]bool) error {
	if err := checkDocument("a host key document", k, hostreport.NamespaceHostKey); err != nil {
		return err
	}
	kd, err := hostreport.DecodeKeyDoc(k.Msg)
	if err != nil {
		return fmt.Errorf("%w: a host key document: %w", ErrShape, err)
	}
	if err := checkOfPolicy(doc, "a host key document", kd.Tenant, kd.Host); err != nil {
		return err
	}
	return claimServer(seen, "host key document", kd.Host)
}

// checkOfPolicy holds a document, named what in the error, to be of the policy's tenant and for one of the policy's
// servers. It is the 1 place that asks it of a bundle and of a host key document.
func checkOfPolicy(doc policydoc.Doc, what, tenant, server string) error {
	if tenant != doc.Tenant {
		return fmt.Errorf("%w: %s is of tenant %q, and the policy is of %q", ErrShape, what, tenant, doc.Tenant)
	}
	if _, ok := doc.Hosts.Get(server); !ok {
		return fmt.Errorf("%w: %s is for %q, which is not a server of the policy", ErrShape, what, server)
	}
	return nil
}

// claimServer records server in seen, and refuses it when an earlier document of the same kind is for it: a batch signs 1
// document of each kind for a server.
func claimServer(seen map[string]bool, kind, server string) error {
	if seen[server] {
		return fmt.Errorf("%w: a second %s for %q", ErrShape, kind, server)
	}
	seen[server] = true
	return nil
}

// CheckBundleTie holds the grants document g to be the policy's: its tenant, its server and every field that the compile copies
// from the policy, all but `version`, `previous`, `host_cert` and `host_cert_keep`. A host takes a bundle as its quorum, keys
// and CA, so a value that the policy does not name is one that the owner never approved.
func CheckBundleTie(doc policydoc.Doc, g bundle.Grants) error {
	if err := checkOfPolicy(doc, "a bundle", g.Tenant, g.Server); err != nil {
		return err
	}
	host, _ := doc.Hosts.Get(g.Server)
	if name, bad := firstUntied([]tieField{
		{"admin_keys", sameSet(values(g.AdminKeys), mapValues(doc.AdminKeys, func(k policydoc.AdminKey) string { return k.Key }))},
		{"admin_threshold", g.AdminThreshold == doc.AdminThreshold},
		{"recovery_keys", sameKeys(values(g.RecoveryKeys), doc.RecoveryKeys())},
		{"read_keys", sameSet(values(g.ReadKeys), mapValues(doc.ReadKeys, func(k policydoc.ReadKey) string { return k.Key }))},
		{"routine_ca", g.RoutineCA == doc.RoutineCA},
		{"routine_ca_operator", g.RoutineCAOperator == doc.RoutineCAOperator},
		{"narrowing_key", g.NarrowingKey == doc.NarrowingKey},
		{"sync_keys", sameSet(values(g.SyncKeys), values(doc.SyncKeys))},
		{"routine_sync_hours", g.RoutineSyncHours == doc.RoutineSyncHours},
		{"break_glass", sameSet(values(g.BreakGlass), values(doc.BreakGlass))},
		{"expires", g.Expires == doc.Expires},
		{"root_account", g.RootAccount == host.RootAccount},
		{"break_glass_account", g.BreakGlassAccount == wantBreakGlassAccount(doc, host)},
	}); bad {
		return fmt.Errorf("%w: a bundle's %s is not the policy's", ErrShape, name)
	}
	if err := tieDelegations(doc, g); err != nil {
		return err
	}
	if err := tieRoles(doc, host, g); err != nil {
		return err
	}
	if err := tieAgents(doc, g); err != nil {
		return err
	}
	return tieLines(doc, g)
}
