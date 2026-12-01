package bundle

import (
	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

// checkAgentsPair accepts p, the last pair of a request that fails check 4, only as the record that revokes the keys of
// agents the change removes. Each entry must be an agent's baseline key that no key field of the policy holds and no
// bundle of next lists, so the pair ends only a key that no server keeps.
func checkAgentsPair(in CarryInput, p Revocation) error {
	if err := checkOwnerRecord(in.Change.Tenant, p); err != nil {
		return err
	}
	if p.Scope != scopeTenant {
		return refuse(ErrInvalid, "a pair of agents is of tenant scope, and this one is of scope %s", quote([]byte(p.Scope)))
	}
	if p.Retire.Len() > 0 {
		return refuse(ErrInvalid, "a pair of agents holds no retire")
	}
	keys, err := agentPairKeys(p)
	if err != nil {
		return err
	}
	listed, err := listedByBundles(in.Servers)
	if err != nil {
		return err
	}
	agents := agentsByKey(in.Change.HeadKeys.Agents)
	named := namedByBases(in.Servers)
	inPolicy := secretsOf(in.Change.PolicyKeys)
	for i, k := range keys {
		name, ok := agents[string(k.Marshal())]
		switch {
		case !ok:
			return refuse(ErrInvalid, "add[%d] is on no key of an agent of the baseline", i)
		case !named[name]:
			return refuse(ErrInvalid, "add[%d] is on the key of agent %s, which no base lists", i, quote([]byte(name)))
		case inPolicy[sshsig.SecretID(k)]:
			return refuse(ErrInvalid, "add[%d] is on a key whose secret a key field of the policy holds", i)
		case listed.agents[name]:
			return refuse(ErrInvalid, "add[%d] is on the key of agent %s, which a bundle still lists", i, quote([]byte(name)))
		case listed.secrets[sshsig.SecretID(k)]:
			return refuse(ErrInvalid, "add[%d] is on a key whose secret a bundle still lists", i)
		}
	}
	return nil
}

// secretsOf is the set of the secrets of keys ([sshsig.SecretID]), in which a key and its FIDO twin are 1 member.
func secretsOf(keys []ssh.PublicKey) map[string]bool {
	secrets := make(map[string]bool, len(keys))
	for _, k := range keys {
		secrets[sshsig.SecretID(k)] = true
	}
	return secrets
}

// agentPairKeys are the keys of p's entries, which must all be key entries. A key that does not read is the sign of
// another shape of entry.
func agentPairKeys(p Revocation) ([]ssh.PublicKey, error) {
	keys := make([]ssh.PublicKey, 0, p.Add.Len())
	for _, e := range p.Add.All() {
		if k, err := names.KeyLine(e.Key); err == nil {
			keys = append(keys, k)
		}
	}
	if len(keys) != p.Add.Len() {
		return nil, refuse(ErrInvalid, "a pair of agents holds only key entries, and this one holds %d that are not", p.Add.Len()-len(keys))
	}
	return keys, nil
}

// agentsByKey maps the wire form of each key of the agents of baseline to the name of the agent that holds it. A policy
// holds no key twice, so each key has 1 agent.
func agentsByKey(baseline Entries[Agent]) map[string]string {
	byKey := map[string]string{}
	for a := range baseline.All() {
		for _, k := range keysOf(a.Value.Keys) {
			byKey[string(k.Marshal())] = a.Name
		}
	}
	return byKey
}

func namedByBases(servers []CarryServer) map[string]bool {
	named := map[string]bool{}
	for _, s := range servers {
		if s.Head == nil {
			continue
		}
		for a := range s.Head.Agents.All() {
			named[a.Name] = true
		}
	}
	return named
}

type bundleListing struct {
	agents  map[string]bool
	secrets map[string]bool
}

// listedByBundles is what the request's bundles list together. It refuses a server of next that the request carries no
// bundle for, since that server's base would then stand for what the policy says of it.
func listedByBundles(servers []CarryServer) (bundleListing, error) {
	agents := map[string]bool{}
	var keys []ssh.PublicKey
	for _, s := range servers {
		if !s.InNext {
			continue
		}
		if !s.Bundled || s.Next == nil {
			return bundleListing{}, refuse(ErrInvalid, "the request carries no bundle for server %s of the policy", quote([]byte(s.Name)))
		}
		for a := range s.Next.Agents.All() {
			agents[a.Name] = true
		}
		keys = append(keys, documentKeys(*s.Next)...)
	}
	return bundleListing{agents: agents, secrets: secretsOf(keys)}, nil
}
