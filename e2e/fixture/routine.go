package fixture

import (
	"crypto/rand"
	"encoding/pem"
	"fmt"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/agentdoc"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	"github.com/tilism-labs/tilism-access/pkg/routinecert"
)

const (
	// RoutineAccount is the account that [RoutineLogin]'s certificate names. It is not [Account], so that the
	// routine line and the admin line of a host take different principals.
	RoutineAccount = "deploy"

	routineAgent = "agent"
	routineRole  = "deploy"
	// routineAskID becomes the certificate's serial. Its first 8 bytes are not 0, which the serial rule refuses.
	routineAskID = "0123456789abcdef0123456789abcdef"
	routineTTL   = 3600
)

// RoutineLogin is the login that the routine CA ca signs for an agent's ask of [RoutineAccount] on server, with the
// certificate that [routinecert.Build] gives. from and command may be empty, which leaves their critical option out of
// the certificate.
func RoutineLogin(ca ssh.Signer, server string, now time.Time, from, command string) (Login, error) {
	r, err := issueRoutine(ca, server, now, from, command)
	return r.login, err
}

type routineIssue struct {
	login Login
	head  policydoc.Doc
	ask   agentdoc.Ask
	cert  *ssh.Certificate
}

func issueRoutine(ca ssh.Signer, server string, now time.Time, from, command string) (routineIssue, error) {
	agent, err := NewKey()
	if err != nil {
		return routineIssue{}, err
	}
	admin, err := NewSigner()
	if err != nil {
		return routineIssue{}, err
	}
	head, err := routineHead(ca.PublicKey(), admin.PublicKey(), agent.PublicKey(), server, now, from, command)
	if err != nil {
		return routineIssue{}, err
	}
	ask, err := routineAsk(server, now, command)
	if err != nil {
		return routineIssue{}, err
	}
	cert, err := routinecert.Build(head, Tenant, ask, now)
	if err != nil {
		return routineIssue{}, fmt.Errorf("fixture: build the routine certificate: %w", err)
	}
	if err := cert.SignCert(rand.Reader, ca); err != nil {
		return routineIssue{}, fmt.Errorf("fixture: sign the routine certificate: %w", err)
	}
	block, err := ssh.MarshalPrivateKey(agent.priv, "")
	if err != nil {
		return routineIssue{}, fmt.Errorf("fixture: marshal the key: %w", err)
	}
	return routineIssue{head: head, ask: ask, cert: cert,
		login: Login{Key: pem.EncodeToMemory(block), Cert: ssh.MarshalAuthorizedKey(cert)}}, nil
}

func routineAsk(server string, now time.Time, command string) (agentdoc.Ask, error) {
	raw, err := canon.Encode(agentdoc.Ask{Account: RoutineAccount, Agent: routineAgent, Host: server, ID: routineAskID, Command: command,
		Tenant: Tenant, TS: unix(now), TTL: routineTTL})
	if err != nil {
		return agentdoc.Ask{}, fmt.Errorf("fixture: encode the ask: %w", err)
	}
	ask, err := agentdoc.DecodeAsk(raw)
	if err != nil {
		return agentdoc.Ask{}, fmt.Errorf("fixture: the ask: %w", err)
	}
	return ask, nil
}

func routineHead(ca, admin, agent ssh.PublicKey, server string, now time.Time, from, command string) (policydoc.Doc, error) {
	// The target's user is the host's break-glass account, which no role may take as its account.
	hosts, err := policydoc.NewEntries(policydoc.Entry[policydoc.Host]{Name: server, Value: policydoc.Host{Target: "breakglass@" + server}})
	if err != nil {
		return policydoc.Doc{}, fmt.Errorf("fixture: hosts: %w", err)
	}
	agents, err := policydoc.NewEntries(policydoc.Entry[policydoc.Agent]{Name: routineAgent, Value: policydoc.Agent{Key: keyLine(agent), From: from}})
	if err != nil {
		return policydoc.Doc{}, fmt.Errorf("fixture: agents: %w", err)
	}
	roles, err := policydoc.NewEntries(policydoc.Entry[policydoc.Role]{Name: routineRole, Value: policydoc.Role{Account: RoutineAccount}})
	if err != nil {
		return policydoc.Doc{}, fmt.Errorf("fixture: roles: %w", err)
	}
	doc := policydoc.Doc{
		Tenant: Tenant, Version: 1, Expires: now.Add(lifespan).Unix(),
		AdminKeys:      policydoc.NewList(policydoc.AdminKey{Key: keyLine(admin), Label: "integration-sshd", Kind: "software"}),
		AdminThreshold: 1,
		RoutineCA:      keyLine(ca), RoutineCAOperator: names.OperatorCustomer,
		Hosts: hosts, Agents: agents, Roles: roles,
		Grants: policydoc.NewList(policydoc.Grant{Who: routineAgent, As: routineRole, On: server, TTL: routineTTL, Command: command}),
	}
	encoded, err := policydoc.Encode(&doc)
	if err != nil {
		return policydoc.Doc{}, fmt.Errorf("fixture: policy: %w", err)
	}
	draft, err := policydoc.ParseDraft(encoded)
	if err != nil {
		return policydoc.Doc{}, fmt.Errorf("fixture: policy: %w", err)
	}
	return draft.DraftDoc(), nil
}
