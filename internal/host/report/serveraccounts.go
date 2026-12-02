package report

import (
	"slices"

	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/hostreport"
)

const maxServerAccounts = 64

// ServerAccounts is what the host read of its user database for the applied report's server_accounts: the listed
// accounts, whether the name service has a source that it can't list, and the render's judgement of the accounts that
// the host service created.
type ServerAccounts struct {
	Listed []string
	// Unlisted is that the name service has a source that it can't list, so the server may have accounts that Listed
	// lacks.
	Unlisted bool
	// Created is the render's judgement of an account that the host service created, so the report lists exactly the
	// accounts that get no routine line. It must not be nil.
	Created func(name string) bool
}

// withServerAccounts is r with the cap server-accounts and the server accounts fields of s in place of r's, and none of
// them when s is nil, a database the host could not read. It is the 1 place that gives the cap, so the list is always of a
// read that the report's ts follows.
func withServerAccounts(r hostreport.AppliedReport, s *ServerAccounts) hostreport.AppliedReport {
	caps := without(r.Caps, func(c string) bool { return c == hostreport.CapServerAccounts })
	r.ServerAccounts, r.ServerAccountsCut = bundle.List[string]{}, false
	if s != nil {
		var accounts []string
		accounts, r.ServerAccountsCut = s.fields()
		caps, r.ServerAccounts = append(caps, hostreport.CapServerAccounts), bundle.NewList(accounts...)
	}
	r.Caps = bundle.NewList(caps...)
	return r
}

// fields are the server_accounts and server_accounts_cut of s: the accounts of Listed that the host service did not
// create, other than root and non-account names, in ascending byte order. Past maxServerAccounts they are the lowest
// that many and cut is set, as it is when Unlisted.
func (s ServerAccounts) fields() (accounts []string, cut bool) {
	for _, a := range s.Listed {
		if a != names.RootAccount && names.ValidAccount(a) && !s.Created(a) {
			accounts = append(accounts, a)
		}
	}
	slices.Sort(accounts)
	if len(accounts) > maxServerAccounts {
		return accounts[:maxServerAccounts], true
	}
	return accounts, s.Unlisted
}
