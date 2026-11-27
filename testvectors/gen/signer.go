package main

import (
	"errors"
	"io/fs"
	"os"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/testvectors"
)

const signerFamily = "signer"

func (g *gen) signerCases() ([]testvectors.SignerEntry, error) {
	cases, err := g.existingSignerCases()
	if err != nil {
		return nil, err
	}
	have := map[string]bool{}
	for _, e := range cases {
		have[e.ID] = true
	}
	rows, err := g.signerRows()
	if err != nil {
		return nil, err
	}
	for _, row := range rows {
		if have[row.id] {
			continue
		}
		e, err := row.entry()
		if err != nil {
			return nil, err
		}
		ctx, err := row.context()
		if err != nil {
			return nil, err
		}
		files := row.files()
		g.writes[signerFamily+"/"+files["stdin"]] = row.stdin
		g.writes[signerFamily+"/"+files["context"]] = ctx
		if row.baseline != nil {
			g.writes[signerFamily+"/"+files["baseline"]] = row.baseline
		}
		if row.bases != nil {
			g.writes[signerFamily+"/"+files["bases"]] = row.bases
		}
		cases = append(cases, e)
	}
	return cases, nil
}

func (g *gen) existingSignerCases() ([]testvectors.SignerEntry, error) {
	fsys := os.DirFS(g.root)
	if _, err := fs.Stat(fsys, signerFamily+"/manifest.json"); errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	cases, err := testvectors.LoadSignerFS(fsys)
	if err != nil {
		return nil, err
	}
	out := make([]testvectors.SignerEntry, len(cases))
	for i, c := range cases {
		out[i] = c.SignerEntry
	}
	return out, nil
}

func (r signerRow) files() map[string]string {
	files := map[string]string{"stdin": "stdin/" + r.id + ".bin", "context": "context/" + r.id + ".json"}
	if r.baseline != nil {
		files["baseline"] = "baseline/" + r.id + ".bin"
	}
	if r.bases != nil {
		files["bases"] = "bases/" + r.id + ".bin"
	}
	return files
}

// context returns the context file of r. A row without held tenants leaves the field out, so that its file is the one
// every case had before the field.
func (r signerRow) context() ([]byte, error) {
	return canon.Encode(testvectors.SignerContext{HeldTenants: canon.NewList(r.held...), Now: signerNow, Role: testvectors.RoleAdmin})
}

func (r signerRow) entry() (testvectors.SignerEntry, error) {
	var pairs []canon.Entry[string]
	for role, path := range r.files() {
		pairs = append(pairs, canon.Entry[string]{Name: role, Value: path})
	}
	files, err := canon.NewEntries(pairs...)
	if err != nil {
		return testvectors.SignerEntry{}, err
	}
	return testvectors.SignerEntry{
		Answer: r.answer, Argv: canon.NewList(r.argv...), Digest: r.digest, Files: files, ID: r.id, Reason: r.reason, Want: r.want,
	}, nil
}
