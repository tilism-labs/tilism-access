package main

import (
	"bytes"
	"strings"
	"time"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	"github.com/tilism-labs/tilism-access/pkg/readauth"
	"github.com/tilism-labs/tilism-access/pkg/svc"
	"github.com/tilism-labs/tilism-access/testvectors"
)

const closureFamily = "closure"

const closureOtherTenant = "5e2f0c1d-8a3b-4f6e-b7c9-1d2e3f4a5b6c"

var closureAnchorKeys = []string{"ed25519", "ecdsa-p256"}

const (
	closureStoredHead   = "stored/head.json"
	closureStoredAnchor = "stored/anchor.json"
)

type closureCase struct {
	id, stored, reason string
	doc                []byte
}

type closureKit struct {
	err error
	now time.Time
	aud string
}

func (k *closureKit) fail(err error) {
	if k.err == nil && err != nil {
		k.err = err
	}
}

func (k *closureKit) payload(aud string, named readauth.Named) []byte {
	doc, err := readauth.ClosurePayload(aud, named, k.now)
	k.fail(err)
	return doc
}

func (k *closureKit) unchecked(v any) []byte {
	doc, err := canon.Encode(v)
	k.fail(err)
	return doc
}

func (k *closureKit) audience(tenant string) string {
	s, err := svc.New(testvectors.ClosureServiceURL, testvectors.ClosureServicePin, "", "")
	k.fail(err)
	if s == nil {
		return ""
	}
	aud, err := readauth.Audience(tenant, s)
	k.fail(err)
	return aud
}

var (
	closureHead     = readauth.Named{Head: "sha256:" + strings.Repeat("cd", 32), Version: 7}
	closurePrevious = readauth.Named{Head: "sha256:" + strings.Repeat("cc", 32), Version: 6}
)

func (g *gen) closureCases() ([]*rec, error) {
	k := &closureKit{now: time.Unix(testvectors.ClosureNow, 0)}
	k.aud = k.audience(testvectors.ClosureTenant)
	lines := make([]string, len(closureAnchorKeys))
	for i, name := range closureAnchorKeys {
		_, pub, err := g.readKey(name)
		if err != nil {
			return nil, err
		}
		lines[i] = string(bytes.TrimSpace(pub))
	}
	anchor, err := readauth.NamedAnchor(policydoc.Anchor{Keys: lines, Threshold: 1})
	if err != nil {
		return nil, err
	}
	head := readauth.ClosureClaims{Aud: k.aud, Exp: k.now.Unix() + int64(readauth.Life/time.Second), Head: closureHead.Head, Iat: k.now.Unix(), Version: closureHead.Version}
	life301 := head
	life301.Exp = head.Iat + 301
	bothForms := head
	bothForms.Anchor = anchor.Anchor
	type withKey struct {
		Aud     string `bundle:"aud"`
		Exp     int64  `bundle:"exp"`
		Head    string `bundle:"head"`
		Iat     int64  `bundle:"iat"`
		Key     string `bundle:"key"`
		Version uint64 `bundle:"version"`
	}
	cases := []closureCase{
		{"closure-accept-head", closureStoredHead, "", k.payload(k.aud, closureHead)},
		{"closure-accept-anchor", closureStoredAnchor, "", k.payload(k.aud, anchor)},
		{"closure-refuse-unknown-field", closureStoredHead, "Malformed", k.unchecked(&withKey{Aud: head.Aud, Exp: head.Exp, Head: head.Head, Iat: head.Iat,
			Key: anchor.Anchor[0], Version: head.Version})},
		{"closure-refuse-life-301", closureStoredHead, "Malformed", k.unchecked(&life301)},
		{"closure-refuse-both-forms", closureStoredHead, "Malformed", k.unchecked(&bothForms)},
		{"closure-refuse-other-tenant", closureStoredHead, "Audience", k.payload(k.audience(closureOtherTenant), closureHead)},
		{"closure-refuse-previous-head", closureStoredHead, "Head", k.payload(k.aud, closurePrevious)},
		{"closure-refuse-anchor-missing-key", closureStoredAnchor, "Head", k.payload(k.aud, readauth.Named{Anchor: anchor.Anchor[:1]})},
	}
	g.writes[closureFamily+"/"+closureStoredHead] = k.unchecked(&testvectors.ClosureStored{Head: closureHead.Head, Version: closureHead.Version})
	g.writes[closureFamily+"/"+closureStoredAnchor] = k.unchecked(&testvectors.ClosureStored{Anchor: anchor.Anchor})
	if k.err != nil {
		return nil, k.err
	}
	recs := make([]*rec, 0, len(cases))
	for _, c := range cases {
		msg := "msg/" + c.id + ".json"
		g.writes[closureFamily+"/"+msg] = c.doc
		r := &rec{id: c.id, source: testvectors.SourceAuthored, want: testvectors.Accept, reason: c.reason,
			files: map[string]string{"msg": msg, testvectors.ClosureStoredRole: c.stored}}
		if c.reason != "" {
			r.want = testvectors.Refuse
		}
		recs = append(recs, r)
	}
	return recs, nil
}
