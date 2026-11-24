package main

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/testvectors"
)

const pushFamily = "push"

// The push caps hold the corpus and no host code. A case at the cap and a case 1 byte over it hold the host to these
// numbers.
const (
	pushCap           = 8_912_912
	maxPushLines      = 16
	grantsLineCap     = 5_680_077
	revocationLineCap = 175_053
)

type pushEnvelope struct {
	Body  pushBody `bundle:"body"`
	Build string   `bundle:"build"`
	Kind  string   `bundle:"kind"`
	V     uint64   `bundle:"v"`
}

type pushBody struct {
	Object string   `bundle:"object,omitempty"`
	Sigs   []string `bundle:"sigs,omitempty"`
}

type pushRow struct {
	id     string
	raw    []byte
	want   string
	reason string
	lines  []testvectors.PushLine
}

// pushKit keeps the first error and returns an empty line after it, so that a row reads as the push it makes and the
// error is read once.
type pushKit struct{ err error }

func (k *pushKit) fail(format string, a ...any) {
	if k.err == nil {
		k.err = fmt.Errorf(format, a...)
	}
}

func (k *pushKit) line(env pushEnvelope) []byte {
	raw, err := canon.Encode(env)
	if err != nil {
		k.fail("push envelope: %w", err)
	}
	return raw
}

func (k *pushKit) signed(kind, build string, object, sig []byte) []byte {
	enc := base64.StdEncoding.EncodeToString
	return k.line(pushEnvelope{Body: pushBody{Object: enc(object), Sigs: []string{enc(sig)}}, Build: build, Kind: kind, V: 1})
}

func (k *pushKit) sized(kind string, size int) (line, object []byte) {
	at := func(triplets, extra int) ([]byte, []byte) {
		obj := make([]byte, 3+3*triplets)
		env := pushEnvelope{Body: pushBody{Object: base64.StdEncoding.EncodeToString(obj)}, Build: strings.Repeat("b", 1+extra), Kind: kind, V: 1}
		return k.line(env), obj
	}
	least, _ := at(0, 0)
	if size < len(least) {
		k.fail("a line of %d bytes is under the %d of the least envelope", size, len(least))
		return nil, nil
	}
	spare := size - len(least)
	triplets, extra := spare/4, spare%4
	if extra == 0 && triplets > 0 {
		triplets, extra = triplets-1, 4
	}
	line, object = at(triplets, extra)
	if len(line) != size {
		k.fail("the line has %d bytes, want %d", len(line), size)
	}
	return line, object
}

func pushOf(lines ...[]byte) []byte {
	var raw []byte
	for _, l := range lines {
		raw = append(append(raw, l...), '\n')
	}
	return raw
}

func readLine(kind string, object []byte) testvectors.PushLine {
	sum := sha256.Sum256(object)
	return testvectors.PushLine{Hash: "sha256:" + hex.EncodeToString(sum[:]), Kind: kind}
}

func unreadLine(reason string) testvectors.PushLine { return testvectors.PushLine{Reason: reason} }

func pushRows(revoke, grants documentOf) ([]pushRow, error) {
	k := &pushKit{}
	rev := func(build string) []byte { return k.signed(testvectors.KindRevocation, build, revoke.msg, revoke.sig) }
	grant := k.signed(testvectors.KindGrants, "v0.1.0", grants.msg, grants.sig)
	revRead, grantRead := readLine(testvectors.KindRevocation, revoke.msg), readLine(testvectors.KindGrants, grants.msg)

	many := func(n int) (lines [][]byte, outcomes []testvectors.PushLine) {
		for i := range n {
			lines, outcomes = append(lines, rev(fmt.Sprintf("v0.1.%d", i))), append(outcomes, revRead)
		}
		return lines, outcomes
	}
	// amid is a push of a revocation, the bad line and a grants document, so that a line that is not read holds back the
	// ones on both sides of it.
	amid := func(id string, bad []byte, reason string) pushRow {
		return pushRow{id: id, raw: pushOf(rev("v0.1.0"), bad, grant), want: testvectors.Accept,
			lines: []testvectors.PushLine{revRead, unreadLine(reason), grantRead}}
	}
	enc := base64.StdEncoding.EncodeToString
	syncLine := k.signed("sync", "v0.1.0", revoke.msg, revoke.sig)
	versionTwo := k.line(pushEnvelope{Body: pushBody{Object: enc(revoke.msg)}, Build: "v0.1.0", Kind: testvectors.KindRevocation, V: 2})
	lineBreak := k.line(pushEnvelope{Body: pushBody{Object: "AAAA\nAAAA"}, Build: "v0.1.0", Kind: testvectors.KindRevocation, V: 1})
	build129 := k.signed(testvectors.KindRevocation, strings.Repeat("b", 129), revoke.msg, revoke.sig)
	overCap, _ := k.sized(testvectors.KindRevocation, revocationLineCap+1)
	atCap, atCapObject := k.sized(testvectors.KindRevocation, revocationLineCap)
	// 2 lines of grants that are each within their cap and together 1 byte over the push's, so that only the size refuses
	// the push.
	big, _ := k.sized(testvectors.KindGrants, grantsLineCap)
	rest, _ := k.sized(testvectors.KindGrants, pushCap+1-len(big)-2)

	sixteen, sixteenRead := many(maxPushLines)
	seventeen, _ := many(maxPushLines + 1)
	example := rev("v0.1.0")
	if k.err != nil {
		return nil, k.err
	}
	return []pushRow{
		{id: "accept-spec-example", raw: pushOf(example), want: testvectors.Accept, lines: []testvectors.PushLine{revRead}},
		{id: "accept-revocation-then-grants", raw: pushOf(example, grant), want: testvectors.Accept, lines: []testvectors.PushLine{revRead, grantRead}},
		{id: "accept-16-lines", raw: pushOf(sixteen...), want: testvectors.Accept, lines: sixteenRead},
		{id: "accept-line-at-cap", raw: pushOf(atCap), want: testvectors.Accept, lines: []testvectors.PushLine{readLine(testvectors.KindRevocation, atCapObject)}},
		amid("accept-line-sync-kind", syncLine, "Kind"),
		amid("accept-line-version-2", versionTwo, "Version"),
		amid("accept-line-over-cap", overCap, "Cap"),
		amid("accept-line-no-envelope", nil, "Canonical"),
		amid("accept-line-base64-line-break", lineBreak, "Base64"),
		amid("accept-line-build-129", build129, "Build"),
		{id: "refuse-empty", want: testvectors.Refuse, reason: "Empty"},
		{id: "refuse-no-final-lf", raw: example, want: testvectors.Refuse, reason: "NoFinalLF"},
		{id: "refuse-17-lines", raw: pushOf(seventeen...), want: testvectors.Refuse, reason: "Lines"},
		{id: "refuse-over-size", raw: pushOf(big, rest), want: testvectors.Refuse, reason: "Size"},
	}, nil
}

type documentOf struct{ msg, sig []byte }

func (g *gen) pushCases(bundle []*rec) ([]testvectors.PushEntry, error) {
	docs := map[string]documentOf{}
	for _, r := range bundle {
		docs[r.id] = documentOf{msg: r.msg, sig: r.sig}
	}
	revoke, grants := docs["revoke-narrowing-accept"], docs["grants-accept-base"]
	if len(revoke.msg) == 0 || len(grants.msg) == 0 {
		return nil, fmt.Errorf("the bundle family lacks revoke-narrowing-accept or grants-accept-base, which the push family holds")
	}
	rows, err := pushRows(revoke, grants)
	if err != nil {
		return nil, err
	}
	entries := make([]testvectors.PushEntry, 0, len(rows))
	for _, row := range rows {
		file := "push/" + row.id + ".bin"
		files, err := canon.NewEntries(canon.Entry[string]{Name: "push", Value: file})
		if err != nil {
			return nil, err
		}
		g.writes[pushFamily+"/"+file] = row.raw
		entries = append(entries, testvectors.PushEntry{Files: files, ID: row.id, Lines: canon.NewList(row.lines...), Reason: row.reason, Want: row.want})
	}
	return entries, nil
}
