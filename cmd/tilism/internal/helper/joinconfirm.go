package helper

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"strconv"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/agentdoc"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

const (
	confirmFraming   = "bad read-join-confirm framing"
	confirmAnswer    = "refusing to read a confirmation"
	maxSignature     = 16 << 10
	joinConfirmLimit = (4 + agentdoc.MaxJoinRequest) + (4 + 4 + maxSignature) + 2*(4+agentdoc.NonceSize) + 4 + 4<<20
)

type joinHead struct {
	Tenant  string   `json:"tenant"`
	Version uint64   `json:"version"`
	Hash    hash32   `json:"hash"`
	Lines   []string `json:"lines"`
}

func chunks(b []byte, most int) ([][]byte, bool) {
	var out [][]byte
	for len(b) > 0 {
		if len(out) == most || len(b) < 4 || int64(binary.BigEndian.Uint32(b)) > int64(len(b))-4 {
			return nil, false
		}
		n := 4 + int(binary.BigEndian.Uint32(b))
		out, b = append(out, b[4:n]), b[n:]
	}
	return out, true
}

type joinRun struct {
	request agentdoc.JoinRequest
	n, e    []byte
	head    policydoc.Doc
	hash    hash32
}

func (c *call) verifyJoinRun() (*joinRun, error) {
	parts, ok := chunks(c.Stdin, 5)
	if len(c.Stdin) > joinConfirmLimit || !ok || len(parts) != 5 {
		return nil, refuse(confirmFraming, "stdin is not the 5 chunks of the join request, its signatures, N, E and the head")
	}
	sigs, ok := chunks(parts[1], 2)
	if !ok || len(sigs) != 1 || len(sigs[0]) == 0 || len(sigs[0]) > maxSignature {
		return nil, refuse(confirmFraming, "the join request's chunk of signatures does not hold exactly 1 signature")
	}
	run := &joinRun{n: parts[2], e: parts[3], hash: sha256.Sum256(parts[4])}
	if len(run.n) != agentdoc.NonceSize || len(run.e) != agentdoc.NonceSize {
		return nil, refuse(confirmFraming, "N or E is not 32 bytes")
	}
	r, err := agentdoc.DecodeJoinRequest(parts[0])
	switch {
	case err != nil:
		return nil, refuse(confirmAnswer, "a %s message is malformed: %v", agentdoc.NamespaceJoinRequest, err)
	case !names.LineIsKey(r.Key, c.key):
		return nil, refuse(confirmAnswer, "the join request's key is not this helper's key")
	}
	if _, err := sshsig.Verify([]ssh.PublicKey{c.key}, agentdoc.NamespaceJoinRequest, parts[0], sigs[0]); err != nil ||
		!c.secondGood(sigs[0], parts[0], agentdoc.NamespaceJoinRequest, c.Key) {
		return nil, refuse(confirmAnswer, "the join request's signature does not verify")
	}
	if err := r.CheckReveal(run.n); err != nil {
		return nil, refuse(confirmAnswer, "Commit: %v", err)
	}
	d, err := policydoc.ParseDraft(parts[4])
	if err != nil {
		return nil, refuse(confirmAnswer, "the head is not a policy: %v", err)
	}
	run.request, run.head = r, d.DraftDoc()
	if "sha256:"+hex.EncodeToString(run.hash[:]) != r.Head || run.head.Tenant != r.Tenant || run.head.Version != r.Version {
		return nil, refuse(confirmAnswer, "the head is not the tenant, version and hash that the join request names")
	}
	return run, nil
}

func (c *call) joinHead() (*joinHead, error) {
	run, err := c.verifyJoinRun()
	if err != nil {
		return nil, err
	}
	d := run.head
	return &joinHead{Tenant: d.Tenant, Version: d.Version, Hash: run.hash, Lines: append([]string{tenantSentence(d.Tenant),
		"This device joins the account at version " + strconv.FormatUint(d.Version, 10) + " of its policy."}, keyListing(d, nil)...)}, nil
}

func (c *call) joinConfirm() (map[string]any, error) {
	run, err := c.verifyJoinRun()
	if err != nil {
		return nil, err
	}
	r := run.request
	want, err := agentdoc.ConfirmCode(r.Tenant, r.RequestID, c.key, run.n, run.e, r.Head)
	if err != nil {
		return nil, refuse(confirmAnswer, "Commit: %v", err)
	}
	var code string
	if c.Scanned != nil {
		code, _, err = agentdoc.ReadPayload(c.Scanned, agentdoc.PayloadWant{Flow: agentdoc.FlowDeviceSignin,
			RunID: r.RequestID, Kind: agentdoc.KindConfirm})
		if err != nil {
			// A refused payload asks again, so the owner reads it: it says what the scan is in plain words, without
			// agentdoc's prefix.
			why := err.Error()
			if what, ok := strings.CutPrefix(why, agentdoc.ErrPayload.Error()+": it is "); ok {
				why = "the scan is " + what
			}
			return map[string]any{"payload": why}, nil
		}
	} else if code, err = agentdoc.ReadCode(c.Typed); err != nil {
		return map[string]any{"typo": "the typed code is not 8 characters of the code's alphabet"}, nil //nolint:nilerr // a typo asks again (signer.md, "`read-join-confirm`", step 5), so it is an answer
	}
	if code != want {
		return map[string]any{"differs": true}, nil
	}
	return map[string]any{"matches": code}, nil
}

func keyListing(d policydoc.Doc, mark func(policydoc.AdminKey) string) []string {
	var admins, recovery, readers []string
	for _, a := range d.AdminKeys.All() {
		named := escape(a.Label) + " (" + fingerprint(parsedKey(a.Key)) + ")"
		if a.Kind == policydoc.KindRecovery {
			if mark != nil {
				named = escape(a.Label) + " (" + fingerprint(parsedKey(a.Key)) + ", " + mark(a) + ")"
			}
			recovery = append(recovery, named)
		} else {
			admins = append(admins, named)
		}
	}
	for _, r := range d.ReadKeys.All() {
		seal := "no seal key"
		if r.SealKey != "" {
			seal = "seal key " + sealFingerprint(r.SealKey)
		}
		readers = append(readers, escape(r.Device)+" ("+fingerprint(parsedKey(r.Key))+", "+seal+")")
	}
	line := "The key list names the admin keys " + sentenceList(admins)
	if len(readers) > 0 {
		line += " and the read keys of the devices " + sentenceList(readers)
	}
	lines := []string{line + "."}
	if len(recovery) > 0 {
		lines = append(lines, "It also names the recovery keys "+sentenceList(recovery)+".")
	}
	return lines
}
