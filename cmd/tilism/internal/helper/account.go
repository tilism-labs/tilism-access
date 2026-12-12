package helper

import (
	"bytes"
	"encoding/hex"
	"errors"
	"strconv"
	"strings"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	"github.com/tilism-labs/tilism-access/pkg/readauth"
)

type provider struct{ name, one string }

var providers = map[string]provider{
	names.MethodApple: {"Apple", "an Apple account"}, names.MethodGitHub: {"GitHub", "a GitHub account"},
	names.MethodGoogle: {"Google", "a Google account"}, names.MethodPasskey: {"passkey", "a passkey"},
}

const appleRelay = "@privaterelay.appleid.com"

func describeMethodChange(c *call, m message) (*decoded, error) {
	ch, err := readauth.ParseMethodChange(m.message)
	if err != nil {
		return nil, malformed(m.namespace, err.Error())
	}
	times, err := c.window(m.namespace, ch.Iat, ch.Exp)
	if err != nil {
		return nil, err
	}
	head, err := storedPolicy(c.Policy)
	if err != nil {
		return nil, err
	}
	tenant, aud, err := audience(m.namespace, ch.Aud)
	if err != nil {
		return nil, err
	}
	open, err := c.holdTenant(m.namespace, tenant, head)
	if err != nil {
		return nil, err
	}
	p := providers[ch.Provider]
	var values []string
	var rows []detail
	line, class := "Turn off sign-in with Google, GitHub and Apple for your console", narrows
	switch ch.Op {
	case readauth.OpEnableProviders:
		line, class = "Turn on sign-in with Google, GitHub and Apple for your console", widens
	case readauth.OpAdd:
		line, class = "Let "+p.one+" sign in to your console", widens
	case readauth.OpRemove:
		line = "Stop " + p.one + " signing in to your console"
	}
	switch {
	case ch.Provider == names.MethodPasskey:
		values = []string{"The passkey has no email or login.", "Your coordination service registered this passkey and reports it."}
		rows = []detail{{"provider", p.name}, {"credential ID", escape(ch.Credential)}, {"key hash", escape(ch.KeyHash)}}
	case ch.Provider != "":
		account := "The account at " + p.name + " has no email or login."
		if ch.Email != "" {
			account = "The account is " + escape(ch.Email) + " at " + p.name + "."
		} else if ch.Login != "" {
			account = "The account is @" + escape(ch.Login) + " at " + p.name + "."
		}
		values = []string{account}
		if ch.Provider == names.MethodApple && strings.HasSuffix(strings.ToLower(ch.Email), appleRelay) {
			values = append(values, "This is a relay address that hides the real one. Check it against the relay addresses in your Apple ID settings.")
		}
		values = append(values, p.name+" verified this account, as your coordination service reports it.")
		rows = []detail{{"provider", p.name}, {"subject", escape(ch.Subject)}}
	}
	if open != "" {
		values = append([]string{open}, values...)
	}
	lines, reason := order(nil, []headline{newHeadline("op", p.name, 0, class, line)})
	rows = append(append(append(rows, detail{"change ID", ch.Change}), aud...), times...)
	return signed(m, description{Reason: reason, Kind: "Sign-in method change", Headlines: lines,
		Change: strings.Join(values, " "), Details: rows}), nil
}

type signUpClaims struct {
	AdminKeys    []string `bundle:"admin_keys"`
	Aud          string   `bundle:"aud"`
	CodeHash     string   `bundle:"code_hash"`
	ReadKeys     []string `bundle:"read_keys"`
	RecoveryKeys []string `bundle:"recovery_keys"`
	Threshold    int64    `bundle:"threshold"`
}

var signUpLimits = canon.Limits{MaxBytes: 48 << 10, MaxDepth: 2, MaxKey: 13, MaxString: 2048, MaxEntries: 16,
	MaxValues: 31, MaxHeld: 48 << 10}

// describeSignUp reads the claims and has readauth.SignUpPayload write them again, so that they pass every rule of its
// maker and are its 1 spelling.
func describeSignUp(c *call, m message) (*decoded, error) {
	var s signUpClaims
	_, err := canon.Decode(m.message, signUpLimits, &s)
	if err == nil {
		var again []byte
		again, err = readauth.SignUpPayload(s.Aud, s.CodeHash, s.AdminKeys, s.ReadKeys, s.RecoveryKeys, int(s.Threshold))
		if err == nil && !bytes.Equal(again, m.message) {
			err = errors.New("the claims are not in their 1 spelling")
		}
	}
	if err != nil {
		return nil, malformed(m.namespace, err.Error())
	}
	mine := false
	for _, a := range s.AdminKeys {
		mine = mine || names.LineIsKey(a, c.key)
	}
	if !mine {
		return nil, malformed(m.namespace, "this key is not an admin key of the account that the sign-up makes")
	}
	service, pin, _ := strings.Cut(s.Aud, " ")
	if !isOrigin(service) {
		return nil, malformed(m.namespace, "the audience is not a service URL and a pin")
	}
	admins := counted(len(s.AdminKeys), "admin key", "admin keys")
	rows := []detail{{"service", escape(service)}, {"pin", escape(pin)}, {"code hash", escape(s.CodeHash)},
		{"threshold", strconv.FormatInt(s.Threshold, 10) + " of " + admins}}
	var open []string
	for _, role := range []struct {
		name  string
		lines []string
	}{{"admin key", s.AdminKeys}, {"read key", s.ReadKeys}, {"recovery key", s.RecoveryKeys}} {
		for _, line := range role.lines {
			k := parsedKey(line)
			comment := "no comment"
			if f := strings.SplitN(line, " ", 3); len(f) == 3 {
				comment = escape(f[2])
			}
			open = append(open, strings.ToUpper(role.name[:1])+role.name[1:]+" "+fingerprint(k)+".")
			rows = append(rows, detail{role.name, fingerprint(k) + ", " + k.Type() + ", " + comment})
		}
	}
	line := "Make a new account with " + admins
	return signed(m, description{Reason: reasonOf(line, 1), Kind: "Sign-up", Headlines: []string{line},
		Change: strings.Join(open, " "), Details: rows}), nil
}

var closureWarnings = []string{
	"Everything that the coordination service holds for the account is deleted at once, and it can't be undone",
	"Each sign-in identity becomes free for a new sign-up",
	"Servers keep the access that they hold, because nothing tells them, so remove each server first",
}

func describeClosure(c *call, m message) (*decoded, error) {
	cl, err := readauth.ParseClosure(m.message)
	if err != nil {
		return nil, malformed(m.namespace, err.Error())
	}
	claims := cl.Claims()
	if len(claims.Anchor) > 0 {
		return nil, malformed(m.namespace, "it names the account's anchor, so publish a first policy on this device first")
	}
	times, err := c.window(m.namespace, claims.Iat, claims.Exp)
	if err != nil {
		return nil, err
	}
	head, err := storedPolicy(c.Policy)
	if err != nil {
		return nil, err
	}
	if head == nil {
		return nil, malformed(m.namespace, "this device holds no policy, so it can't show what the closure deletes")
	}
	tenant, aud, err := audience(m.namespace, claims.Aud)
	if err != nil {
		return nil, err
	}
	if _, err := c.holdTenant(m.namespace, tenant, head); err != nil {
		return nil, err
	}
	hash := "sha256:" + hex.EncodeToString(c.Policy.Hash[:])
	switch {
	case claims.Version != head.Version || claims.Head != hash:
		return nil, malformed(m.namespace, "it names another policy head than the stored one")
	case errors.Is(policydoc.ClosureShortfall(*head, nil), policydoc.ErrCannotClose):
		return nil, malformed(m.namespace, "the stored policy has fewer closing keys than its threshold, so add a device first")
	}
	devices := 0
	for _, a := range head.AdminKeys.All() {
		for _, r := range head.ReadKeys.All() {
			if a.Kind != policydoc.KindRecovery && r.Device == a.Label {
				devices++
				break
			}
		}
	}
	lines := []string{"Close your account at the coordination service",
		"Your policy holds " + counted(head.Hosts.Len(), "server", "servers"),
		"Your policy holds " + counted(head.Agents.Len(), "agent", "agents"),
		"Your policy holds " + counted(devices, "owner device", "owner devices")}
	lines = append(lines, closureWarnings...)
	need := strconv.FormatUint(head.AdminThreshold, 10) + " of " + strconv.Itoa(len(policydoc.ClosureKeys(*head))) +
		" admin keys that are neither recovery keys nor key files"
	return signed(m, description{Reason: reasonOf(lines[0], len(lines)), Kind: "Account closure", Headlines: lines,
		Change: tenantSentence(tenant) + " This closes policy version " + strconv.FormatUint(head.Version, 10) +
			" (" + hash + ").", Details: append(append([]detail{{"signatures needed", need}}, aud...), times...)}), nil
}
