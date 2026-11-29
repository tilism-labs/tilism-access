package render

import (
	"bytes"
	"cmp"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
)

// maxExpiry is 9999-12-30T23:59:59Z, a day short of the last 4-digit year, so that expiry-time has 4 digits of year in
// every zone, UTC+14 included. A line that ends later ends here.
const maxExpiry = 253402214399

const expiryMargin = time.Hour

// expiryTime is the expiry-time value for a line that ends at end, or "" for 0, as YYYYMMDDHHMMSS in the host's local time
// with no `Z`, because OpenSSH 8.2 skips a line whose value has a `Z`. It is [expiryMargin] early, since a repeated
// clock-change hour can be read up to 1 hour late.
func expiryTime(end int64, zone *time.Location) string {
	if end <= 0 {
		return ""
	}
	return time.Unix(min(end, maxExpiry), 0).Add(-expiryMargin).In(zone).Format("20060102150405")
}

func items[T any](l bundle.List[T]) []T {
	out := make([]T, 0, l.Len())
	for _, v := range l.All() {
		out = append(out, v)
	}
	return out
}

// keyLine writes the key of line as 1 authorized_keys line with options before it. The key is the parsed one, written
// again as ssh writes it, so an option or any other text of line cannot reach the file.
func keyLine(options, line string) (string, error) {
	k, err := names.KeyLine(line)
	if err != nil {
		return "", err
	}
	s := strings.TrimSuffix(string(ssh.MarshalAuthorizedKey(k)), "\n")
	if parts := strings.SplitN(line, " ", 3); len(parts) == 3 {
		s += " " + parts[2]
	}
	if options != "" {
		s = options + " " + s
	}
	return s + "\n", nil
}

func (r *renderer) zone() *time.Location { return cmp.Or(r.in.Zone, time.Local) }

// caRestrict starts the options of every cert-authority line of a CA that the owner does not hold, so that the line denies a certificate's
// permit-* extensions itself, and pty turns the terminal back on. restrict comes first because sshd reads options in order, and an option after it
// can turn a feature back on.
const caRestrict = "restrict,pty,"

// caOptions holds each value to its grammar, since it is written inside quotes.
func (r *renderer) caOptions(principals []string, end int64, command, from string) (string, error) {
	for _, p := range principals {
		if !names.ValidPrincipal(p) {
			return "", fmt.Errorf("render: principal %q is not a principal", p)
		}
	}
	if !names.ValidLineCommand(command) || from != "" && !names.ValidLineFrom(from) {
		return "", fmt.Errorf("render: the command %q or the addresses %q of a bounded line are outside their grammar", command, from)
	}
	o := `cert-authority,principals="` + strings.Join(principals, ",") + `"`
	if t := expiryTime(end, r.zone()); t != "" {
		o += `,expiry-time="` + t + `"`
	}
	if command != "" {
		o += `,command="` + command + `"`
	}
	if from != "" {
		o += `,from="` + from + `"`
	}
	return o, nil
}

// MaxKeysFile is the most bytes of 1 account's keys file that the host signer reads, which bounds the signer's memory. A
// reader refuses a larger file and never cuts it, and [HasBoundedLine] is false for one.
const MaxKeysFile = 8 << 20

// HasBoundedLine reports whether keysFile holds the line that [caOptions] writes for ca as the CA of 1 principal that
// forces command. A line that names other principals or another command, or a line of another CA, is not it.
func HasBoundedLine(keysFile []byte, ca ssh.PublicKey, principal, command string) bool {
	if len(keysFile) > MaxKeysFile {
		return false
	}
	for {
		// ParseAuthorizedKey skips a line that it cannot read, and fails only when no line is left.
		key, _, options, rest, err := ssh.ParseAuthorizedKey(keysFile)
		if err != nil {
			return false
		}
		if bytes.Equal(key.Marshal(), ca.Marshal()) && boundedOptions(options, principal, command) {
			return true
		}
		keysFile = rest
	}
}

func boundedOptions(options []string, principal, command string) bool {
	head := []string{"restrict", "pty", "cert-authority", `principals="` + principal + `"`}
	if len(options) < len(head) || !slices.Equal(options[:len(head)], head) {
		return false
	}
	rest := options[len(head):]
	// boundedLines skips a line that has ended, so every line that render writes has an expiry-time.
	if len(rest) == 0 || !strings.HasPrefix(rest[0], `expiry-time="`) {
		return false
	}
	rest = rest[1:]
	if command != "" {
		if len(rest) == 0 || rest[0] != `command="`+command+`"` {
			return false
		}
		rest = rest[1:]
	}
	if len(rest) > 0 && strings.HasPrefix(rest[0], `from="`) {
		rest = rest[1:]
	}
	return len(rest) == 0
}

func (r *renderer) keysFiles() error {
	accounts := r.accountNames()
	for _, name := range accounts {
		if !names.ValidAccount(name) {
			return fmt.Errorf("render: account name %q is not an account name", name)
		}
	}
	for _, name := range accounts {
		var b strings.Builder
		for _, write := range []func(string, *strings.Builder) error{r.adminLines, r.routineLines, r.boundedLines, r.breakGlassLines} {
			if err := write(name, &b); err != nil {
				return fmt.Errorf("account %s: %w", name, err)
			}
		}
		r.add(KeysDir+"/"+name, b.String())
	}
	return nil
}

// BreakGlassAccount is the account that carries g's emergency keys: the owner's own account on a host that has a root
// account, and root on a host that logs root in.
func BreakGlassAccount(g bundle.Grants) string {
	return cmp.Or(g.BreakGlassAccount, names.RootAccount)
}

func (r *renderer) breakGlassAccount() string { return BreakGlassAccount(r.g) }

func (r *renderer) routineKeys() []string {
	if r.g.RoutineCA == "" {
		return nil
	}
	return []string{r.g.RoutineCA}
}

func (r *renderer) accountNames() []string {
	var out []string
	for e := range r.g.Accounts.All() {
		out = append(out, e.Name)
	}
	if r.g.BreakGlass.Len() > 0 && !slices.Contains(out, r.breakGlassAccount()) {
		out = append(out, r.breakGlassAccount())
	}
	sort.Strings(out)
	return out
}

func caLines(b *strings.Builder, options string, keys []string) error {
	for _, k := range keys {
		l, err := keyLine(options, k)
		if err != nil {
			return err
		}
		b.WriteString(l)
	}
	return nil
}

// adminLines trust the admin keys as CAs for the account's admin principals, with no end, because expiry takes away
// routine and delegated access only.
func (r *renderer) adminLines(name string, b *strings.Builder) error {
	a, _ := r.g.Accounts.Get(name)
	if a.AdminPrincipals.Len() == 0 {
		return nil
	}
	o, err := r.caOptions(items(a.AdminPrincipals), 0, "", "")
	if err != nil {
		return err
	}
	return caLines(b, o, items(r.g.AdminKeys))
}

// routineLines give the routine CA 1 line for each end of [bundle.Grants.RoutinePrincipalsAt], so that a delegate's
// principals end with the delegation even if apply has stopped. A principal that only a policy delegation grants is left
// out of an account that reaches root.
func (r *renderer) routineLines(name string, b *strings.Builder) error {
	principals := r.g.RoutinePrincipalsAt(name, r.in.Now)
	if len(principals) == 0 || !r.routineAllowed(name, false, "routine principals") {
		return nil
	}
	why, reaches := r.reach[name]
	byEnd := map[int64][]string{}
	var left []string
	for _, p := range principals {
		end := p.NotAfter
		switch {
		case end == 0:
			end = r.g.Expires
		case reaches:
			left = append(left, p.Name)
			continue
		}
		byEnd[end] = append(byEnd[end], p.Name)
	}
	if len(left) > 0 {
		r.danger("account %s: no delegated principals (%s), since a policy delegation may not name an account that reaches root (%s)", name, strings.Join(left, ","), why)
	}
	ends := make([]int64, 0, len(byEnd))
	for end := range byEnd {
		ends = append(ends, end)
	}
	slices.Sort(ends)
	for _, end := range ends {
		o, err := r.caOptions(byEnd[end], end, "", "")
		if err != nil {
			return err
		}
		if err := caLines(b, caRestrict+o, r.routineKeys()); err != nil {
			return err
		}
	}
	return nil
}

// routineAllowed is the 1 gate of every routine line, so that a principal and a line under it can never differ. Only
// accounts that tilism created get routine lines, and a vendor-held CA on an account that reaches root is a no with a
// danger line, never a failed render, because a revocation must still reach sshd.
func (r *renderer) routineAllowed(name string, line bool, what string) bool {
	if r.expired || r.in.SyncDropped {
		return false
	}
	if !r.in.RoutineAccounts[name] && (!line || name != names.RootAccount) {
		return false
	}
	if why, reaches := r.reach[name]; reaches && r.g.VendorOperated() {
		r.danger("account %s: no %s, since the vendor holds the routine CA and the account reaches root (%s)", name, what, why)
		return false
	}
	return true
}

// boundedLines trust a CA for 1 principal with options that hold even if the CA is compromised. A delegation's line on
// an account that reaches root, and any line on an account that tilism did not create, has to force a command, so that
// 1 stolen key cannot open a root shell. Such a line is left out and listed, and never refuses the render, because a
// revocation must still reach sshd.
func (r *renderer) boundedLines(name string, b *strings.Builder) error {
	a, _ := r.g.Accounts.Get(name)
	for _, l := range items(a.Bounded) {
		keys, end := r.routineKeys(), r.g.Expires
		if l.CA == "routine" {
			if !r.routineAllowed(name, true, "line of the routine CA for "+l.Principal) {
				continue
			}
		} else {
			d, _ := r.g.Delegations.Get(l.CA)
			keys, end = items(d.Keys), min(d.Expires, r.g.Expires)
			if r.expired {
				continue
			}
			if l.Command == "" {
				if why, reaches := r.reach[name]; reaches {
					r.danger("account %s: no line of delegation %s for %s, since it forces no command and the account reaches root (%s)", name, l.CA, l.Principal, why)
					continue
				}
				if !r.in.RoutineAccounts[name] {
					r.danger("account %s: no line of delegation %s for %s, since it forces no command and tilism did not create the account, whose root reach the scan may not see", name, l.CA, l.Principal)
					continue
				}
			}
		}
		if r.in.Now.Unix() >= end {
			continue
		}
		o, err := r.caOptions([]string{l.Principal}, end, l.Command, l.From)
		if err != nil {
			return err
		}
		if err := caLines(b, caRestrict+o, keys); err != nil {
			return err
		}
	}
	return nil
}

// breakGlassLines are the emergency keys, as plain keys with no options. They are not CAs, so a revoked ID under one of
// their keys does not take them away.
func (r *renderer) breakGlassLines(name string, b *strings.Builder) error {
	if name != r.breakGlassAccount() {
		return nil
	}
	for _, k := range items(r.g.BreakGlass) {
		l, err := keyLine("", k)
		if err != nil {
			return err
		}
		b.WriteString(l)
	}
	return nil
}
