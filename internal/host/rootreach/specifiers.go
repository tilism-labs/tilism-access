package rootreach

import (
	"cmp"
	"path"
	"strconv"
	"strings"
)

var specifiers = map[byte]string{'S': "/var/lib", 'C': "/var/cache", 'L': "/var/log", 't': "/run", '%': "%"}

const (
	instanceSpecs = "iIfjJ"
	noInstance    = "no instance"
)

// unitSpec resolves the specifiers of the unit name as systemd does, with the home of user for %h. A template itself
// leaves each of instanceSpecs unresolved as noInstance, and any other unresolved specifier is a gap where it names what
// root runs.
func (h *hostState) unitSpec(name, user string) func(byte) (string, bool) {
	inst, templated := instance(name)
	prefix, _, _ := strings.Cut(strings.TrimSuffix(name, path.Ext(name)), "@")
	last := prefix[strings.LastIndexByte(prefix, '-')+1:]
	return func(c byte) (string, bool) {
		switch {
		case strings.IndexByte(instanceSpecs, c) >= 0 && templated && inst == "":
			return noInstance, false
		case c == 'i':
			return inst, true
		case c == 'I':
			return unescape(inst), true
		case c == 'f':
			return pathUnescape(cmp.Or(inst, prefix)), true
		case c == 'j':
			return last, true
		case c == 'J':
			return unescape(last), true
		case c == 'h':
			if user == "" {
				return "", false
			}
			return h.homeOf(user), true
		}
		v, ok := specifiers[c]
		return v, ok
	}
}

func pathUnescape(s string) string {
	if s == "-" {
		return "/"
	}
	return "/" + unescape(s)
}

func unescape(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		switch {
		case s[i] == '-':
			b.WriteByte('/')
		case strings.HasPrefix(s[i:], `\x`) && i+4 <= len(s):
			if n, err := strconv.ParseUint(s[i+2:i+4], 16, 8); err == nil {
				b.WriteByte(byte(n))
				i += 3
				continue
			}
			b.WriteByte(s[i])
		default:
			b.WriteByte(s[i])
		}
	}
	return b.String()
}
