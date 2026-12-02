package publish

import (
	"cmp"
	"strings"
)

// buildAtLeast reports whether build's version, its text before the first `@`, is at or above floor by Semantic Versioning
// precedence; a build that is not such a version, such as `(devel)`, is below every floor. golang.org/x/mod/semver is not
// used, because it also takes the shorthands v1 and v1.2.
func buildAtLeast(build, floor string) bool {
	version, _, _ := strings.Cut(build, "@")
	got, ok := parseSemver(strings.TrimPrefix(version, "v"))
	if !ok {
		return false
	}
	want, ok := parseSemver(floor)
	return ok && got.compare(want) >= 0
}

type semver struct {
	core [3]string
	pre  []string
}

func parseSemver(s string) (semver, bool) {
	s, meta, hasMeta := strings.Cut(s, "+")
	if hasMeta && !identifiers(meta, false) {
		return semver{}, false
	}
	core, pre, hasPre := strings.Cut(s, "-")
	if hasPre && !identifiers(pre, true) {
		return semver{}, false
	}
	nums := strings.Split(core, ".")
	if len(nums) != 3 {
		return semver{}, false
	}
	var v semver
	for i, n := range nums {
		if !numeric(n) {
			return semver{}, false
		}
		v.core[i] = n
	}
	if hasPre {
		v.pre = strings.Split(pre, ".")
	}
	return v, true
}

func identifiers(s string, pre bool) bool {
	for id := range strings.SplitSeq(s, ".") {
		if id == "" || strings.ContainsFunc(id, func(r rune) bool {
			return (r < '0' || r > '9') && (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && r != '-'
		}) {
			return false
		}
		if pre && allDigits(id) && !numeric(id) {
			return false
		}
	}
	return true
}

func numeric(s string) bool { return allDigits(s) && (s == "0" || s[0] != '0') }

func allDigits(s string) bool {
	return s != "" && !strings.ContainsFunc(s, func(r rune) bool { return r < '0' || r > '9' })
}

func (v semver) compare(w semver) int {
	for i := range v.core {
		if c := compareNumbers(v.core[i], w.core[i]); c != 0 {
			return c
		}
	}
	switch {
	case len(v.pre) == 0 && len(w.pre) == 0:
		return 0
	case len(v.pre) == 0:
		return 1
	case len(w.pre) == 0:
		return -1
	}
	for i := range min(len(v.pre), len(w.pre)) {
		if c := compareIdentifiers(v.pre[i], w.pre[i]); c != 0 {
			return c
		}
	}
	return cmp.Compare(len(v.pre), len(w.pre))
}

func compareIdentifiers(a, b string) int {
	switch an, bn := allDigits(a), allDigits(b); {
	case an && bn:
		return compareNumbers(a, b)
	case an:
		return -1
	case bn:
		return 1
	}
	return strings.Compare(a, b)
}

// compareNumbers orders 2 numeric identifiers by length and then by their digits, so that no number of any length overflows.
func compareNumbers(a, b string) int {
	return cmp.Or(cmp.Compare(len(a), len(b)), strings.Compare(a, b))
}
