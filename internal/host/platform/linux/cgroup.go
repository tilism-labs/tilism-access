package linux

import "strings"

// SystemdCgroup is the path of the systemd hierarchy in the content of a /proc/<pid>/cgroup, or "" when it has no such
// line. A legacy host prints a `0::/` line beside its `N:name=systemd:PATH` one, so the named line wins over the unified
// `0::PATH` line.
func SystemdCgroup(text []byte) string {
	unified := ""
	for line := range strings.SplitSeq(string(text), "\n") {
		hierarchy, rest, _ := strings.Cut(line, ":")
		controllers, path, found := strings.Cut(rest, ":")
		switch {
		case !found:
		case controllers == "name=systemd":
			return path
		case hierarchy == "0" && controllers == "" && unified == "":
			unified = path
		}
	}
	return unified
}
