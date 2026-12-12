// Package sshdlog says which journal lines are sshd's. It imports the standard library only, because cmd/tlmaccess builds
// the same match for a scan of another host, and that tool must link no host code.
package sshdlog

// Match is the journal match for a line that is sshd's: its sender was root, ran the file of sshd or sshd-session (one
// of exes), and sent it to syslog, each of which journald stamps itself. A line of a unit, or of a process that only
// runs in sshd's unit, proves nothing.
func Match(exes []string) []string {
	match := []string{"_UID=0", "_TRANSPORT=syslog"}
	for _, exe := range exes {
		match = append(match, "_EXE="+exe)
	}
	return match
}
