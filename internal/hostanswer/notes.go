package hostanswer

import "strings"

// Lines is the non-empty lines of what a host's verb printed on standard error, each trimmed. The owner's tool reads a
// host's notes only through it, so that [IsDanger] and [Said] see the same lines in every caller.
func Lines(stderr []byte) []string {
	var lines []string
	for line := range strings.SplitSeq(string(stderr), "\n") {
		if line = strings.TrimSpace(line); line != "" {
			lines = append(lines, line)
		}
	}
	return lines
}

// IsDanger is whether line, 1 of [Lines], is a danger note of the host's. The line is unsigned, so a caller only withholds a
// confirmation or tells the owner because of it, and never confirms anything by it.
func IsDanger(line string) bool { return strings.HasPrefix(line, DangerNote) }

func Dangers(stderr []byte) []string {
	var dangers []string
	for _, line := range Lines(stderr) {
		if IsDanger(line) {
			dangers = append(dangers, line)
		}
	}
	return dangers
}

// RollbackNews is the danger notes of stderr that a confirmed rollback's answer does not say already: every one of
// [Dangers] but [RolledBackDanger]. It is nil when there is none, so a clean rollback shows the owner no danger.
func RollbackNews(stderr []byte) []string {
	var news []string
	for _, line := range Dangers(stderr) {
		if line != DangerNote+RolledBackDanger {
			news = append(news, line)
		}
	}
	return news
}

// Said is the line among lines that says why a verb failed: the first note of the host's own program, since sshd's banner
// may come before it, and otherwise the last line. It is "" for no lines.
func Said(lines []string) string {
	for _, line := range lines {
		if strings.HasPrefix(line, NotePrefix) {
			return line
		}
	}
	if len(lines) == 0 {
		return ""
	}
	return lines[len(lines)-1]
}
