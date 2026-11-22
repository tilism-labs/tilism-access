package signer

import "strings"

// openSSHKeeps reports whether the environment variable name may reach an OpenSSH child, allowing only what OpenSSH
// tools need to find their files, a terminal or a display. Everything else is denied, including SSH_SK_HELPER,
// SSH_SK_PROVIDER and LD_PRELOAD, because a denylist would miss the next one of those.
func openSSHKeeps(name string) bool {
	switch name {
	case "HOME", "PATH", "TERM", "LANG", "TMPDIR", "XDG_RUNTIME_DIR", "DISPLAY", "WAYLAND_DISPLAY", "XAUTHORITY",
		"SSH_ASKPASS", "SSH_ASKPASS_REQUIRE":
		return true
	}
	return strings.HasPrefix(name, "LC_")
}

// OpenSSHEnv is the environment of an OpenSSH child: the variables of environ that [openSSHKeeps] allows, followed by
// extra, so nothing the caller's environment names is loaded in place of what the config says. A child started by an
// exec helper's command prefix gets the helper's own environment, which is not filtered.
func OpenSSHEnv(environ []string, extra ...string) []string {
	env := make([]string, 0, len(environ)+len(extra))
	for _, kv := range environ {
		if name, _, ok := strings.Cut(kv, "="); ok && openSSHKeeps(name) {
			env = append(env, kv)
		}
	}
	return append(env, extra...)
}
