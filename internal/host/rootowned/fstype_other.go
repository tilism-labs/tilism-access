//go:build !linux && !freebsd

package rootowned

// platformFSProblem refuses every path until the platform's own port can tell a local filesystem from a remote one, so
// it fails closed.
func platformFSProblem(string) string {
	return "is on a platform whose filesystem types are not checked yet"
}

func platformKernelFS(string) bool { return false }

func platformProcFS(string) bool { return false }
