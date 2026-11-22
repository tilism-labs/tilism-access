//go:build !linux && !freebsd

package runner

import "os"

func isUnixStream(*os.File) bool { return false }
