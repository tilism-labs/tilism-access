//go:build !linux

package runner

import (
	"errors"
	"os"
)

var errNoExe = errors.New("no way to read a pid's program on this platform")

// exeFile and exeLink have no answer off Linux, where procfs is optional or absent, so Kill refuses there.
func exeFile(int) (os.FileInfo, error) { return nil, errNoExe }

func exeLink(int) (string, error) { return "", errNoExe }
