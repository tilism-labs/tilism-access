package runner

import (
	"os"
	"strconv"
)

// exeFile is the file pid is running. Stat follows /proc/<pid>/exe to the file itself, so a replaced binary or a
// process in another mount namespace is not mistaken for the listed one by its path.
func exeFile(pid int) (os.FileInfo, error) { return os.Stat("/proc/" + strconv.Itoa(pid) + "/exe") }

// exeLink is the text of /proc/<pid>/exe, the path the process's file had when it started, with " (deleted)" after it
// once that name no longer reaches the file.
func exeLink(pid int) (string, error) { return os.Readlink("/proc/" + strconv.Itoa(pid) + "/exe") }
