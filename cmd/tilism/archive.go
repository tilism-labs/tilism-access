//go:build archive

package main

// This is the one file that uses cgo, because a c-archive can export a C symbol only through cgo, and make cross fails
// on an import "C" anywhere else. Importing unsafe is banned outside generated code, so a C helper reads argv.

/*
static inline char *tilismArg(char **argv, int i) { return argv[i]; }
*/
import "C"

import (
	"context"
	"os"
)

// TilismRun is the CLI as a C function, which the Mac app calls with the process's own argc and argv. It runs the same
// run as the command-line build and returns the exit code for the caller to end the process with, because only main may
// call os.Exit.
//
//export TilismRun
func TilismRun(argc C.int, argv **C.char) C.int {
	args := []string{} // not a nil slice, so that nilaway sees no nil flow into run
	if argv != nil {
		for i := C.int(1); i < argc; i++ {
			args = append(args, C.GoString(C.tilismArg(argv, i)))
		}
	}
	return C.int(run(context.Background(), args, os.Getenv, os.Stdin, os.Stdout, os.Stderr))
}
