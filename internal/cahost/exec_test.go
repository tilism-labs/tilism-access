package cahost

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestOSExecBoundsEveryProgramByTimeAndOutputAndGivesItOnlyPathAndLang(t *testing.T) {
	ex := OSExec{Timeout: 200 * time.Millisecond}
	for _, row := range []struct {
		name string
		cmd  Command
		want error
		out  string
		any  bool
	}{
		{"the environment is PATH and LANG", Command{Program: "env"}, nil, "PATH=/usr/sbin:/usr/bin:/sbin:/bin\nLANG=C\n", false},
		{"a program past its deadline", Command{Program: "sleep", Args: []string{"5"}}, context.DeadlineExceeded, "", false},
		{"output past the cap", Command{Program: "head", Args: []string{"-c", "100000", "/dev/zero"}}, ErrOutputTooLong, "", false},
		{"an absolute path that is not clean", Command{Program: "/usr/bin/../bin/env"}, nil, "", true},
		{"a tool that is not there", Command{Program: "no-such-tool-here"}, nil, "", true},
	} {
		t.Run(row.name, func(t *testing.T) {
			out, err := ex.Run(t.Context(), row.cmd)
			switch {
			case row.any:
				if err == nil {
					t.Error("no error")
				}
			case !errors.Is(err, row.want) || (row.want == nil && string(out) != row.out):
				t.Errorf("Run = %q, %v; want %q and %v", out, err, row.out, row.want)
			}
		})
	}
}
