package version

import (
	"runtime/debug"
	"testing"
)

func TestBuildIDIsTheVersionAndTheCommit(t *testing.T) {
	for _, c := range []struct {
		name string
		bi   *debug.BuildInfo
		want string
	}{
		{"a tagged build with its commit", &debug.BuildInfo{Main: debug.Module{Version: "v0.1.0"},
			Settings: []debug.BuildSetting{{Key: "vcs.modified", Value: "false"}, {Key: "vcs.revision", Value: "0123abcd"}}}, "v0.1.0@0123abcd"},
		{"a build with no commit", &debug.BuildInfo{Main: debug.Module{Version: "v0.1.0"}}, "v0.1.0"},
		{"a build with no information", nil, "(devel)"},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := buildID(c.bi); got != c.want {
				t.Errorf("the build ID is %q, want %q", got, c.want)
			}
		})
	}
}
