// Command golangci-lint is golangci-lint with the nilaway plugin linked in, built from this module so that every line
// of its source is pinned by go.sum and checked against the Go checksum database. It replaces `golangci-lint custom`,
// which builds from a git clone at a mutable tag.
package main

import (
	"fmt"
	"os"
	"runtime/debug"
	"strings"

	"github.com/golangci/golangci-lint/v2/pkg/commands"
	"github.com/golangci/golangci-lint/v2/pkg/exitcodes"

	_ "go.uber.org/nilaway/cmd/gclplugin"
)

func main() {
	if err := commands.Execute(buildInfo()); err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "The command is terminated due to an error: %v\n", err)
		os.Exit(exitcodes.Failure)
	}
}

func buildInfo() commands.BuildInfo {
	info := commands.BuildInfo{Version: "unknown", Commit: "?", Date: "(unknown)", GoVersion: "unknown"}
	bi, ok := debug.ReadBuildInfo()
	if !ok {
		return info
	}
	info.GoVersion = bi.GoVersion
	var nilaway string
	for _, d := range bi.Deps {
		switch d.Path {
		case "github.com/golangci/golangci-lint/v2":
			info.Version = strings.TrimPrefix(d.Version, "v")
		case "go.uber.org/nilaway":
			nilaway = d.Version
		}
	}
	info.Commit = "github.com/tilism-labs/tilism-access/ci/lint, nilaway " + nilaway
	return info
}
