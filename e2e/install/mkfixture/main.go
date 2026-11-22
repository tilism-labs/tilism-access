// Command mkfixture writes the fixture of the install test to a directory that must be empty or not yet exist: the
// releases v1 and v2, built from the working directory's module, and the keys that sign them. With -tilism it also writes
// DIR/tilism, a tilism CLI that pins the fixture's release key.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"github.com/tilism-labs/tilism-access/e2e/internal/testrelease"
)

func main() {
	withTilism := flag.Bool("tilism", false, "also write DIR/"+testrelease.TilismFile+", a tilism CLI that pins the fixture's release key")
	flag.Parse()
	if flag.NArg() != 1 {
		fmt.Fprintln(os.Stderr, "usage: mkfixture [-tilism] DIR")
		os.Exit(2)
	}
	if err := write(context.Background(), flag.Arg(0), *withTilism); err != nil {
		fmt.Fprintln(os.Stderr, "mkfixture:", err)
		os.Exit(1)
	}
}

func write(ctx context.Context, dir string, withTilism bool) error {
	if err := testrelease.WriteFixture(ctx, dir); err != nil {
		return err
	}
	if !withTilism {
		return nil
	}
	fx, err := testrelease.OpenFixture(dir)
	if err != nil {
		return err
	}
	return testrelease.BuildTilism(ctx, filepath.Join(dir, testrelease.TilismFile), fx.Release)
}
