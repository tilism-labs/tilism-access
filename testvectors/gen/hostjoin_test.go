package main

import (
	"bytes"
	"io/fs"
	"maps"
	"os"
	"path"
	"slices"
	"testing"
)

func TestTheCheckedInHostJoinFamilyIsWhatTheGeneratorBuilds(t *testing.T) {
	g := &gen{root: "..", writes: map[string][]byte{}}
	cases, err := g.hostJoinCases()
	if err != nil {
		t.Fatal(err)
	}
	manifest, err := encodeManifest(cases)
	if err != nil {
		t.Fatal(err)
	}
	built := maps.Clone(g.writes)
	built[path.Join(hostJoinFamily, "manifest.json")] = manifest
	corpus := os.DirFS("..")
	for _, name := range slices.Sorted(maps.Keys(built)) {
		checkedIn, err := fs.ReadFile(corpus, name)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if !bytes.Equal(checkedIn, built[name]) {
			t.Errorf("%s is not the bytes that the generator builds", name)
		}
	}
	dataFiles := []string{path.Join(hostJoinFamily, hostJoinRunFile), path.Join(hostJoinFamily, "cpace-draft21-ristretto255.json")}
	err = fs.WalkDir(corpus, hostJoinFamily, func(name string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() && built[name] == nil && !slices.Contains(dataFiles, name) {
			t.Errorf("%s is in the family's directory, and the generator does not build it", name)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
}
