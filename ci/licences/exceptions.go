package main

import (
	"strings"

	"github.com/google/licensecheck"
)

// exception pins one reviewed module version whose licence file scores below minCoverage, by the file's exact bytes. It
// applies only while the digest and the matched licences both equal the entry's, so a new version, an edited file or a
// classifier that reads the file differently fails the module again.
type exception struct {
	module   string
	version  string
	sha256   string
	licences string
	reason   string
}

func pinnedExceptions() []exception {
	return []exception{{
		module:   "go.yaml.in/yaml/v3",
		version:  "v3.0.6",
		sha256:   "d18f6323b71b0b768bb5e9616e36da390fbd39369a81807cca352de4e4e6aa0b",
		licences: "Apache-2.0+MIT",
		reason:   "MIT for the original parts and Apache-2.0 for the newer ones, plus prose",
	}}
}

func (e exception) covers(m module) bool {
	return e.module == m.path && e.version == m.version
}

func (e exception) pins(sc scanned) bool {
	return e.sha256 == sc.sha256 && e.licences == matchedSet(sc.coverage)
}

func matchedSet(cov licensecheck.Coverage) string {
	ids := map[string]bool{}
	for _, match := range cov.Match {
		ids[match.ID] = true
	}
	return strings.Join(sortedKeys(ids), "+")
}
