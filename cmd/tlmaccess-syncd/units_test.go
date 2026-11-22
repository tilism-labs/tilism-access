package main

import (
	"strings"
	"testing"

	"github.com/tilism-labs/tilism-access/packaging"
)

func TestTheSyncUnitIsDescribedByTheHelpLine(t *testing.T) {
	units, err := packaging.ReadUnit(name + ".service")
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := packaging.Value(units, "Unit", "Description"); got != description {
		t.Errorf("Description = %q, want %q", got, description)
	}
	if got, _ := packaging.Value(units, "Service", "ExecStart"); !strings.HasPrefix(got, packaging.LinuxSbin+"/"+name+" ") {
		t.Errorf("ExecStart = %q, which does not run %s/%s", got, packaging.LinuxSbin, name)
	}
}
