package runner

import (
	"slices"
	"testing"

	"github.com/tilism-labs/tilism-access/packaging"
)

// A line added to the apply unit and left off oneShotProp's list would make every one-shot refuse to run confined.
func TestOneShotAcceptsTheApplyUnitSandbox(t *testing.T) {
	skipped := []string{
		"Type",
		"ExecStart",
		"Environment",
		"TimeoutStartSec",
	}
	units, err := packaging.ReadUnit("tlmaccess-apply.service")
	if err != nil {
		t.Fatal(err)
	}
	var given []string
	for _, d := range units {
		if d.Section != "Service" || slices.Contains(skipped, d.Key) {
			continue
		}
		given = append(given, d.Key)
		if _, ok := oneShotProp(d.Key+"="+d.Value, "status"); !ok {
			t.Errorf("a one-shot refuses %s=%s, which the apply unit carries", d.Key, d.Value)
		}
	}
	for key := range oneShotPinned {
		if !slices.Contains(given, key) {
			t.Errorf("the apply unit has no %s, which every one-shot must be given", key)
		}
	}
}
