package canon

import (
	"reflect"
	"slices"
	"strings"
	"testing"
)

func TestCapsReportsAnUncappedListAsZero(t *testing.T) {
	got := Caps(reflect.TypeFor[tstDoc]())
	for path, want := range map[string]int{".nums": 0, ".caps": 2, ".grid": 3, ".grid[]": 2} {
		if n, ok := got[path]; !ok || n != want {
			t.Errorf("Caps[%q] = %d, %v; want %d", path, n, ok, want)
		}
	}
}

func TestSharedFindsEveryWayACopyReachesTheOriginal(t *testing.T) {
	got := strings.Join(Shared("doc", reflect.TypeFor[tstDoc]()), "\n")
	for _, want := range []string{"doc.Keys is a []canon.tstKey", "doc.Extra is a *canon.tstLimits", "doc.Names{}.Tags is a []string"} {
		if !slices.ContainsFunc(strings.Split(got, "\n"), func(l string) bool { return l == want }) {
			t.Errorf("Shared did not report %q, got:\n%s", want, got)
		}
	}
}
