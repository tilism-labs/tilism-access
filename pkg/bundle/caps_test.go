package bundle

import (
	"reflect"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/canon"
)

func TestTheCapsAreTheSpecsNumbers(t *testing.T) {
	room := func(entries, records, bytes int) [3]int { return [3]int{entries, records, bytes} }
	share := shareLimits("agent", storedTimes)
	caps := canon.Caps(reflect.TypeFor[Grants]())
	keyLines := caps[".admin_keys"] + caps[".read_keys"] + caps[".sync_keys"] + caps[".break_glass"] + 2 +
		caps[".agents"]*caps[".agents[].keys"] + caps[".delegations"]*caps[".delegations[].keys"]
	for _, row := range []struct {
		name      string
		got, want any
	}{
		{"the narrowing key's cap on entries in force", InForceCap("narrowing"), 600},
		{"the agents' cap on entries in force", InForceCap("agent"), 150},
		{"a delegation's cap on entries in force", InForceCap(DelegatedRole("d1")), 150},
		{"the owner's cap on entries in force", InForceCap("owner"), 0},
		{"the owner's safety net room", room(SafetyNetRoom("owner")), room(2_400, 2_400, 1_920<<10)},
		{"the agents' safety net room", room(SafetyNetRoom("agent")), room(600, 600, 1_920<<10)},
		{"the owner's stored room", room(StoredRoom("owner")), room(1_200, 1_200, 960<<10)},
		{"the agents' stored room", room(StoredRoom("agent")), room(150, 300, 960<<10)},
		{"a key's share of a stored room", [2]int{share.entries, share.bytes}, [2]int{75, 480 << 10}},
		{"the server total", [2]int{serverRecords, serverBytes}, [2]int{6_000, 5_760 << 10}},
		{"a coordinator's records of 1 server, the records outside its total included", serverCarryRecords(), 6_000 + 1_200 + 300 + 1_200},
		{"the host total", [2]int{MaxHostRecords, MaxHostBytes}, [2]int{7_500, 7_680 << 10}},
		{"the delegations of a grants document", [2]int{MaxDelegations, caps[".delegations"]}, [2]int{64, 64}},
		{"the distinct key lines of a grants document", [2]int{MaxDocumentKeys, keyLines}, [2]int{2_102, 2_102}},
		{"the things of a render's revoked set", MaxRevoked, 53_702},
	} {
		if row.got != row.want {
			t.Errorf("%s: %v; want %v", row.name, row.got, row.want)
		}
	}
}
