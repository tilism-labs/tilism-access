package bundle

import (
	"cmp"
	"math"
)

// The caps on entries in force per server for the roles that have one. The owner has none, because refusing a
// lost-device revocation would be worse than a large KRL.
const (
	capNarrowing = 600
	capAgent     = 150
	capDelegate  = 150
)

// roleCap is the most active entries that role may hold on one server, and 0 for no cap.
func roleCap(role string) int {
	switch role {
	case "narrowing":
		return capNarrowing
	case "agent":
		return capAgent
	case "owner":
		return 0
	}
	return capDelegate
}

// InForceCap is the most entries that role may have in force on a server ([Admit]), and 0 for a role with no cap, which
// is the owner.
func InForceCap(role string) int { return roleCap(role) }

// The host's safety net against a hostile coordinator or a stolen key: per role, the host keeps at most netTimes times
// the role's cap in entries, as many records, and netBytes of record bytes.
const (
	netTimes = 4
	netBytes = 1920 << 10
)

func safetyNetRoomLimits(role string) roomLimits {
	n := netTimes * cmp.Or(roleCap(role), capNarrowing)
	return roomLimits{entries: n, records: n, bytes: netBytes}
}

// SafetyNetRoom is the most entries, records and bytes of record that the host keeps in the room of role.
func SafetyNetRoom(role string) (entries, records, bytes int) {
	l := safetyNetRoomLimits(role)
	return l.entries, l.records, l.bytes
}

// storedTimes makes every stored room half the host's safety net room, so a host never refuses what the coordinator
// accepted.
const storedTimes = 2

func storedRoomLimits(role string, times int) roomLimits {
	limit := roomLimits{records: times * cmp.Or(roleCap(role), capNarrowing), bytes: times * netBytes / netTimes}
	limit.entries = limit.records
	if SharedRoom(role) {
		limit.entries = roleCap(role)
	}
	return limit
}

// StoredRoom is the most that the coordinator stores in the room of role for a server, in entries, records and bytes of
// record, as [CheckStored] holds it at upload.
func StoredRoom(role string) (entries, records, bytes int) {
	l := storedRoomLimits(role, storedTimes)
	return l.entries, l.records, l.bytes
}

func shareLimits(role string, times int) roomLimits {
	room := storedRoomLimits(role, times)
	return roomLimits{entries: room.entries / 2, records: math.MaxInt, bytes: room.bytes / 2}
}

// The totals that keep a server's whole store inside what apply can walk in memory: the coordinator refuses records past
// serverRecords or serverBytes, and the host keeps nothing new past MaxHostRecords or MaxHostBytes. The owner records that
// meet admin_threshold and the agent revocations have rooms of their own, so a flood of other roles can never block
// either.
const (
	serverRecords  = 6_000
	serverBytes    = 5760 << 10
	MaxHostRecords = 7_500
	MaxHostBytes   = 7680 << 10
)

func serverCarryRecords() int {
	owner := storedRoomLimits("owner", storedTimes).records
	return serverRecords + owner + storedRoomLimits("agent", storedTimes).records + owner
}

// MaxDelegations is the most delegations that a grants document holds. The tag `max=64` of Grants.Delegations is this
// number.
const MaxDelegations = 64

// MaxRevoked is the most things of a render's revoked set ([Revoked.Things]), quarantine or not. [RevokeAround] refuses a
// render whose set would hold more ([ErrRevokedFull]), and a host refuses a stored set that holds more as it reads it. It
// is the most that the records a host keeps can name under [MaxDelegations] and [MaxDocumentKeys].
const MaxRevoked = 2*(2*ownerRoomInForce+netTimes*capAgent) + netTimes*capNarrowing + MaxDelegations*netTimes*capDelegate +
	MaxDocumentKeys

// ownerRoomInForce is the most entries in force of each of the owner's 2 rooms: its safety net room's entries, since the
// owner has no cap.
const ownerRoomInForce = netTimes * capNarrowing

// MaxDocumentKeys is the most distinct key lines of a grants document: the caps of its key fields, 4 keys of each of 256
// agents and 16 keys of each of [MaxDelegations] delegations.
const MaxDocumentKeys = 16 + 16 + 4 + 16 + 2 + 256*4 + MaxDelegations*16
