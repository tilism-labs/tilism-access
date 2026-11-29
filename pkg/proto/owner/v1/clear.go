package ownerv1

import "github.com/tilism-labs/tilism-access/pkg/auditlog"

const (
	// clearOverhead is what a non-empty clear adds to [EventLen] for `"clear":{},` and the white space that protojson
	// adds around it.
	clearOverhead = 16
	// memberOverhead is what each member adds to [EventLen] for the 4 quotes, the colon and the comma, and the white
	// space that protojson adds after the colon and the comma.
	memberOverhead = 8
)

// auditKinds maps each activity kind that has a row kind to that row kind, which pkg/auditlog holds the members of. A
// kind that is not here has no clear.
var auditKinds = map[ActivityKind]string{
	ActivityKind_ACTIVITY_KIND_CERT_ISSUED: auditlog.KindCertIssued,
}

// CheckClear holds the clear of an event of the given kind to the cleartext members listed for that kind, by the table
// that [auditlog.CheckClear] applies to a row's clear, so an event and its row are held alike. An empty map is absent,
// because the wire does not tell them apart.
func CheckClear(kind ActivityKind, clear map[string]string) error {
	rowKind, ok := auditKinds[kind]
	if !ok {
		// The enum's name is upper case, and a row kind is lower case, so it never names a kind that pkg/auditlog lists.
		rowKind = kind.String()
	}
	return auditlog.CheckClear(rowKind, clear)
}
