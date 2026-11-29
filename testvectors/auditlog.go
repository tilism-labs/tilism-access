package testvectors

import "strconv"

// AuditTenant is the tenant of the auditlog family's reader: every run of rows starts after this tenant's genesis, and
// every head is verified for it.
const AuditTenant = "00000000-0000-4000-8000-00000000000a"

func AuditRowRole(n int) string { return "row-" + strconv.Itoa(n) }

// Rows returns the rows of a run of the auditlog family in order: the files of the roles row-1, row-2 and on, up to the
// first role that the case does not name. It is empty for a case of another family and for a head case.
func (c Case) Rows() [][]byte {
	var rows [][]byte
	for n := 1; ; n++ {
		raw, ok := c.files[AuditRowRole(n)]
		if !ok {
			return rows
		}
		rows = append(rows, raw)
	}
}
