// Package seam holds what rootowned trusts. Only rootowned and rootowned/rootownedtest can import it, and since
// rootownedtest can widen the set of owners the check accepts, only tests may import rootownedtest.
package seam

// UIDs own what only root may change. There is no trusted group: write permission for any group is a refusal.
var UIDs = map[int]bool{0: true}
