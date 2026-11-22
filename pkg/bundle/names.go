package bundle

import "github.com/tilism-labs/tilism-access/internal/names"

// The grammars of the names that only a grants document or a revocation record holds. They are loops and not regular
// expressions because a document can carry tens of thousands of names and a match allocates.

// ValidServer reports whether s is a server name as a grants document and a revocation record hold it, so a coordinator
// accepts exactly what a bundle can carry.
func ValidServer(s string) bool { return names.ValidLowerHost(s) }

func validDelegationID(s string) bool { return names.ValidDelegationID(s) }
