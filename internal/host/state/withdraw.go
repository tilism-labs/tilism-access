package state

import "context"

// Withdraw lists hash, the first document that the login probe refused, in replaced.json, so that the first-document check
// refuses it when sync sends it again ([verify.Checker.Grants]). The host is then enrolled with nothing applied, and a
// replaced.json with no applied.json beside it is not damage ([Store.lost]).
func (s *Store) Withdraw(ctx context.Context, hash string) error {
	return s.ListReplaced(ctx, hash)
}

// ListReplaced lists hash in replaced.json, so that the chain check answers a resend of that document with
// [bundle.ErrReplaced] and a host that is rolled back never applies a document that it refused before the swap. A hash
// that is listed adds nothing.
func (s *Store) ListReplaced(ctx context.Context, hash string) error {
	return s.addReplaced(ctx, []string{hash})
}
