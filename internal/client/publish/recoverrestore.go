package publish

import "github.com/tilism-labs/tilism-access/pkg/policydoc"

// restoreItem is 1 row of what a removal took away that the owner sets up again, which the checklist names.
type restoreItem struct {
	ID    string   `json:"id"`
	Names []string `json:"names,omitempty"`
}

//nolint:unused // the parameter of restoreOf, which no caller takes yet
type keyRemoval struct{ change, before policydoc.Doc }

//nolint:unused // the seam of the checklist, which no caller takes yet and whose signature the callers build on
func restoreOf(removals []keyRemoval, head policydoc.Doc, states map[string]State, dismissed []string) []restoreItem {
	return nil
}
