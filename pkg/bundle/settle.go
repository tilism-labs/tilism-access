package bundle

// MaxPasses is how many times apply goes over its deferred grants documents in 1 run.
const MaxPasses = 16

type Outcome uint8

const (
	Applied Outcome = iota + 1
	// Deferred means the document names a signer that the applied state does not know yet, or follows a document that
	// has not applied. It is tried again after another document applies.
	Deferred
	Refused
	Dropped
)

// Settle runs step over pending, in the order the documents came, and again over what it deferred, until a pass applies
// nothing or MaxPasses passes have run. step is called for a document only after the documents that applied before it.
// Applied and refused are in the order they were decided, deferred keeps the batch's order, and refusals and drops do not
// count as progress.
func Settle[T any](pending []T, step func(T) Outcome) (applied, deferred, refused []T) {
	for range MaxPasses {
		var next []T
		progress := false
		for _, p := range pending {
			switch step(p) {
			case Applied:
				applied = append(applied, p)
				progress = true
			case Deferred:
				next = append(next, p)
			case Refused:
				refused = append(refused, p)
			case Dropped:
			}
		}
		pending = next
		if !progress || len(pending) == 0 {
			break
		}
	}
	return applied, pending, refused
}
