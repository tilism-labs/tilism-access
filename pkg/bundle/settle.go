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
