package canon

// Limits are the caps on what one object may cost to read, and they hold for signed input too, because the coordinator
// holds a signing key and is treated as hostile. The zero value allows nothing, so a caller that forgets a field
// refuses every document.
type Limits struct {
	MaxBytes int
	// MaxDepth is how many objects and arrays may be open at once.
	MaxDepth int
	// MaxKey and MaxString are lengths in bytes as written, escapes included.
	MaxKey, MaxString int
	MaxEntries        int
	// MaxValues is the most values in the whole object, a value being a string, number, boolean, object or array.
	MaxValues int
	// MaxHeld is the most memory, in bytes, that decoding may charge for what it builds. MaxValues alone does not bound
	// memory, because a value costs 1 whatever it allocates.
	MaxHeld int
}
