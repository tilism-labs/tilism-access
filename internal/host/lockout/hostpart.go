package lockout

// clients is whom refusal judges the host part of an AllowUsers or DenyUsers entry for, since `sshd -T` prints it and
// never evaluates it.
type clients int

const (
	// someClients is [Checker.Check]'s: an entry with a host part lists the account and denies nothing, since the check
	// must not refuse a generation that the owner can still log in under.
	someClients clients = iota
	// everyClient is [Checker.KeyLoginRefusal]'s, which judges every connection at once: an entry with a host part denies
	// on a DenyUsers and does not list the account on an AllowUsers.
	everyClient
)

func (cs clients) holds(deny bool) bool { return deny == (cs == everyClient) }
