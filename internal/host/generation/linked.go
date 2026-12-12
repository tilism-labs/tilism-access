package generation

import "path/filepath"

// Linked is whether tlmaccess's drop-in link is at the profile's drop-in path: false with no error when nothing is there,
// ErrForeignDropIn for anything else, and the read's own error when it cannot tell. A caller that must not have sshd
// reload for nothing asks it before Withdraw, which reloads whether or not a link was there.
func (p *Publisher) Linked() (bool, error) { return p.ownDropIn() }

func (p *Publisher) DropIn() string { return p.sshd.DropIn }

// LivePath is the path of the file name of the live generation through the Store's live link, which follows every swap:
// the path that sshd and the login probe read it at.
func (s *Store) LivePath(name string) string { return filepath.Join(s.dir, liveLink, name) }
