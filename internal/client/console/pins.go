package console

import (
	"errors"

	"github.com/tilism-labs/tilism-access/internal/client/keys"
)

// Pins keeps the origin of the last console that the device signed a browser in to, and Pinned is "" when there is none.
// [Flow.Run] calls Pin only after it answered a browser with a token for site.
type Pins interface {
	Pinned() (string, error)
	Pin(site string) error
}

// StatePins is [Pins] in the owner state. The caller holds the owner lock for as long as it uses it, so that no other
// command writes state.json in between.
type StatePins struct {
	Dir   string
	State *keys.State
}

func (p StatePins) Pinned() (string, error) { return p.State.ConsoleSite, nil }

// Pin saves State with site as its pin and only then sets it in State, so that a save that fails leaves State as it was on
// disk. A site that is not a console_url is refused before anything is written, and a [keys.ErrNotSwept] is a saved pin.
func (p StatePins) Pin(site string) error {
	next := *p.State
	next.ConsoleSite = site
	err := keys.Save(p.Dir, next)
	if err != nil && !errors.Is(err, keys.ErrNotSwept) {
		return err
	}
	p.State.ConsoleSite = site
	return err
}
