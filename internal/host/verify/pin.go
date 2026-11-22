package verify

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/tilism-labs/tilism-access/internal/host/rootowned"
	"github.com/tilism-labs/tilism-access/pkg/svc"
)

// ErrCoordinatorPin is a coordinator pin file that cannot be believed: someone other than root could have replaced it,
// or it is not a description of a coordination service. A file that does not exist is [os.ErrNotExist] instead.
var ErrCoordinatorPin = errors.New("verify: the coordinator pin file cannot be believed")

const maxPinFile = 16 << 10

type pinFile struct {
	URL        string `json:"url"`
	Pin        string `json:"pin"`
	CA         string `json:"ca,omitempty"`
	ServerName string `json:"server_name,omitempty"`
}

// ReadCoordinatorPin returns the coordinator that this host was enrolled with, from path, a file that only root writes,
// so a rewritten host.json cannot point a pull at another coordinator. It refuses a path that anyone but root could
// replace at any component.
func ReadCoordinatorPin(path string) (*svc.Service, error) {
	if why := rootowned.Problem(path); why != "" {
		return nil, fmt.Errorf("%w: %s", ErrCoordinatorPin, why)
	}
	file, err := os.Open(path) //nolint:gosec // G304: the path is the caller's, and rootowned has just shown that only root can replace it
	if err != nil {
		return nil, fmt.Errorf("verify: coordinator pin: %w", err)
	}
	defer file.Close() //nolint:errcheck // read only
	b, err := io.ReadAll(io.LimitReader(file, maxPinFile+1))
	switch {
	case err != nil:
		return nil, fmt.Errorf("verify: coordinator pin: %w", err)
	case len(b) > maxPinFile:
		return nil, fmt.Errorf("%w: it is over %d bytes", ErrCoordinatorPin, maxPinFile)
	}
	var f pinFile
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&f); err != nil || dec.More() {
		return nil, fmt.Errorf("%w: it is not 1 coordinator pin", ErrCoordinatorPin)
	}
	s, err := svc.New(f.URL, f.Pin, f.CA, f.ServerName)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrCoordinatorPin, err)
	}
	return s, nil
}
