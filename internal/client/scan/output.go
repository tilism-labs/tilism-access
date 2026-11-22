package scan

import (
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"time"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/names"
)

// ErrBadName is the refusal of an inventory name that is not a host name, which would otherwise name the file.
var ErrBadName = errors.New("scan: an inventory name must be a host name")

// WriteReport renders the report and writes it to path, replacing a file that is there. The file is 0600, because it lists
// who can reach root on each server.
func WriteReport(path string, reports []HostReport, now time.Time) error {
	page, err := HTML(reports, now)
	if err != nil {
		return err
	}
	return localstate.WriteFile(path, []byte(page))
}

// WriteInventory writes the facts of h to DIR/NAME.json as a 0600 file, because it lists who can log in. The name is held
// to the host name grammar before it is joined to the directory, so that no name can leave it.
func WriteInventory(dir string, h Host) error {
	if !names.ValidHost(h.Name) {
		return fmt.Errorf("%w: %s", ErrBadName, canon.Quote([]byte(h.Name)))
	}
	data, err := json.MarshalIndent(h, "", "  ")
	if err != nil {
		return fmt.Errorf("scan: encode %s: %w", h.Name, err)
	}
	return localstate.WriteFile(filepath.Join(dir, h.Name+".json"), data)
}
