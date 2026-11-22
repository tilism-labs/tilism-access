package cahost

import (
	"bytes"
	_ "embed"
	"fmt"
	"text/template"

	"github.com/tilism-labs/tilism-access/internal/cacmd"
	"github.com/tilism-labs/tilism-access/internal/cahost/calayout"
)

//go:embed tlmaccess-ca.service
var unitTemplate string

var unit = template.Must(template.New(calayout.UnitName).Option("missingkey=error").Parse(unitTemplate))

// unitText is the CA's unit for a custody. The layout's paths are plain ([checkLayout]), so that none of them can add a
// directive. Under TPM custody, and only then, the unit lets the CA user through to the TPM's device.
func unitText(l Layout, custody string) ([]byte, error) {
	if custody != cacmd.CustodyFile && custody != cacmd.CustodyTPM {
		return nil, fmt.Errorf("%w: custody %q", cacmd.ErrConfig, custody)
	}
	var b bytes.Buffer
	err := unit.Execute(&b, map[string]any{
		"Binary": l.Binary, "Config": l.ConfigFile(), "State": l.StateDir, "User": User,
		"TPM": custody == cacmd.CustodyTPM, "TPMGroup": tssGroup, "TPMDevice": l.TPMDevice,
	})
	if err != nil {
		return nil, fmt.Errorf("cahost: %w", err)
	}
	return b.Bytes(), nil
}
