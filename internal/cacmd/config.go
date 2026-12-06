package cacmd

import (
	"errors"
	"fmt"
	"path/filepath"

	"github.com/tilism-labs/tilism-access/internal/cakey"
	"github.com/tilism-labs/tilism-access/internal/daemon"
	"github.com/tilism-labs/tilism-access/pkg/readauth"
)

// ErrConfig is a config file or a start that the CA refuses for what the owner wrote, as opposed to a key, directory or
// lock that it refuses for its state. Its text names the field.
var ErrConfig = errors.New("cacmd: the config is not one the CA can start from")

const (
	CustodyFile = "file"
	CustodyTPM  = "tpm"
)

// Config is the CA's config file, 1 JSON object. The anchor of the policy chain is not in it: the owner's device writes
// that into the state directory.
type Config struct {
	// CoordinatorURL, CoordinatorPin and CoordinatorRoot are the service as [svc.New] takes them. The root is the PEM of
	// the certificate that a "ca-sha256:" pin names, and is empty for a "sha256:" pin.
	CoordinatorURL  string `json:"coordinator_url"`
	CoordinatorPin  string `json:"coordinator_pin"`
	CoordinatorRoot string `json:"coordinator_root,omitempty"`
	// Tenant is the coordinator's tenant UUID in lower case, which a token's audience names and which every ask must carry.
	Tenant string `json:"tenant"`
	// KeyCustody is [CustodyFile] or [CustodyTPM]. All 3 paths are absolute, so that the working directory never decides
	// which file the CA trusts.
	KeyCustody   string `json:"key_custody"`
	CAKeyFile    string `json:"ca_key_file"`
	RelayKeyFile string `json:"relay_key_file"`
	// StateDir holds the lock, the policy head, the spend store and the verifier's scratch directory.
	StateDir string `json:"state_dir"`
	// MetricsFile, when set, is the absolute path of the file that the CA writes its metrics to in the Prometheus text
	// format, for the textfile collector of node_exporter, which reads only names that end in ".prom".
	MetricsFile string `json:"metrics_file,omitempty"`
	// StatusFile, when set, is the absolute path of the file that says which head the CA holds. It sits in the unit's
	// RuntimeDirectory, outside the private state directory.
	StatusFile string `json:"status_file,omitempty"`
	// Hosted makes this the vendor's hosted CA, which serves every managed tenant from this 1 process under the relay key
	// in RelayKeyFile. It makes each tenant's keys itself, so it names no Tenant, CAKeyFile or KeyCustody, and it has no
	// StatusFile.
	Hosted bool `json:"hosted,omitempty"`
}

// LoadConfig reads the config file at path as the user uid's. It refuses, with [ErrConfig], a file that is not exactly 1
// JSON object, that has an unknown field or a key twice, that lacks a required field, or whose custody or path is not one
// the CA takes. A file that [cakey.ReadPrivateFileKeepTemp] refuses is [cakey.ErrKeyFile], because the config holds the
// service's pin.
func LoadConfig(path string, uid int) (Config, error) {
	raw, err := cakey.ReadPrivateFileKeepTemp(path, uid)
	if err != nil {
		return Config{}, fmt.Errorf("config file: %w", err)
	}
	var c Config
	if err := daemon.DecodeConfig(raw, &c); err != nil {
		return Config{}, fmt.Errorf("%w: %s: %w", ErrConfig, path, err)
	}
	if err := c.Validate(); err != nil {
		return Config{}, fmt.Errorf("%w: %s: %w", ErrConfig, path, err)
	}
	return c, nil
}

// Validate refuses what a config must have before anything is opened.
func (c Config) Validate() error {
	if c.Hosted {
		return c.validateHosted()
	}
	for _, f := range []struct{ name, value string }{
		{"coordinator_url", c.CoordinatorURL}, {"coordinator_pin", c.CoordinatorPin}, {"tenant", c.Tenant},
		{"key_custody", c.KeyCustody}, {"ca_key_file", c.CAKeyFile}, {"relay_key_file", c.RelayKeyFile}, {"state_dir", c.StateDir},
	} {
		if f.value == "" {
			return fmt.Errorf("%s is required", f.name)
		}
	}
	if !readauth.ValidTenant(c.Tenant) {
		return errors.New("tenant is not a lower-case UUID")
	}
	if err := c.KeyFiles().Validate(); err != nil {
		return err
	}
	for _, p := range []struct{ name, value string }{{"metrics_file", c.MetricsFile}, {"status_file", c.StatusFile}} {
		if p.value != "" && !filepath.IsAbs(p.value) {
			return fmt.Errorf("%s is not an absolute path", p.name)
		}
	}
	return nil
}

// validateHosted is [Config.Validate] for the hosted CA. It refuses a field that belongs to a customer's CA, so that a config
// that mixes the 2 is never read as either.
func (c Config) validateHosted() error {
	for _, f := range []struct{ name, value string }{
		{"coordinator_url", c.CoordinatorURL}, {"coordinator_pin", c.CoordinatorPin}, {"relay_key_file", c.RelayKeyFile}, {"state_dir", c.StateDir},
	} {
		if f.value == "" {
			return fmt.Errorf("%s is required", f.name)
		}
	}
	for _, f := range []struct{ name, value string }{
		{"tenant", c.Tenant}, {"key_custody", c.KeyCustody}, {"ca_key_file", c.CAKeyFile}, {"status_file", c.StatusFile},
	} {
		if f.value != "" {
			return fmt.Errorf("%s is for a customer's CA, and a hosted CA has none", f.name)
		}
	}
	for _, p := range []struct{ name, value string }{{"relay_key_file", c.RelayKeyFile}, {"state_dir", c.StateDir}, {"metrics_file", c.MetricsFile}} {
		if p.value != "" && !filepath.IsAbs(p.value) {
			return fmt.Errorf("%s is not an absolute path", p.name)
		}
	}
	return nil
}

// KeyFiles is where the CA's 2 keys are and how its CA key is held; --keys takes it on standard input as JSON before the CA
// has a config.
type KeyFiles struct {
	Custody      string `json:"key_custody"`
	CAKeyFile    string `json:"ca_key_file"`
	RelayKeyFile string `json:"relay_key_file"`
	StateDir     string `json:"state_dir"`
}

func (c Config) KeyFiles() KeyFiles {
	return KeyFiles{Custody: c.KeyCustody, CAKeyFile: c.CAKeyFile, RelayKeyFile: c.RelayKeyFile, StateDir: c.StateDir}
}

// Validate refuses a custody that is neither of the 2 and a path that is not absolute, so that the working directory never
// decides which file the CA trusts.
func (f KeyFiles) Validate() error {
	if f.Custody != CustodyFile && f.Custody != CustodyTPM {
		return fmt.Errorf("key_custody is %q, and must be %q or %q", f.Custody, CustodyFile, CustodyTPM)
	}
	for _, p := range []struct{ name, value string }{{"ca_key_file", f.CAKeyFile}, {"relay_key_file", f.RelayKeyFile}, {"state_dir", f.StateDir}} {
		if !filepath.IsAbs(p.value) {
			return fmt.Errorf("%s is not an absolute path", p.name)
		}
	}
	return nil
}
