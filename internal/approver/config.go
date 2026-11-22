package approver

import (
	"fmt"
	"path/filepath"
	"time"

	"github.com/tilism-labs/tilism-access/internal/daemon"
)

const (
	maxConfig = 1 << 20

	defaultPoll = 5 * time.Second
	minPoll     = time.Second
	maxPoll     = 5 * time.Minute
)

// Config is the approver's config file, 1 JSON object. The anchor of the policy chain is not in it: the owner's device writes
// that into the state directory, where the follower enrols from it ([Open]).
type Config struct {
	// CoordinatorRoot is the PEM of the certificate that a "ca-sha256:" pin names, and is empty for a "sha256:" pin.
	CoordinatorURL  string `json:"coordinator_url"`
	CoordinatorPin  string `json:"coordinator_pin"`
	CoordinatorRoot string `json:"coordinator_root,omitempty"`
	Tenant          string `json:"tenant"`
	// KeyFile and StateDir are absolute, so that the working directory never decides which file the approver trusts.
	KeyFile      string       `json:"key_file"`
	StateDir     string       `json:"state_dir"`
	PollInterval string       `json:"poll_interval,omitempty"`
	Rules        []RuleConfig `json:"rules"`
	CITokensFile string       `json:"ci_tokens_file,omitempty"`
	WindowHours  string       `json:"window_hours,omitempty"`
}

// LoadConfig reads the config file at path and refuses with [ErrConfig] a file that [configTrust] refuses, that is over its
// cap, that is not exactly 1 JSON object with known fields and no key twice, that lacks a required field, or whose path is
// not absolute or interval out of range. The check sections are judged when they are built.
func LoadConfig(path string) (Config, error) {
	raw, err := readTrusted(path, configTrust, maxConfig)
	var c Config
	if err == nil {
		err = daemon.DecodeConfig(raw, &c)
	}
	if err == nil {
		err = c.validate()
	}
	if err != nil {
		return Config{}, fmt.Errorf("%w: %s: %w", ErrConfig, path, err)
	}
	return c, nil
}

func (c Config) validate() error {
	for _, f := range []struct{ name, value string }{
		{"coordinator_url", c.CoordinatorURL}, {"coordinator_pin", c.CoordinatorPin}, {"tenant", c.Tenant},
		{"key_file", c.KeyFile}, {"state_dir", c.StateDir},
	} {
		if f.value == "" {
			return fmt.Errorf("%s is required", f.name)
		}
	}
	for _, p := range []struct{ name, value string }{{"key_file", c.KeyFile}, {"state_dir", c.StateDir}, {"ci_tokens_file", c.CITokensFile}} {
		if p.value != "" && !filepath.IsAbs(p.value) {
			return fmt.Errorf("%s is not an absolute path", p.name)
		}
	}
	_, err := c.poll()
	return err
}

func (c Config) poll() (time.Duration, error) {
	if c.PollInterval == "" {
		return defaultPoll, nil
	}
	d, err := time.ParseDuration(c.PollInterval)
	if err != nil || d < minPoll || d > maxPoll {
		return 0, fmt.Errorf("poll_interval is not a duration from %s to %s", minPoll, maxPoll)
	}
	return d, nil
}
