package platform

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"github.com/tilism-labs/tilism-access/internal/host/rootowned"
	"github.com/tilism-labs/tilism-access/internal/names"
)

// Profile is the values-only description of a variant: a name and paths, never a command or an argument, so a profile
// cannot widen what runner.Host runs. It is decoded strictly, and an invalid profile stops the host from applying
// anything.
type Profile struct {
	Variant string `json:"variant"`

	SSHDConfig string `json:"sshd_config"`
	DropIn     string `json:"drop_in"`
	HostPub    string `json:"host_pub"`
	SudoersDir string `json:"sudoers_dir"`
	// PrivsepDir is the directory that sshd chroots its unprivileged child into, which sshd -t and sshd -i refuse to run
	// without. A host whose sshd starts on the first connection has none before it.
	PrivsepDir string `json:"privsep_dir"`
}

// Paths are the files and directories tilism reads or writes through the profile, which Select requires to be root-owned.
func (p Profile) Paths() []string {
	return []string{p.SSHDConfig, p.DropIn, p.HostPub, p.SudoersDir, p.PrivsepDir}
}

// DecodeProfile reads a profile strictly: unknown fields and trailing data are errors, and so is a variant that is not
// a name and a path that is not absolute and clean.
func DecodeProfile(raw []byte) (Profile, error) {
	var p Profile
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return Profile{}, fmt.Errorf("profile: %w", err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return Profile{}, errors.New("profile: trailing data after the object")
	}
	if !names.ValidAccount(p.Variant) {
		return Profile{}, fmt.Errorf("profile: variant %q is not a name", p.Variant)
	}
	for _, path := range p.Paths() {
		if rootowned.Unclean(path) != "" || path == "/" {
			return Profile{}, fmt.Errorf("profile: %q is not a clean absolute path other than /", path)
		}
	}
	return p, nil
}

// SHA256 is the digest of the profile's embedded bytes, which a host pins at enrolment.
func SHA256(raw []byte) string {
	s := sha256.Sum256(raw)
	return hex.EncodeToString(s[:])
}
