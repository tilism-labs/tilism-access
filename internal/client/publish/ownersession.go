package publish

import (
	"context"
	"fmt"

	"github.com/tilism-labs/tilism-access/internal/client/enrol"
	"github.com/tilism-labs/tilism-access/internal/client/hosts"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/client/sshconfig"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

// notYetApplied ends the advice of every command that logs in to an enrolled server as the owner. The command does not try
// the owner's own login as well, because a server that has applied takes only the owner certificate.
const notYetApplied = "A server that has not applied its first grants document refuses the owner's login for a while. Run tilism status, and run this again once it shows the server applied."

// writeOwnerConfig writes the owner's ssh config for head and the pins of this device. The caller holds the owner lock,
// which [sshconfig.Write] and [hosts.Load] need held.
func (p Publisher) writeOwnerConfig(paths localstate.Paths, head policydoc.Doc) (enrol.OwnerConfig, error) {
	return p.writeConfig(paths, head, enrol.WriteOwnerConfig)
}

// writePrivateOwnerConfig is [Publisher.writeOwnerConfig] into a directory of this run, for the caller that takes no owner
// lock and so writes none of the owner's files. The caller closes the config.
func (p Publisher) writePrivateOwnerConfig(paths localstate.Paths, head policydoc.Doc) (enrol.OwnerConfig, error) {
	return p.writeConfig(paths, head, enrol.WritePrivateOwnerConfig)
}

func (p Publisher) writeConfig(paths localstate.Paths, head policydoc.Doc, write func(sshconfig.Input) (enrol.OwnerConfig, error)) (enrol.OwnerConfig, error) {
	pins, err := hosts.Load(paths.Owner)
	if err != nil {
		return enrol.OwnerConfig{}, err
	}
	config, err := write(sshconfig.Input{State: paths.Owner, Exe: p.Exe, Head: head, Hosts: pins})
	if err != nil {
		return enrol.OwnerConfig{}, fmt.Errorf("the ssh config can't be written, so nothing was run on the server: %w", err)
	}
	return config, nil
}

// ownerConfigOfStoredHead is [Publisher.writeOwnerConfig] for the head that this device last stored, which reads no network,
// under its own owner lock. The lock is released before any ssh runs.
func (p Publisher) ownerConfigOfStoredHead(ctx context.Context) (enrol.OwnerConfig, error) {
	var config enrol.OwnerConfig
	err := p.Admin.LockedState(func(paths localstate.Paths, _ *keys.State) error {
		head, err := p.StoredHead(ctx, paths)
		if err != nil {
			return fmt.Errorf("the policy that this device last stored can't be read, so no ssh config can be written for the server. Run tilism login: %w", err)
		}
		config, err = p.writeOwnerConfig(paths, head.Doc())
		return err
	})
	return config, err
}
