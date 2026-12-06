package agentdir

import (
	"fmt"
	"os"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/client/sshconfig"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

// WriteSSHFiles writes the agent's ssh files for dir from head, the verified policy that holds the agent's key pub under name,
// with the approved logins that have not ended at now. exe is the tilism binary that ssh runs as `ensure`, and "" is the
// running one. The caller holds the agent lock, so that no 2 writers rewrite the files at once.
func WriteSSHFiles(dir, exe string, head policydoc.Doc, name string, pub ssh.PublicKey, now time.Time) error {
	if exe == "" {
		var err error
		if exe, err = os.Executable(); err != nil {
			return fmt.Errorf("the tilism program that ssh runs as ensure: %w", err)
		}
	}
	approved, err := keepApproved(dir, now)
	if err != nil {
		return fmt.Errorf("the agent's approved certificates could not be read: %w", err)
	}
	if _, err := sshconfig.WriteAgent(sshconfig.AgentInput{Dir: dir, Exe: exe, Head: head, Agent: name, Key: pub, Approved: approved}); err != nil {
		return fmt.Errorf("the agent's ssh files could not be written: %w", err)
	}
	return nil
}
