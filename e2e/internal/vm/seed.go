package vm

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/crypto/ssh"
)

const (
	// Account is the guest's one account that the seed makes. The test logs in as nothing else, so every other account on
	// the guest is what the build under test made.
	Account   = "harness"
	seedLabel = "cidata"

	// controlPort is the port of the harness's own sshd in the guest. Once tlmaccess-apply has applied a document, only the
	// keys that it names get into the sshd on port 22, so the harness needs its own way in.
	controlPort = 2223
)

// controlSSHD is the configuration of the harness's own sshd. It reads nothing that the build under test writes, lets
// only the harness account in by that account's own authorized_keys, and shares only the host keys with the guest's sshd.
const controlSSHD = `Port %d
HostKey /etc/ssh/ssh_host_ed25519_key
PidFile none
AuthorizedKeysFile %%h/.ssh/authorized_keys
AllowUsers harness
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin no
UsePAM yes
`

// controlUnit's RuntimeDirectory is /run/sshd, the privilege separation directory that every sshd needs, which the
// guest's own ssh.service would remove with itself unless this keeps it too.
const controlUnit = `[Unit]
Description=the test harness's own sshd, which the build under test does not configure
After=network.target

[Service]
RuntimeDirectory=sshd
RuntimeDirectoryPreserve=yes
ExecStartPre=/usr/bin/ssh-keygen -A
ExecStart=/usr/sbin/sshd -D -e -f /etc/ssh/sshd_config_harness
Restart=on-failure

[Install]
WantedBy=multi-user.target
`

// journalOnConsole sends the guest's journal to its serial console, which the container logs, so that a failed test
// prints what apply and the guest's sshd said even when the guest is gone.
const journalOnConsole = "[Journal]\nForwardToConsole=yes\nMaxLevelConsole=info\nTTYPath=/dev/ttyS0\n"

// userData is the cloud-config of the guest, which holds nothing of the build under test. JSON is valid YAML, so a key is
// quoted by the encoder and never spliced in.
func userData(key ssh.PublicKey) ([]byte, error) {
	file := func(path, content string) map[string]string {
		return map[string]string{"path": path, "content": content}
	}
	doc := map[string]any{
		"users": []map[string]any{{
			"name":                Account,
			"shell":               "/bin/bash",
			"lock_passwd":         true,
			"sudo":                "ALL=(ALL) NOPASSWD:ALL",
			"ssh_authorized_keys": []string{strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key)))},
		}},
		"ssh_pwauth": false,
		"write_files": []map[string]string{
			file("/etc/ssh/sshd_config_harness", fmt.Sprintf(controlSSHD, controlPort)),
			file("/etc/systemd/system/harness-sshd.service", controlUnit),
			file("/etc/systemd/journald.conf.d/console.conf", journalOnConsole),
		},
		"runcmd": [][]string{
			{"systemctl", "restart", "systemd-journald"},
			{"systemctl", "daemon-reload"},
			{"systemctl", "enable", "--now", "harness-sshd.service"},
		},
	}
	b, err := json.Marshal(doc)
	if err != nil {
		return nil, fmt.Errorf("vm: user-data: %w", err)
	}
	return append([]byte("#cloud-config\n"), b...), nil
}

// metaData names the instance, which cloud-init needs to treat the first boot as a first boot.
func metaData(id string) ([]byte, error) {
	b, err := json.Marshal(map[string]string{"instance-id": id, "local-hostname": id})
	if err != nil {
		return nil, fmt.Errorf("vm: meta-data: %w", err)
	}
	return b, nil
}

func writeSeed(dir, id string, key ssh.PublicKey) error {
	user, err := userData(key)
	if err != nil {
		return err
	}
	meta, err := metaData(id)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o755); err != nil { //nolint:gosec // G301: the container that makes the ISO runs as the caller
		return fmt.Errorf("vm: %w", err)
	}
	for name, body := range map[string][]byte{"user-data": user, "meta-data": meta} {
		if err := os.WriteFile(filepath.Join(dir, name), body, 0o644); err != nil { //nolint:gosec // G306: the seed holds a public key
			return fmt.Errorf("vm: %w", err)
		}
	}
	return nil
}
