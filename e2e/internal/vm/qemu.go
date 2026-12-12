package vm

import (
	"bytes"
	"context"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"strconv"
	"syscall"

	"github.com/tilism-labs/tilism-access/e2e/lab"
)

//go:embed qemu.Dockerfile
var buildContext embed.FS

const (
	qemuService    = "qemu"
	qemuDockerfile = "qemu.Dockerfile"

	guestMemory     = 1536
	containerMemory = "2g"
	// ForwardPort is the port that QEMU listens on inside its container, forwarded to the sshd of the guest that the build
	// under test configures.
	ForwardPort = 2222
	// Gateway is the address that QEMU's user network gives the host that runs it, as the guest sees it.
	Gateway = "10.0.2.2"

	kvmDevice = "/dev/kvm"
)

func NewLab() (*lab.Lab, error) {
	var fsys fs.FS = buildContext
	return lab.New(fsys)
}

// qemuArgs puts the guest on QEMU's user-mode network with restrict=on, which cuts it off from the host and everything
// beyond it, so the build under test cannot reach a network. The only exceptions are the forwards of the guest's 2 sshds.
func qemuArgs() []string {
	return []string{
		"qemu-system-x86_64", "-machine", "q35,accel=kvm", "-cpu", "host", "-smp", "2", "-m", strconv.Itoa(guestMemory),
		"-display", "none", "-vga", "std", "-monitor", "none", "-serial", "stdio", "-no-reboot",
		"-drive", "if=virtio,format=qcow2,file=/work/overlay.qcow2",
		"-drive", "media=cdrom,format=raw,readonly=on,file=/work/seed.iso",
		"-netdev", "user,id=net0,restrict=on," + forward(ForwardPort, 22) + "," + forward(controlPort, controlPort),
		"-device", "virtio-net-pci,netdev=net0",
	}
}

func forward(port, guest int) string {
	return "hostfwd=tcp:127.0.0.1:" + strconv.Itoa(port) + "-:" + strconv.Itoa(guest)
}

func prepareDisks(ctx context.Context, tag, workDir, baseDir, baseName string) error {
	script := `qemu-img create -q -f qcow2 -F qcow2 -b "/base/$1" /work/overlay.qcow2 && ` +
		`xorriso -as mkisofs -quiet -V ` + seedLabel + ` -J -r -o /work/seed.iso /work/seed`
	args := append(containerLimits(workDir, baseDir), "--rm", "--network", "none", tag, "sh", "-ceu", script, "sh", baseName)
	if _, err := docker(ctx, append([]string{"run"}, args...)...); err != nil {
		return fmt.Errorf("vm: prepare the disks: %w", err)
	}
	return nil
}

// startContainer runs QEMU as the caller, with no capability, only the device that KVM needs, and no network: the forward
// of the guest's sshd listens on the container's own loopback, and nothing is published on the runner VM.
func startContainer(ctx context.Context, tag, name, workDir, baseDir string) error {
	gid, err := kvmGroup()
	if err != nil {
		return err
	}
	args := append(containerLimits(workDir, baseDir), "-d", "--name", name, "--label", lab.Label+"=e2e-vm",
		"--network", "none", "--device", kvmDevice, "--group-add", gid, "--memory", containerMemory, tag)
	if _, err := docker(ctx, append([]string{"run"}, append(args, qemuArgs()...)...)...); err != nil {
		return fmt.Errorf("vm: start QEMU: %w", err)
	}
	return nil
}

// containerLimits are the arguments that every container of the harness has: the caller's own uid, no capability, no new
// privilege, a read-only root, and the work directory read-write and the base image's directory read-only.
func containerLimits(workDir, baseDir string) []string {
	return []string{
		"--user", strconv.Itoa(os.Getuid()) + ":" + strconv.Itoa(os.Getgid()),
		"--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--read-only", "--tmpfs", "/tmp", "--pids-limit", "256",
		"-v", workDir + ":/work", "-v", baseDir + ":/base:ro",
	}
}

// kvmGroup is the group id that owns /dev/kvm, which the container's user joins to open it. The container's own /etc/group
// has no say in it, so the id is the host's.
func kvmGroup() (string, error) {
	fi, err := os.Stat(kvmDevice)
	if err != nil {
		return "", fmt.Errorf("vm: this machine has no %s, so it cannot run a guest: %w", kvmDevice, err)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return "", errors.New("vm: cannot read the owner of " + kvmDevice)
	}
	return strconv.FormatUint(uint64(st.Gid), 10), nil
}

// docker runs `docker args` and returns its standard output. A nonzero exit is an error that carries standard error.
func docker(ctx context.Context, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, "docker", args...) //nolint:gosec // G204: the arguments are this package's literals and paths that the caller chose, each 1 argument
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		verb := ""
		if len(args) > 0 {
			verb = args[0]
		}
		return "", fmt.Errorf("docker %s: %w: %s", verb, err, bytes.TrimSpace(stderr.Bytes()))
	}
	return stdout.String(), nil
}
