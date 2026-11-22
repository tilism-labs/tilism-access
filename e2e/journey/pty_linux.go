package journey

import (
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

// ptyColumns keeps a prompt on 1 line, so that a prompt's text is not split by the terminal's own wrapping.
const ptyColumns = 200

// openPTY makes a pseudo-terminal pair, and the caller closes both ends. The slave has echo off, which would put a typed
// passphrase into the output that an error prints, and output processing off, which would turn each line end into CR LF.
func openPTY() (master, slave *os.File, err error) {
	master, err = os.OpenFile("/dev/ptmx", os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		return nil, nil, fmt.Errorf("journey: open the pseudo-terminal: %w", err)
	}
	fail := func(step string, err error) (*os.File, *os.File, error) {
		_ = master.Close()
		return nil, nil, fmt.Errorf("journey: pseudo-terminal %s: %w", step, err)
	}
	fd := int(master.Fd())
	n, err := unix.IoctlGetInt(fd, unix.TIOCGPTN)
	if err != nil {
		return fail("number", err)
	}
	if err := unix.IoctlSetPointerInt(fd, unix.TIOCSPTLCK, 0); err != nil {
		return fail("unlock", err)
	}
	slave, err = os.OpenFile(fmt.Sprintf("/dev/pts/%d", n), os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		return fail("slave", err)
	}
	sfd := int(slave.Fd())
	tio, err := unix.IoctlGetTermios(sfd, unix.TCGETS)
	if err == nil {
		tio.Lflag &^= unix.ECHO
		tio.Oflag &^= unix.OPOST
		err = unix.IoctlSetTermios(sfd, unix.TCSETS, tio)
	}
	if err == nil {
		err = unix.IoctlSetWinsize(sfd, unix.TIOCSWINSZ, &unix.Winsize{Row: 24, Col: ptyColumns})
	}
	if err != nil {
		_ = slave.Close()
		return fail("settings", err)
	}
	return master, slave, nil
}
