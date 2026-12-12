package sshconfig

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"

	"github.com/tilism-labs/tlmaccess/internal/canon"
	"github.com/tilism-labs/tlmaccess/internal/client/localstate"
)

// Result is how an [Offer] ended. The zero value is none of them, so a caller that tests for a result never takes an
// error's missing result for one.
type Result int

// ResultManual covers every case in which tlmaccess did not edit the file and printed the 2 lines for the owner to add.
const (
	ResultPresent Result = iota + 1
	ResultAdded
	ResultDeclined
	ResultManual
)

// maxConfigBytes caps the read of ~/.ssh/config. A file over it is left alone.
const maxConfigBytes = 1 << 20

const backupSuffix = ".tilism-backup"

type OfferInput struct {
	// Home is the home directory that the password database gives, which is where ssh reads ~/.ssh/config, and EnvHome is
	// $HOME. When they differ, tlmaccess might edit a file that ssh never reads.
	Home, EnvHome string
	State         string
	// Uid is the user that runs tlmaccess, whose own files the offer edits and no one else's.
	Uid      int
	Terminal bool
	// Ask writes question, reads a yes or a no and returns it. An end of input is a no.
	Ask func(question string) (bool, error)
	Out io.Writer

	// lstat and write are replaced by tests, because no temporary tree can make a file that another user owns or a write
	// that fails after the backup was made.
	lstat func(name string) (os.FileInfo, error)
	write func(path string, data []byte, mode os.FileMode) error
}

// Offer puts the Include line at the top of ~/.ssh/config when the owner agrees. It stops at the first of: a path that fails
// [CheckPath] (an error), a file that has the line ([ResultPresent]), an earlier no ([ResultDeclined]), and no terminal or a
// file it must not edit ([ResultManual], which prints the 2 lines and writes nothing). A step that fails is an error and never
// [ResultAdded].
func Offer(ctx context.Context, in OfferInput) (Result, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	if in.lstat == nil {
		in.lstat = os.Lstat
	}
	if in.write == nil {
		in.write = localstate.WriteFileMode
	}
	path := ConfigPath(in.State)
	if err := CheckPath(path); err != nil {
		return 0, err
	}
	lines := IncludeLines(path)
	if !filepath.IsAbs(in.Home) {
		return manual(in.Out, lines, "this account has no home directory in the password database"), nil
	}
	sshDir := filepath.Join(in.Home, ".ssh")
	cfg := filepath.Join(sshDir, "config")
	file, err := readConfig(cfg)
	if err != nil {
		return failed(in.Out, lines, "~/.ssh/config can't be read", err)
	}
	if !file.tooLarge && Present(file.raw, in.Home, path) {
		return ResultPresent, nil
	}
	declined := filepath.Join(in.State, stateDir, declinedFile)
	switch _, err := os.Lstat(declined); {
	case err == nil:
		return ResultDeclined, nil
	case !errors.Is(err, fs.ErrNotExist):
		return failed(in.Out, lines, "Tilism Access's record of an earlier no can't be read", fmt.Errorf("sshconfig: %w", err))
	}
	if !in.Terminal {
		return manual(in.Out, lines, "Tilism Access asks only in a terminal"), nil
	}
	found, reason, err := inspect(in, sshDir, cfg, file.tooLarge)
	switch {
	case err != nil:
		return failed(in.Out, lines, "~/.ssh can't be read", err)
	case reason != "":
		return manual(in.Out, lines, reason), nil
	}
	yes, err := in.Ask(question(in.Out, lines, found.exists))
	switch {
	case err != nil:
		return failed(in.Out, lines, "the question was not answered", err)
	case !yes:
		if err := localstate.WriteFile(declined, nil); err != nil {
			return 0, err
		}
		say(in.Out, "Not added, and Tilism Access won't ask again. To use your servers by name, add the 2 lines yourself.\n")
		return ResultDeclined, nil
	}
	if err := ctx.Err(); err != nil {
		return failed(in.Out, lines, "Tilism Access was stopped before it wrote", err)
	}
	if err := add(in.write, cfg, file.raw, lines, found); err != nil {
		return failed(in.Out, lines, "the write failed", err)
	}
	say(in.Out, "Added the 2 lines to the top of ~/.ssh/config.\n")
	if found.exists {
		say(in.Out, "Your old file is saved as ~/.ssh/config%s.\n", backupSuffix)
	}
	return ResultAdded, nil
}

type config struct {
	raw      []byte
	tooLarge bool
}

// readConfig follows a link, as ssh does, but opens nothing that is not a regular file, because a FIFO would block the read
// for good.
func readConfig(cfg string) (config, error) {
	fi, err := os.Stat(cfg)
	switch {
	case errors.Is(err, fs.ErrNotExist), errors.Is(err, syscall.ENOTDIR), err == nil && !fi.Mode().IsRegular():
		return config{}, nil
	case err != nil:
		return config{}, fmt.Errorf("sshconfig: %w", err)
	}
	raw, err := localstate.ReadFile(cfg, maxConfigBytes)
	switch {
	case errors.Is(err, localstate.ErrTooLarge):
		return config{tooLarge: true}, nil
	case err != nil:
		return config{}, fmt.Errorf("sshconfig: %w", err)
	}
	return config{raw: raw}, nil
}

type existing struct {
	exists bool
	mode   os.FileMode
}

// inspect says why the offer must not edit cfg, or "" when it may. Every refusal is a judgement of the entry itself
// (Lstat), so that a link is never followed into a file that is not the user's.
func inspect(in OfferInput, sshDir, cfg string, tooLarge bool) (t existing, reason string, err error) {
	if filepath.Clean(in.Home) != filepath.Clean(in.EnvHome) {
		return t, fmt.Sprintf("ssh reads the config of %s, and $HOME is %s", canon.Quote([]byte(in.Home)), canon.Quote([]byte(in.EnvHome))), nil
	}
	dir, err := in.lstat(sshDir)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return existing{mode: 0o600}, "", nil
	case err != nil:
		return t, "", fmt.Errorf("sshconfig: %w", err)
	case dir.Mode()&fs.ModeSymlink != 0:
		return t, "~/.ssh is a symbolic link, which is usually a dotfiles directory", nil
	case !dir.IsDir():
		return t, "~/.ssh is not a directory", nil
	case !ownedBy(dir, in.Uid):
		return t, "~/.ssh is not yours", nil
	case dir.Mode().Perm()&0o200 == 0:
		return t, "~/.ssh is not writable", nil
	}
	fi, err := in.lstat(cfg)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return existing{mode: 0o600}, "", nil
	case err != nil:
		return t, "", fmt.Errorf("sshconfig: %w", err)
	case fi.Mode()&fs.ModeSymlink != 0:
		return t, "~/.ssh/config is a symbolic link, and Tilism Access leaves the file that it points to alone", nil
	case !fi.Mode().IsRegular():
		return t, "~/.ssh/config is not a regular file", nil
	case !ownedBy(fi, in.Uid):
		return t, "~/.ssh/config is not yours, and a rename would change its owner", nil
	case tooLarge:
		return t, fmt.Sprintf("~/.ssh/config is over %d bytes", maxConfigBytes), nil
	}
	return existing{exists: true, mode: fi.Mode().Perm()}, "", nil
}

// ownedBy reports whether fi is owned by the user uid. What can't be seen is not known to be the user's.
func ownedBy(fi os.FileInfo, uid int) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && int(st.Uid) == uid
}

// add saves old as cfg.tilism-backup and checks it before it writes the 2 lines in front of old, so that a failed backup
// leaves the config as it was.
func add(write func(string, []byte, os.FileMode) error, cfg string, old []byte, lines [2]string, t existing) error {
	if t.exists {
		if err := localstate.WriteFile(cfg+backupSuffix, old); err != nil {
			return err
		}
	}
	return write(cfg, append([]byte(lines[0]+"\n"+lines[1]+"\n"), old...), t.mode)
}

func question(out io.Writer, lines [2]string, backup bool) string {
	note := ""
	if backup {
		note = ", after it saves the old file as ~/.ssh/config" + backupSuffix
	}
	say(out, "To use your servers by name, Tilism Access can add these 2 lines at the top of ~/.ssh/config%s:\n  %s\n  %s\n", note, lines[0], lines[1])
	return "Add them?"
}

func manual(out io.Writer, lines [2]string, reason string) Result {
	say(out, "Tilism Access did not change ~/.ssh/config: %s. To use your servers by name, add these 2 lines at the top of it yourself:\n  %s\n  %s\n", reason, lines[0], lines[1])
	return ResultManual
}

// failed is [manual] for a step that went wrong, with the error that the caller reports. The setup that called [Offer] never
// offers again, so the 2 lines are the owner's only way to learn of them.
func failed(out io.Writer, lines [2]string, reason string, err error) (Result, error) {
	manual(out, lines, reason)
	return 0, err
}

func say(w io.Writer, format string, args ...any) { _, _ = fmt.Fprintf(w, format, args...) }
