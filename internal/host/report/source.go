//go:build unix

package report

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/tilism-labs/tilism-access/internal/host/platform"
	"github.com/tilism-labs/tilism-access/internal/host/runner"
	"github.com/tilism-labs/tilism-access/internal/sshdlog"
	"github.com/tilism-labs/tilism-access/pkg/hostreport"
)

const (
	// readCap bounds the work of one run and is not a place that lines are lost: the cursor stops after the lines taken,
	// and the next run goes on from there.
	readCap         = 1 << 20
	microDigits     = 6
	cursorPrefix    = "-- cursor: "
	noEntries       = "-- No entries --"
	journalctlBound = 30 * time.Second
)

// journalCursor holds a journald cursor to the characters it is made of and a length, because the cursor goes back into
// journalctl's argument list.
var journalCursor = regexp.MustCompile(`^[0-9A-Za-z=;]{1,256}$`)

// ErrNoCursor means that the host has no cursor yet. [Reader.Start] makes the first one, so the log's history is not
// reported as new logins and no run guesses where a missing cursor was.
var ErrNoCursor = errors.New("report: the login log has no cursor yet")

type commander interface {
	Output(c runner.Cmd) ([]byte, error)
}

type Reader struct {
	Log     platform.LoginLog
	Run     commander
	timeout time.Duration
}

// Start is the cursor at the end of the source as it is now.
func (r Reader) Start(ctx context.Context) (Cursor, error) {
	if len(r.Log.JournalExes) > 0 {
		// No field match, so that the cursor is the journal's tail and not the last entry of some sender.
		_, cursor, err := r.journalctl(ctx, "-n", "0")
		if err == nil && cursor == "" {
			err = errors.New("report: the journal has no entry to start from")
		}
		return Cursor{Journal: cursor}, err
	}
	f, size, ino, err := openLog(r.Log.File)
	if err != nil {
		return Cursor{}, fmt.Errorf("report: login log: %w", err)
	}
	_ = f.Close()
	return Cursor{Inode: ino, Offset: uint64(size)}, nil //nolint:gosec // G115: fstat gives no negative size
}

// Read returns at most [hostreport.MaxBatch] lines after from and the cursor that follows them; only journal lines from
// uid 0 with the executable of sshd or sshd-session, sent to syslog, are proof, and syslog file lines are claims. A
// line's own time never moves the cursor, because a sender can set that time.
func (r Reader) Read(ctx context.Context, from Cursor, now time.Time) (Lines, error) {
	if from == (Cursor{}) {
		return Lines{}, ErrNoCursor
	}
	if len(r.Log.JournalExes) > 0 {
		return r.journal(ctx, from)
	}
	return r.file(from, now)
}

// owns is whether c is a cursor of r's source. [LoginStep] takes a cursor of the other source for none, which Read would
// refuse in every run.
func (r Reader) owns(c Cursor) bool {
	if len(r.Log.JournalExes) > 0 {
		return c.Journal != ""
	}
	return c.Inode != 0
}

func (r Reader) journal(ctx context.Context, from Cursor) (Lines, error) {
	if !journalCursor.MatchString(from.Journal) {
		return Lines{}, errors.New("report: the cursor is not one of the journal's")
	}
	args := append([]string{"-n", strconv.Itoa(hostreport.MaxBatch), "--after-cursor=" + from.Journal}, sshdlog.Match(r.Log.JournalExes)...)
	entries, cursor, err := r.journalctl(ctx, args...)
	if err != nil {
		return Lines{}, err
	}
	if cursor == "" {
		cursor = from.Journal
	}
	ls := Lines{proof: true, End: Cursor{Journal: cursor}, full: len(entries) >= hostreport.MaxBatch}
	for _, l := range entries {
		if line, ok := journalLine(l); ok {
			ls.Lines = append(ls.Lines, line)
		} else {
			ls.skipped++
		}
	}
	return ls, nil
}

func journalLine(l string) (Line, bool) {
	stamp, rest, ok := strings.Cut(l, " ")
	sec, frac, point := strings.Cut(stamp, ".")
	at, err := strconv.ParseUint(sec+frac, 10, 63)
	return Line{int64(at), rest}, ok && point && len(frac) == microDigits && err == nil
}

// journalctl runs journalctl with args and returns the entries that it printed and the cursor, its last line, which no
// message can come after. An output that hit the runner's cap is an error, and the cursor is "" when no entry matched.
func (r Reader) journalctl(ctx context.Context, args ...string) (entries []string, cursor string, err error) {
	args = append([]string{"-o", "short-unix", "--no-pager", "-q", "--show-cursor"}, args...)
	ctx, cancel := context.WithTimeout(ctx, cmp.Or(r.timeout, journalctlBound))
	defer cancel()
	out, err := r.Run.Output(runner.Cmd{Ctx: ctx, Name: "journalctl", Args: args})
	if err != nil {
		return nil, "", fmt.Errorf("report: journalctl: %w", err)
	}
	text := strings.TrimSuffix(string(out), "\n")
	// systemd 259 prints no cursor line unless an entry matched: with -q it prints nothing, and without -q this line.
	if text == "" || text == noEntries {
		return nil, "", nil
	}
	body, last := "", text
	if i := strings.LastIndexByte(text, '\n'); i >= 0 {
		body, last = text[:i], text[i+1:]
	}
	cursor, ok := strings.CutPrefix(last, cursorPrefix)
	if !ok || !journalCursor.MatchString(cursor) {
		return nil, "", errors.New("report: journalctl gave no cursor")
	}
	if body != "" {
		entries = strings.Split(body, "\n")
	}
	return entries, cursor, nil
}

func (r Reader) file(from Cursor, now time.Time) (Lines, error) {
	if from.Inode == 0 {
		return Lines{}, errors.New("report: the cursor is not one of a file's")
	}
	f, size, ino, err := openLog(r.Log.File)
	if err != nil {
		return Lines{}, fmt.Errorf("report: login log: %w", err)
	}
	defer func() { _ = f.Close() }()
	var ls Lines
	off := int64(from.Offset) //nolint:gosec // G115: an offset that this package stored from an int64
	if from.Inode != ino || off > size {
		// The cut counts as 1 lost line, since nothing says how many lines the old file held past the cursor.
		off, ls.skipped = 0, 1
	}
	buf := make([]byte, min(size-off, readCap))
	n, err := f.ReadAt(buf, off)
	if err != nil && !errors.Is(err, io.EOF) {
		return Lines{}, fmt.Errorf("report: login log: %w", err)
	}
	buf = buf[:n]
	// Only whole lines are taken, so that a line that sshd is still writing is read once it ends.
	whole := bytes.LastIndexByte(buf, '\n') + 1
	if whole == 0 && len(buf) == readCap {
		// A line longer than a whole read would stop every later run, so it is passed over and counted.
		ls.End, ls.skipped = fileCursor(ino, off+readCap), ls.skipped+1
		return ls, nil
	}
	consumed := 0
	for taken := 0; consumed < whole && taken < hostreport.MaxBatch; taken++ {
		end := consumed + bytes.IndexByte(buf[consumed:whole], '\n')
		if at, text, ok := syslogTime(string(buf[consumed:end]), now); ok {
			ls.Lines = append(ls.Lines, Line{at, text})
		} else {
			ls.skipped++
		}
		consumed = end + 1
	}
	ls.End = fileCursor(ino, off+int64(consumed))
	return ls, nil
}

func fileCursor(ino uint64, off int64) Cursor { return Cursor{Inode: ino, Offset: uint64(max(off, 0))} }

// syslogTime splits a syslog line into its time and the rest, and a time with no year is the latest one that is not
// past now by more than a day. The sender chose that time, so it dates a claim and nothing else.
func syslogTime(line string, now time.Time) (at int64, text string, ok bool) {
	if stamp, rest, found := strings.Cut(line, " "); found {
		if t, err := time.Parse(time.RFC3339Nano, stamp); err == nil {
			return t.UnixMicro(), rest, true
		}
	}
	if len(line) > len(time.Stamp) && line[len(time.Stamp)] == ' ' {
		if t, err := time.ParseInLocation(time.Stamp, line[:len(time.Stamp)], time.Local); err == nil {
			t = t.AddDate(now.Year(), 0, 0)
			if t.After(now.AddDate(0, 0, 1)) {
				t = t.AddDate(-1, 0, 0)
			}
			return t.UnixMicro(), line[len(time.Stamp)+1:], true
		}
	}
	return 0, "", false
}
