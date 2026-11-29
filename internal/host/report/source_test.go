//go:build unix

package report

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/tilism-labs/tilism-access/internal/host/platform"
	"github.com/tilism-labs/tilism-access/internal/host/runner"
	"github.com/tilism-labs/tilism-access/internal/host/runner/runnertest"
	"github.com/tilism-labs/tilism-access/pkg/hostreport"
)

const (
	cursor1 = "s=aa;i=1;b=bb;m=1;t=1;x=1"
	cursor2 = "s=aa;i=9;b=bb;m=2;t=2;x=2"
)

var sshdExes = []string{"/usr/sbin/sshd", "/usr/lib/openssh/sshd-session"}

func journalReader(out string, err error, args *[]string) Reader {
	run := &runnertest.Fake{Have: map[string]bool{"journalctl": true}, Script: func(cmd runner.Cmd) ([]byte, error) {
		*args = cmd.Args
		return []byte(out), err
	}}
	return Reader{Log: platform.LoginLog{JournalExes: sshdExes}, Run: run}
}

func TestReadJournalMatchesOnlyWhatJournaldStampsAndFollowsItsCursor(t *testing.T) {
	const entry = "1700000020.123456 s2 sshd-session[4]: one\n"
	capped := strings.Repeat(entry, hostreport.MaxBatch) + "    a continuation line\n-- cursor: " + cursor2 + "\n"
	cappedLines := slices.Repeat([]Line{{1_700_000_020_123_456, "s2 sshd-session[4]: one"}}, hostreport.MaxBatch)
	for _, c := range []struct {
		name    string
		out     string
		err     error
		want    Lines
		wantErr bool
	}{
		{"entries and the cursor after them, and a line without 6 digits after its point is counted and not read",
			entry + "1700000021.5 s2 x: two\n-- cursor: " + cursor2 + "\n",
			nil, Lines{proof: true, Lines: []Line{{1_700_000_020_123_456, "s2 sshd-session[4]: one"}}, End: Cursor{Journal: cursor2}, skipped: 1}, false},
		{"a quiet run prints nothing and keeps the cursor", "", nil, Lines{proof: true, End: Cursor{Journal: cursor1}}, false},
		{"a quiet run that says so keeps the cursor", "-- No entries --\n", nil, Lines{proof: true, End: Cursor{Journal: cursor1}}, false},
		{"an entry that no cursor follows", entry, nil, Lines{}, true},
		{"a cursor that holds what no cursor holds", entry + "-- cursor: s=aa --file=/x\n", nil, Lines{}, true},
		{"an output that hit the runner's cap, whose cursor was lost", entry, runner.ErrOutputTooLong, Lines{}, true},
		{"a command that failed", "", errors.New("exit status 1"), Lines{}, true},
		{"a batch of entries that printed more lines than that is a full read", capped, nil,
			Lines{proof: true, Lines: cappedLines, End: Cursor{Journal: cursor2}, skipped: 1, full: true}, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			var args []string
			got, err := journalReader(c.out, c.err, &args).Read(t.Context(), Cursor{Journal: cursor1}, time.Time{})
			if (err != nil) != c.wantErr || (err == nil && !reflect.DeepEqual(got, c.want)) {
				t.Fatalf("Read = %+v, %v; want %+v, failure %v", got, err, c.want, c.wantErr)
			}
			// journald stamps the uid, the executable and the transport itself. A match on a unit name or an identifier,
			// which a sender can choose, would let another process write proof.
			for _, m := range []string{"_UID=0", "_TRANSPORT=syslog", "_EXE=/usr/sbin/sshd", "_EXE=/usr/lib/openssh/sshd-session",
				"--after-cursor=" + cursor1, "--show-cursor", "-n", fmt.Sprint(hostreport.MaxBatch)} {
				if !slices.Contains(args, m) {
					t.Errorf("journalctl %v lacks %q", args, m)
				}
			}
			for _, a := range args {
				if strings.HasPrefix(a, "_SYSTEMD_UNIT=") || strings.HasPrefix(a, "SYSLOG_IDENTIFIER=") {
					t.Errorf("journalctl %v matches on %q, which a sender sets", args, a)
				}
			}
		})
	}
}

func TestReadRefusesACursorThatIsNoneOrNotThisSources(t *testing.T) {
	var args []string
	journal := journalReader("", errors.New("exit status 1"), &args)
	file := Reader{Log: platform.LoginLog{File: filepath.Join(t.TempDir(), "auth.log")}}
	for _, c := range []struct {
		name string
		r    Reader
		from Cursor
		want error
	}{
		{"no cursor for the journal", journal, Cursor{}, ErrNoCursor},
		{"no cursor for a file", file, Cursor{}, ErrNoCursor},
		{"a file's cursor for the journal", journal, Cursor{Inode: 4, Offset: 1}, nil},
		{"a journal cursor that is an option for journalctl", journal, Cursor{Journal: "--file=/x"}, nil},
		{"a journal cursor for a file", file, Cursor{Journal: cursor1}, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, err := c.r.Read(t.Context(), c.from, time.Time{})
			if err == nil || errors.Is(err, ErrNoCursor) != (c.want != nil) || strings.Contains(err.Error(), "journalctl") || strings.Contains(err.Error(), "no such file") {
				t.Errorf("Read = %v; want the refusal of the cursor (ErrNoCursor %v), before any read", err, c.want != nil)
			}
		})
	}
}

// The lookup that waited on a hung journalctl is an error, which a session judge takes as a connection it cannot prove.
func TestAJournalctlThatHangsEndsAtItsBound(t *testing.T) {
	run := &runnertest.Fake{Have: map[string]bool{"journalctl": true}, Script: func(c runner.Cmd) ([]byte, error) {
		<-c.Ctx.Done()
		return nil, c.Ctx.Err()
	}}
	r := Reader{Log: platform.LoginLog{JournalExes: sshdExes}, Run: run, timeout: 50 * time.Millisecond}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	start := time.Now()
	_, ok, err := r.Accepted(ctx, 4, time.Unix(1_700_000_010, 0))
	if took := time.Since(start); ok || !errors.Is(err, context.DeadlineExceeded) || took > 2*time.Second {
		t.Errorf("Accepted = %v, %v after %v; want a deadline error within 2 s", ok, err, took)
	}
}

func TestStartIsTheCursorAtTheEndOfTheSource(t *testing.T) {
	var args []string
	got, err := journalReader("-- cursor: "+cursor2+"\n", nil, &args).Start(t.Context())
	if err != nil || got != (Cursor{Journal: cursor2}) || !slices.Contains(args, "0") {
		t.Errorf("journal Start = %+v, %v with %v; want the cursor and a read of 0 entries", got, err, args)
	}
	for _, a := range args {
		if strings.Contains(a, "=") {
			t.Errorf("journal Start passed %q; want no match", a)
		}
	}
	if got, err := journalReader("", nil, &args).Start(t.Context()); err == nil {
		t.Errorf("Start of a journal with no entry = %+v; want an error", got)
	}
	l := newLog(t)
	l.write("Nov 17 04:21:11 s2 sshd[4]: old\n")
	st, err := os.Stat(l.path)
	if err != nil {
		t.Fatal(err)
	}
	got, err = Reader{Log: platform.LoginLog{File: l.path}}.Start(t.Context())
	if err != nil || got.Inode == 0 || got.Offset != uint64(st.Size()) { //nolint:gosec // G115: a fixture file has no negative size
		t.Errorf("file Start = %+v, %v; want the file's inode and its size %d", got, err, st.Size())
	}
}

type syslogFile struct {
	t    *testing.T
	path string
}

func newLog(t *testing.T) syslogFile { return syslogFile{t, filepath.Join(t.TempDir(), "auth.log")} }

func (l syslogFile) write(content string) {
	l.t.Helper()
	if err := os.WriteFile(l.path, []byte(content), 0o600); err != nil {
		l.t.Fatal(err)
	}
}

func (l syslogFile) append(content string) {
	l.t.Helper()
	f, err := os.OpenFile(l.path, os.O_APPEND|os.O_WRONLY, 0)
	if err == nil {
		_, err = f.WriteString(content)
		err = errors.Join(err, f.Close())
	}
	if err != nil {
		l.t.Fatal(err)
	}
}

func (l syslogFile) read(from Cursor) (Lines, error) {
	l.t.Helper()
	return Reader{Log: platform.LoginLog{File: l.path}}.Read(l.t.Context(), from, time.Date(2027, 1, 1, 0, 0, 30, 0, time.UTC))
}

func texts(ls Lines) []string {
	var out []string
	for _, l := range ls.Lines {
		out = append(out, l.Text)
	}
	return out
}

func TestReadFileGoesOnFromTheCursorAndNeverFromALinesOwnTime(t *testing.T) {
	l := newLog(t)
	l.write("Dec 31 23:59:00 s2 sshd[4]: before\n")
	start, err := Reader{Log: platform.LoginLog{File: l.path}}.Start(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	l.append("2099-01-01T00:00:00+00:00 s2 sshd[4]: dated far ahead\nno time\nDec 31 23:59:30 s2 sshd[4]: later\nDec 31 23:59")
	first, err := l.read(start)
	if err != nil || !slices.Equal(texts(first), []string{"s2 sshd[4]: dated far ahead", "s2 sshd[4]: later"}) || first.proof || first.skipped != 1 {
		t.Fatalf("first read = %+v, %v; want the 2 whole lines, as claims, and 1 line counted that has no time", first, err)
	}
	l.append(":40 s2 sshd[4]: finished\n")
	second, err := l.read(first.End)
	if err != nil || !slices.Equal(texts(second), []string{"s2 sshd[4]: finished"}) || second.skipped != 0 {
		t.Errorf("second read = %+v, %v; want the line that was finished, and nothing before it or lost", second, err)
	}
}

func TestReadFileStartsOverWhenTheFileWasRotatedOrTruncated(t *testing.T) {
	const line = "Dec 31 23:59:30 s2 sshd[4]: new\n"
	for _, c := range []struct {
		name   string
		change func(l syslogFile)
	}{
		{"a new file under the same name", func(l syslogFile) {
			next := l.path + ".new"
			if err := os.WriteFile(next, []byte(line), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Rename(next, l.path); err != nil {
				t.Fatal(err)
			}
		}},
		{"the same file, emptied and written again", func(l syslogFile) { l.write(line) }},
	} {
		t.Run(c.name, func(t *testing.T) {
			l := newLog(t)
			l.write("Dec 31 23:59:00 s2 sshd[4]: a much longer line than the new file holds, so the old offset is past its end\n")
			start, err := Reader{Log: platform.LoginLog{File: l.path}}.Start(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			c.change(l)
			if got, err := l.read(start); err != nil || !slices.Equal(texts(got), []string{"s2 sshd[4]: new"}) || got.skipped != 1 {
				t.Errorf("Read = %+v, %v; want the new file from its start, and the cut counted as 1 lost", got, err)
			}
		})
	}
}

func TestReadFileTakesAtMostABatchOfLinesAndPassesOverAnEndlessLine(t *testing.T) {
	l := newLog(t)
	l.write(strings.Repeat("Dec 31 23:59:30 s2 sshd[4]: x\n", hostreport.MaxBatch+1))
	start := Cursor{Inode: statIno(t, l.path)}
	got, err := l.read(start)
	if err != nil || len(got.Lines) != hostreport.MaxBatch {
		t.Fatalf("Read = %d lines, %v; want %d", len(got.Lines), err, hostreport.MaxBatch)
	}
	if rest, err := l.read(got.End); err != nil || len(rest.Lines) != 1 {
		t.Errorf("the next Read = %d lines, %v; want the 1 line that the cap left", len(rest.Lines), err)
	}

	l.write(strings.Repeat("x", readCap+10))
	got, err = l.read(start)
	if err != nil || got.skipped != 1 || got.End.Offset != readCap {
		t.Errorf("Read = skipped %d, offset %d, %v; want 1 line passed over and counted, and the cursor %d bytes on", got.skipped, got.End.Offset, err, readCap)
	}
}

func statIno(t *testing.T, path string) uint64 {
	t.Helper()
	var st unix.Stat_t
	if err := unix.Stat(path, &st); err != nil {
		t.Fatal(err)
	}
	return st.Ino
}

// A pipe that replaced the log would block an open that waits for a writer, so the read runs in its own goroutine and a
// broken guard is let go of by opening the pipe for writing.
func TestReadFileOpensOnlyARegularFileAndNeverWaitsOnAPipe(t *testing.T) {
	for _, c := range []struct {
		name string
		make func(path string) (string, error)
	}{
		{"a link", func(path string) (string, error) {
			return path, os.Symlink(filepath.Join(filepath.Dir(path), "real.log"), path)
		}},
		{"a pipe", func(path string) (string, error) { return path, unix.Mkfifo(path, 0o600) }},
		{"a device, which reads as an empty file", func(string) (string, error) { return "/dev/null", nil }},
	} {
		t.Run(c.name, func(t *testing.T) {
			l := newLog(t)
			if err := os.WriteFile(filepath.Join(filepath.Dir(l.path), "real.log"), []byte("Dec 31 23:59:30 s2 sshd[4]: x\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			var err error
			if l.path, err = c.make(l.path); err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() { _, err := l.read(Cursor{Inode: 1}); done <- err }()
			select {
			case err := <-done:
				if err == nil {
					t.Errorf("Read of %s gave no error", c.name)
				}
			case <-time.After(5 * time.Second):
				if f, err := os.OpenFile(l.path, os.O_RDWR, 0); err == nil {
					_ = f.Close()
				}
				t.Fatalf("Read of %s waited on it, and ended with %v once it was opened", c.name, <-done)
			}
		})
	}
}
