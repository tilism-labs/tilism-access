package approvaljournal

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/tilism-labs/tilism-access/pkg/agentdoc"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
)

var epoch = time.Unix(1_800_000_000, 0)

const journalName = "journal"

func idN(n int) string { return fmt.Sprintf("%032x", n) }

func reqN(n int, ts time.Time) agentdoc.Request {
	return agentdoc.Request{ID: idN(n), TS: uint64(ts.Unix())} //nolint:gosec // a fixed positive time
}

func signedAt(n int, ts time.Time) line {
	digest, err := DigestOf(reqN(n, ts))
	if err != nil {
		panic(err)
	}
	return line{ID: idN(n), TS: uint64(ts.Unix()), Phase: phaseSigned, Cert: []byte("certificate"), Digest: digest} //nolint:gosec // a fixed positive time
}

func fileOf(lines ...line) []byte {
	var out []byte
	for _, l := range lines {
		out = append(out, marshal(l)...)
	}
	return out
}

func journalIn(t *testing.T, content []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), journalName)
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func openedAt(t *testing.T, path string, at time.Time) *Journal {
	t.Helper()
	j, err := Open(path, at)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { _ = j.Close() })
	return j
}

func TestOpenJournalRefusesALineItCannotBelieve(t *testing.T) {
	good := signedAt(1, epoch)
	with := func(edit func(*line)) []byte {
		l := good
		edit(&l)
		return fileOf(l)
	}
	for _, row := range []struct {
		name    string
		content []byte
	}{
		// The decoder fills the fields before the one that fails, so a line that is refused for its type must not be admitted.
		{"a ts of the wrong type", []byte(`{"id":"` + idN(1) + `","ts":"soon","phase":"signed","cert":"Y2VydA=="}` + "\n")},
		{"an ID in upper case", with(func(l *line) { l.ID = "ABCDEF0123456789ABCDEF0123456789" })},
		{"a ts that is no safe integer", with(func(l *line) { l.TS = 1 << 60 })},
		{"a phase that is neither signed nor posted", with(func(l *line) { l.Phase = "refused" })},
		{"a signed line with no certificate", with(func(l *line) { l.Cert = nil })},
		{"a certificate over the coordinator's cap", with(func(l *line) { l.Cert = make([]byte, ownerv1.MaxCert+1) })},
		{"a signed line with no request digest", with(func(l *line) { l.Digest = nil })},
		{"a signed line with a digest of the wrong length", with(func(l *line) { l.Digest = l.Digest[:sha256.Size-1] })},
		{"a posted line that follows no signed line", fileOf(line{ID: good.ID, TS: good.TS, Phase: phasePosted})},
		{"a posted line that carries a certificate", fileOf(good, line{ID: good.ID, TS: good.TS, Phase: phasePosted, Cert: good.Cert})},
		{"a posted line that carries a digest", fileOf(good, line{ID: good.ID, TS: good.TS, Phase: phasePosted, Digest: good.Digest})},
	} {
		t.Run(row.name, func(t *testing.T) {
			if _, err := Open(journalIn(t, row.content), epoch); !errors.Is(err, ErrJournal) {
				t.Errorf("Open error = %v; want ErrJournal", err)
			}
		})
	}
}

func TestOpenJournalRefusesAFileOverItsCap(t *testing.T) {
	path := journalIn(t, nil)
	if err := os.Truncate(path, maxJournal+1); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(path, epoch); !errors.Is(err, ErrJournal) {
		t.Errorf("Open error = %v; want ErrJournal", err)
	}
}

func TestOpenJournalDropsALastLineThatACrashCutShort(t *testing.T) {
	whole := fileOf(signedAt(1, epoch))
	path := journalIn(t, append(bytes.Clone(whole), `{"id":"0000`...))
	j := openedAt(t, path, epoch)
	if !j.Signed(idN(1)) {
		t.Error("the whole line before the torn one was lost")
	}
	if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, whole) { //nolint:gosec // G304: a file of the test's own temp directory
		t.Errorf("the journal after start is %q, %v; want the whole line alone", got, err)
	}
}

func TestSignRefusesARequestThatHasASignedLineEvenAfterARestart(t *testing.T) {
	path := journalIn(t, nil)
	j := openedAt(t, path, epoch)
	if err := j.Sign(reqN(1, epoch), []byte("certificate")); err != nil {
		t.Fatal(err)
	}
	if err := j.Sign(reqN(1, epoch), []byte("another")); !errors.Is(err, ErrReplay) {
		t.Errorf("a second Sign error = %v; want ErrReplay", err)
	}
	if err := j.Close(); err != nil {
		t.Fatal(err)
	}
	j = openedAt(t, path, epoch)
	if err := j.Sign(reqN(1, epoch), []byte("another")); !errors.Is(err, ErrReplay) {
		t.Errorf("Sign after a restart error = %v; want ErrReplay", err)
	}
}

func TestAFailedAppendIsFinalAndCountsNothing(t *testing.T) {
	path := journalIn(t, nil)
	j := openedAt(t, path, epoch)
	if err := j.f.Close(); err != nil {
		t.Fatal(err)
	}
	if err := j.Sign(reqN(1, epoch), []byte("certificate")); !errors.Is(err, ErrJournal) {
		t.Fatalf("Sign on a closed file error = %v; want ErrJournal", err)
	}
	working, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0o600) //nolint:gosec // G304: a file of the test's own temp directory
	if err != nil {
		t.Fatal(err)
	}
	j.f = working
	if err := j.Sign(reqN(2, epoch), []byte("certificate")); !errors.Is(err, ErrJournal) {
		t.Errorf("Sign after the fault cleared error = %v; want ErrJournal", err)
	}
	if j.Signed(idN(1)) || j.Signed(idN(2)) {
		t.Error("a request whose line was not written counts as signed")
	}
}

func TestPostUploadsTheJournaledBytesBeforeItRecordsThemAndRecordsOnlyAnAnswer(t *testing.T) {
	path := journalIn(t, nil)
	j := openedAt(t, path, epoch)
	cert := []byte("the bytes that were signed")
	if err := j.Sign(reqN(1, epoch), cert); err != nil {
		t.Fatal(err)
	}
	var uploads [][]byte
	var ondisk []byte
	upload := func(fail error) Upload {
		return func(_ context.Context, id string, c []byte) error {
			if id != idN(1) {
				t.Errorf("uploaded %s; want %s", id, idN(1))
			}
			uploads = append(uploads, c)
			ondisk, _ = os.ReadFile(path) //nolint:gosec // G304: a file of the test's own temp directory
			return fail
		}
	}
	unsigned := func(context.Context, string, []byte) error {
		t.Error("a certificate went up for a request with no signed line")
		return nil
	}
	if err := j.Post(t.Context(), idN(9), unsigned); err == nil {
		t.Error("Post of a request with no signed line returned nil")
	}
	if err := j.Post(t.Context(), idN(1), upload(errors.New("coordinator down"))); err == nil {
		t.Fatal("Post of a failed upload returned nil")
	}
	if err := j.Close(); err != nil {
		t.Fatal(err)
	}
	j = openedAt(t, path, epoch)
	if p := j.Pending(epoch); len(p) != 1 || !bytes.Equal(p[0].Cert, cert) {
		t.Fatalf("Pending after a failed upload and a restart = %v; want the certificate", p)
	}
	if err := j.Post(t.Context(), idN(1), upload(nil)); err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(ondisk, []byte(`"phase":"signed"`)) || bytes.Contains(ondisk, []byte(`"phase":"posted"`)) {
		t.Errorf("when the upload ran, the journal held %q; want the signed line and no posted one", ondisk)
	}
	if err := j.Post(t.Context(), idN(1), upload(nil)); err != nil {
		t.Fatal(err)
	}
	if len(uploads) != 2 || !bytes.Equal(uploads[0], cert) || !bytes.Equal(uploads[1], cert) {
		t.Errorf("the uploads were %q; want 1 failed and 1 good, both of the journaled bytes and none for the posted request", uploads)
	}
	if p := j.Pending(epoch); len(p) != 0 {
		t.Errorf("Pending after a post = %v; want none", p)
	}

	if err := j.Sign(reqN(2, epoch), cert); err != nil {
		t.Fatal(err)
	}
	final := func(context.Context, string, []byte) error { return fmt.Errorf("%w: stale", ErrFinal) }
	if err := j.Post(t.Context(), idN(2), final); !errors.Is(err, ErrFinal) || len(j.Pending(epoch)) != 0 {
		t.Errorf("Post of a final answer = %v with %d pending; want the answer as the error and no line pending", err, len(j.Pending(epoch)))
	}
}

func TestCompactionKeepsALineUntilItsRequestCannotBeReplayed(t *testing.T) {
	for _, row := range []struct {
		name string
		ts   time.Time
		kept bool
	}{
		{"a request inside its window", epoch.Add(-899 * time.Second), true},
		{"a request a minute past its window", epoch.Add(-960 * time.Second), true},
		{"a request more than a minute past its window", epoch.Add(-961 * time.Second), false},
		{"a request ahead of the clock", epoch.Add(time.Hour), true},
	} {
		t.Run(row.name, func(t *testing.T) {
			j := openedAt(t, journalIn(t, fileOf(signedAt(1, row.ts))), epoch)
			if got := j.Signed(idN(1)); got != row.kept {
				t.Errorf("Signed after the start = %v; want %v", got, row.kept)
			}
		})
	}
}

func TestRetentionKeepsEveryLineThatIsInsideTheStoredWindow(t *testing.T) {
	for offset := -2 * int64(retention/time.Second); offset <= 60; offset++ {
		ts := epoch.Unix() + offset
		if agentdoc.CheckStoredWindow(uint64(ts), epoch) != nil { //nolint:gosec // a fixed positive time
			continue
		}
		if !(record{line: line{TS: uint64(ts)}}).keep(epoch) { //nolint:gosec // a fixed positive time
			t.Fatalf("a line %d seconds behind the clock is dropped, and its request is still inside the stored window", -offset)
		}
	}
}

func TestCompactRewritesTheFileOnlyWhenARecordWent(t *testing.T) {
	path := journalIn(t, fileOf(signedAt(1, epoch)))
	j := openedAt(t, path, epoch)
	stat := func() os.FileInfo {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		return info
	}
	opened := stat()
	if err := j.Compact(epoch.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if !os.SameFile(opened, stat()) {
		t.Error("compact replaced the file when no record had gone")
	}
	if err := j.Compact(epoch.Add(retention + time.Second)); err != nil {
		t.Fatal(err)
	}
	if os.SameFile(opened, stat()) || j.Signed(idN(1)) {
		t.Errorf("after compact the file is the same = %v and the record is held = %v; want a new file and no record", os.SameFile(opened, stat()), j.Signed(idN(1)))
	}
}
