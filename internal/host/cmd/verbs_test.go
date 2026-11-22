//go:build unix

package cmd

import (
	"os"
	"strings"
	"testing"
	"time"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/host/spool"
)

func TestTheCommandLineNamesAVerbAndItsOwnFlagsOnly(t *testing.T) {
	for _, c := range []struct {
		name string
		args []string
		code int
		out  string
	}{
		{"--help starts with the description", []string{"--help"}, exitUsage, ""},
		{"no verb is usage", nil, exitUsage, ""},
		{"an unknown verb is usage", []string{"apply"}, exitUsage, ""},
		{"a flag that the verb does not take is usage", []string{"status", "--again"}, exitUsage, ""},
		{"verify-release with no directory is usage", []string{"verify-release"}, exitUsage, ""},
		{"verify-release with 2 directories is usage", []string{"verify-release", "/a", "/b"}, exitUsage, ""},
		{"--version prints the name and the version", []string{"--version"}, exitOK, Name + " v-test\n"},
		{"version answers in JSON", []string{"version"}, exitOK, `{"build":"v-test@0123abcd","v":1,"version":"v-test"}` + "\n"},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t)
			if code := r.run("", c.args...); code != c.code || r.out.String() != c.out {
				t.Errorf("exited %d printing %q; want %d and %q", code, r.out.String(), c.code, c.out)
			}
			if c.args == nil || c.args[0] == "--help" {
				if first, _, _ := strings.Cut(r.errOut.String(), "\n"); first != Description {
					t.Errorf("the first usage line is %q, want the description", first)
				}
			}
		})
	}
}

func TestStatusPrintsTheSealedReportAsRootAndOnlyStatusJSONWithout(t *testing.T) {
	r := newRig(t).enrolled(testTenant)
	if code := r.run("", "status"); code != 0 || r.out.String() != r.read(r.path("outbox", spool.AppliedName))+"\n" {
		t.Errorf("status exited %d printing %q; want 0 and outbox/applied.json as it is", code, r.out.String())
	}
	for _, dir := range []string{"state", "outbox"} {
		if err := os.Chmod(r.path(dir), 0); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		_ = os.Chmod(r.path("state"), spool.StateMode)
		_ = os.Chmod(r.path("outbox"), spool.OutboxMode)
	})
	b, err := canon.Encode(&spool.Status{Running: true, Started: testNow.Unix()})
	if err != nil {
		t.Fatal(err)
	}
	r.write(r.path(spool.StatusName), string(b))
	r.root = false
	want := `{"running":true,"started":1900000000,"v":1,"version":"v-test"}` + "\n"
	if code := r.run("", "status"); code != 0 || r.out.String() != want {
		t.Errorf("status without root exited %d printing %q (%s); want 0 and %q", code, r.out.String(), r.errOut.String(), want)
	}
}

func TestStatusBeforeAnyReportSaysSo(t *testing.T) {
	r := newRig(t)
	if code := r.run("", "status"); code != exitFail || !strings.Contains(r.errOut.String(), "no applied report yet") {
		t.Errorf("status exited %d with %q; want 1 and no report yet", code, r.errOut.String())
	}
}

const startUnit = `run "systemctl" "start" "--no-block" "tlmaccess-apply.service"`

func TestPullWaitsForARunThatStartedAfterItsReport(t *testing.T) {
	for _, c := range []struct {
		name     string
		started  int64
		running  bool
		systemd  bool
		after    time.Duration
		code     int
		starts   int
		answered bool
	}{
		{"a run that started after the report and ended answers it", testNow.Unix() + 1, false, false, 0, exitOK, 0, true},
		{"a run that started after the report and still runs does not yet", testNow.Unix() + 1, true, false, 0, exitFail, 0, false},
		{"a run that started before the report does not", testNow.Unix(), false, false, 0, exitFail, 0, false},
		{"on systemd with no run, pull starts apply's unit once", testNow.Unix(), false, true, 0, exitFail, 1, false},
		{"on systemd, pull starts no unit before sync has had its time", testNow.Unix(), false, true, time.Hour, exitFail, 0, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t).enrolled(testTenant)
			before, err := r.applied()
			if err != nil {
				t.Fatal(err)
			}
			b, err := canon.Encode(&spool.Status{Running: c.running, Started: c.started})
			if err != nil {
				t.Fatal(err)
			}
			r.write(r.path(spool.StatusName), string(b))
			r.systemd, r.pull.StartAfter = c.systemd, c.after
			r.fake.Reset()
			code := r.run("", "pull")
			var got pulled
			if err := r.decode(&got); err != nil || code != c.code || got.Answered != c.answered {
				t.Errorf("pull exited %d printing %q (%v); want %d and answered %v", code, r.out.String(), err, c.code, c.answered)
			}
			if n := strings.Count(r.fake.Log(), startUnit); n != c.starts {
				t.Errorf("pull started apply's unit %d times, want %d:\n%s", n, c.starts, r.fake.Log())
			}
			if after, err := r.applied(); err != nil || after.Nonce == before.Nonce {
				t.Errorf("pull left the report with nonce %q (%v); want a fresh one", after.Nonce, err)
			}
		})
	}
}

func TestPullOnAnAppliedHostReissuesTheReportThatNamesItsDocumentOrStartsARunAtOnce(t *testing.T) {
	for _, c := range []struct {
		name           string
		report, rolled bool
		starts         int
	}{
		{"a report that names the document is reissued", true, false, 0},
		{"with no report that names it, pull starts a run at once", false, false, 1},
		{"a rolled-back host gets no report, and pull starts a run at once", true, true, 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t).withApplied()
			before, err := r.applied()
			if err != nil {
				t.Fatal(err)
			}
			if !c.report {
				_ = os.Remove(r.path("outbox", spool.AppliedName))
			}
			if c.rolled {
				r.write(r.path("state", "rolled-back.json"), "{}")
			}
			r.systemd = true
			r.fake.Reset()
			if code := r.run("", "pull"); code != exitFail {
				t.Errorf("pull with no run to answer exited %d, want 1: %s", code, r.errOut.String())
			}
			if n := strings.Count(r.fake.Log(), startUnit); n != c.starts {
				t.Errorf("pull started apply's unit %d times, want %d:\n%s", n, c.starts, r.fake.Log())
			}
			after, err := r.applied()
			if c.rolled {
				if err != nil || after.Nonce != before.Nonce {
					t.Errorf("pull on a rolled-back host left the report %+v (%v); want %+v as it was", after, err, before)
				}
				return
			}
			if !c.report {
				if err == nil {
					t.Errorf("pull wrote a report %+v that no run made", after)
				}
				return
			}
			if err != nil || after.Nonce == before.Nonce || after.TimeMark != appliedMark || after.Records != before.Records || after.Hash != before.Hash {
				t.Errorf("pull reissued %+v (%v); want %+v with a fresh nonce", after, err, before)
			}
		})
	}
}
