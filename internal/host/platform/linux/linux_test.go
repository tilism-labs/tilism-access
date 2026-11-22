package linux_test

import (
	"errors"
	"io/fs"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/tilism-labs/tilism-access/internal/host/platform"
	"github.com/tilism-labs/tilism-access/internal/host/platform/linux"
)

type unreadable struct{ fs.FS }

func (unreadable) Open(string) (fs.File, error) { return nil, fs.ErrPermission }

func host(files ...string) fstest.MapFS {
	m := fstest.MapFS{}
	for _, f := range files {
		m[f] = &fstest.MapFile{}
	}
	return m
}

func build(t *testing.T, h fs.FS, tools ...string) platform.Platform {
	t.Helper()
	p, err := platform.DecodeProfile(linux.OS(nil).Variants[0].Profile)
	if err != nil {
		t.Fatal(err)
	}
	return linux.OS(func(tool string) bool { return slices.Contains(tools, tool) }).Variants[0].New(p, h, h)
}

func TestDetectReadsTheOsReleaseID(t *testing.T) {
	for _, c := range []struct {
		name string
		host fs.FS
		want platform.Facts
		fail bool
	}{
		{"a plain ID", fstest.MapFS{"etc/os-release": {Data: []byte("NAME=Debian\nID=debian\n")}}, platform.Facts{OS: "linux", ID: "debian"}, false},
		{"a quoted ID in capitals", fstest.MapFS{"etc/os-release": {Data: []byte("ID=\"Rocky\"\n")}}, platform.Facts{OS: "linux", ID: "rocky"}, false},
		{"no os-release", fstest.MapFS{}, platform.Facts{OS: "linux"}, false},
		{"an appliance marker beside the ID", fstest.MapFS{"etc/os-release": {Data: []byte("ID=debian\n")}, "usr/bin/midclt": {}}, platform.Facts{OS: "linux", ID: "debian", Marker: "/usr/bin/midclt"}, false},
		{"an os-release that cannot be read", unreadable{fstest.MapFS{"etc/os-release": {}}}, platform.Facts{}, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			got, err := linux.Detect(c.host)
			if (err != nil) != c.fail || got != c.want {
				t.Fatalf("Detect = %+v, %v; want %+v, failure %v", got, err, c.want, c.fail)
			}
		})
	}
}

func words(a platform.Argv) string { return strings.Join(append([]string{a.Name}, a.Args...), " ") }

func TestReloadSshdFollowsTheInitSystemAndWhetherSshdIsUp(t *testing.T) {
	const (
		systemd    = "run/systemd/system"
		sshService = "lib/systemd/system/ssh.service"
	)
	for _, c := range []struct {
		name   string
		tools  []string
		files  []string
		init   platform.Init
		argv   string
		active []string
		want   string
	}{
		{"Debian names the unit ssh", []string{"systemctl"}, []string{systemd, sshService}, platform.InitSystemd,
			"systemctl reload ssh.service", []string{"systemctl is-active --quiet ssh.service"}, "reload"},
		{"RHEL names the unit sshd", []string{"systemctl"}, []string{systemd, "usr/lib/systemd/system/sshd.service"}, platform.InitSystemd,
			"systemctl reload sshd.service", []string{"systemctl is-active --quiet sshd.service"}, "reload"},
		{"Ubuntu before the first connection, with only ssh.socket listening", []string{"systemctl"}, []string{systemd, sshService}, platform.InitSystemd,
			"systemctl reload ssh.service", []string{"systemctl is-active --quiet ssh.socket"}, "skip"},
		{"systemd with sshd neither running nor socket-activated", []string{"systemctl"}, []string{systemd, sshService}, platform.InitSystemd,
			"systemctl reload ssh.service", nil, "refuse"},
		{"systemd with no ssh or sshd unit", []string{"systemctl"}, []string{systemd}, platform.InitSystemd, "", nil, "no way"},
		{"OpenRC", []string{"rc-service"}, nil, platform.InitOpenRC, "rc-service sshd reload", nil, "reload"},
		{"sysvinit on Debian", []string{"service"}, []string{"etc/init.d/ssh"}, platform.InitService, "service ssh reload", nil, "reload"},
		{"systemctl installed in a container where systemd is not PID 1", []string{"systemctl"}, nil, platform.InitNone, "", nil, "no way"},
	} {
		t.Run(c.name, func(t *testing.T) {
			p := build(t, host(c.files...), c.tools...)
			r, err := p.ReloadSshd()
			got := "no way"
			if err == nil {
				need, nerr := r.Needed(func(a platform.Argv) bool { return slices.Contains(c.active, words(a)) })
				got = map[bool]string{true: "reload", false: "skip"}[need]
				if nerr != nil {
					got = "refuse"
				}
			}
			if p.Init() != c.init || got != c.want || (err == nil && words(r.Argv) != c.argv) {
				t.Fatalf("Init %q, ReloadSshd %q, outcome %q (%v); want %q, %q and %q", p.Init(), words(r.Argv), got, err, c.init, c.argv, c.want)
			}
		})
	}
}

// BusyBox's adduser leaves "!", which sshd refuses under UsePAM=no, so the star is set after it with chpasswd -e.
func TestSetProbePasswordIsNeededOnlyWhereAdduserMadeTheAccount(t *testing.T) {
	for _, c := range []struct {
		name  string
		tools []string
		want  string
		stdin string
	}{
		{"useradd", []string{"useradd"}, "", ""},
		{"adduser", []string{"adduser"}, "chpasswd -e", "tlmaccess-probe:*\n"},
	} {
		t.Run(c.name, func(t *testing.T) {
			a, ok := build(t, host(), c.tools...).SetProbePassword("tlmaccess-probe")
			if ok != (c.want != "") || (ok && words(a) != c.want) || a.Stdin != c.stdin {
				t.Errorf("SetProbePassword = %q, stdin %q, %v; want %q and stdin %q", words(a), a.Stdin, ok, c.want, c.stdin)
			}
		})
	}
}

func TestRevertTimerIsASystemdTimerOnlyWhereSystemdRuns(t *testing.T) {
	const want = "systemd-run --quiet --collect --on-active=91s -p AccuracySec=1s --unit=tlmaccess-revert-ID1 systemctl start tlmaccess-apply.service"
	for _, c := range []struct {
		name  string
		tools []string
		files []string
		argv  string
	}{
		{"systemd with systemd-run", []string{"systemctl", "systemd-run"}, []string{"run/systemd/system"}, want},
		{"systemd without systemd-run", []string{"systemctl"}, []string{"run/systemd/system"}, ""},
		{"OpenRC", []string{"rc-service", "systemd-run"}, nil, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			a, ok := build(t, host(c.files...), c.tools...).RevertTimer("ID1", 90*time.Second)
			if got := words(a); ok != (c.argv != "") || (ok && got != c.argv) {
				t.Errorf("RevertTimer = %q, %v; want %q", got, ok, c.argv)
			}
		})
	}
}

func TestLoginLogIsTheJournalUnderSystemdAndSyslogsFileElsewhere(t *testing.T) {
	journal := build(t, host("run/systemd/system"), "systemctl").LoginLog()
	if journal.File != "" || !slices.Contains(journal.JournalExes, "/usr/sbin/sshd") || !slices.Contains(journal.JournalExes, "/usr/bin/sshd") ||
		!slices.Contains(journal.JournalExes, "/usr/lib/openssh/sshd-session") {
		t.Errorf("systemd: LoginLog = %+v; want the journal, with sshd and sshd-session", journal)
	}
	for name, p := range map[string]platform.Platform{
		"OpenRC":                               build(t, host(), "rc-service"),
		"systemctl where systemd is not PID 1": build(t, host(), "systemctl"),
	} {
		if got := p.LoginLog(); got.JournalExes != nil || got.File != "/var/log/auth.log" {
			t.Errorf("%s: LoginLog = %+v; want only syslog's auth log", name, got)
		}
	}
}

func TestAFileThatCannotBeExaminedIsNeverTreatedAsAbsent(t *testing.T) {
	p := build(t, unreadable{fstest.MapFS{}}, "systemctl", "rc-service")
	if _, err := p.ReloadSshd(); err == nil || p.Init() != platform.InitNone {
		t.Errorf("Init %q, ReloadSshd error %v; want InitNone and a refusal, not a fall through to OpenRC", p.Init(), err)
	}
	if got, ok := build(t, unreadable{fstest.MapFS{}}).NologinShell(); got != "" || ok {
		t.Errorf("NologinShell on a host that cannot be examined = %q, %v", got, ok)
	}
}

func TestSelectAdmitsOnlyListedDistributionsWithoutAnApplianceMarker(t *testing.T) {
	release := func(id string) fstest.MapFS { return fstest.MapFS{"etc/os-release": {Data: []byte("ID=" + id + "\n")}} }
	truenas := release("debian")
	truenas["usr/bin/midclt"] = &fstest.MapFile{}
	userOwned := func(path string) string {
		if strings.HasPrefix(path, "/data") {
			return path + " is owned by uid 1000"
		}
		return ""
	}
	rootOnly := func(string) string { return "" }
	for _, c := range []struct {
		name    string
		host    fs.FS
		problem func(string) string
		ok      bool
	}{
		{"Ubuntu", release("ubuntu"), rootOnly, true},
		{"Debian", release("debian"), rootOnly, true},
		{"Debian with a user-owned /data and no marker in it", release("debian"), userOwned, true},
		{"an ID outside the list", release("rocky"), rootOnly, false},
		{"no os-release", fstest.MapFS{}, rootOnly, false},
		{"TrueNAS SCALE, which reports Debian", truenas, rootOnly, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			sel, err := platform.Select(c.host, linux.OS(nil), nil, c.problem)
			if (err == nil) != c.ok || (err != nil && !errors.Is(err, platform.ErrInvalid)) {
				t.Fatalf("Select = %v, %v; want success %v, and ErrInvalid otherwise", sel, err, c.ok)
			}
		})
	}
}

func TestRegularUIDsAreLoginDefsUIDMINAndMAXAndFailClosedOnAValueItCannotRead(t *testing.T) {
	defs := func(text string) fstest.MapFS { return fstest.MapFS{"etc/login.defs": {Data: []byte(text)}} }
	for _, row := range []struct {
		name        string
		host        fs.FS
		first, last int
		fail        bool
	}{
		{"both settings, among comments and other keys", defs("# UID_MIN 5\nUID_MAX\t30000\nUID_MIN\t500\n"), 500, 30000, false},
		{"no login.defs", fstest.MapFS{}, 1000, 60000, false},
		{"no setting in it", defs("PASS_MAX_DAYS 99999\n"), 1000, 60000, false},
		{"a minimum that is not a number", defs("UID_MIN lots\n"), 0, 0, true},
		{"a maximum that is not a number", defs("UID_MAX 0\n"), 0, 0, true},
		{"a maximum below the minimum", defs("UID_MAX 900\n"), 0, 0, true},
		{"a file that cannot be read", unreadable{fstest.MapFS{"etc/login.defs": {}}}, 0, 0, true},
	} {
		t.Run(row.name, func(t *testing.T) {
			first, last, err := build(t, row.host).RegularUIDs()
			if (err != nil) != row.fail || first != row.first || last != row.last {
				t.Errorf("RegularUIDs = %d, %d, %v; want %d, %d, failure %v", first, last, err, row.first, row.last, row.fail)
			}
		})
	}
}

func TestNologinShellIsTheFirstOneTheHostHas(t *testing.T) {
	if got, ok := build(t, host("bin/false", "sbin/nologin")).NologinShell(); got != "/sbin/nologin" || !ok {
		t.Errorf("NologinShell = %q, %v; want /sbin/nologin", got, ok)
	}
	if got, ok := build(t, host()).NologinShell(); got != "" || ok {
		t.Errorf("NologinShell on a host with none = %q, %v", got, ok)
	}
}
