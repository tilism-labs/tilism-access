package platform_test

import (
	"errors"
	"io/fs"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/tilism-labs/tilism-access/internal/host/platform"
	"github.com/tilism-labs/tilism-access/internal/host/platform/freebsd"
	"github.com/tilism-labs/tilism-access/internal/host/platform/linux"
	"github.com/tilism-labs/tilism-access/internal/host/rootowned"
	"github.com/tilism-labs/tilism-access/internal/host/runner"
)

const goodProfile = `{"variant":"fake","sshd_config":"/etc/ssh/sshd_config","drop_in":"/etc/ssh/d.conf",` +
	`"host_pub":"/etc/ssh/k.pub","sudoers_dir":"/etc/sudoers.d","privsep_dir":"/run/sshd"}`

type stub struct {
	platform.Platform
	version int
}

func (s stub) Version() int { return s.version }

var errFacts = errors.New("facts unreadable")

func fakeOS(profile string, version int, match bool, f platform.Facts, ferr error) platform.OS {
	return platform.OS{
		Detect: func(fs.FS) (platform.Facts, error) { return f, ferr },
		Variants: []platform.Variant{{
			Match:   func(platform.Facts) bool { return match },
			Profile: []byte(profile),
			New:     func(platform.Profile, fs.FS, fs.FS) platform.Platform { return stub{version: version} },
		}},
	}
}

func rootOnly(string) string { return "" }

func twice(o platform.OS) platform.OS {
	o.Variants = append(o.Variants, o.Variants[0])
	return o
}

func TestSelectRefuses(t *testing.T) {
	facts := platform.Facts{OS: "fake"}
	replaceable := func(p string) string { return p + " is group-writable" }
	for _, c := range []struct {
		name    string
		os      platform.OS
		pin     *platform.Pin
		problem func(string) string
		want    error
	}{
		{"a platform of a version this core does not know", fakeOS(goodProfile, platform.Version+1, true, facts, nil), nil, rootOnly, platform.ErrUnknownVersion},
		{"a profile path someone other than root could replace", fakeOS(goodProfile, platform.Version, true, facts, nil), nil, replaceable, platform.ErrInvalid},
		{"facts that no variant matches", fakeOS(goodProfile, platform.Version, false, facts, nil), nil, rootOnly, platform.ErrInvalid},
		{"facts that cannot be read at enrolment", fakeOS(goodProfile, platform.Version, true, platform.Facts{}, errFacts), nil, rootOnly, errFacts},
		{"a pinned variant the binary lacks", fakeOS(goodProfile, platform.Version, true, facts, nil), &platform.Pin{Variant: "gone"}, rootOnly, platform.ErrInvalid},
		{"a pin with no variant", fakeOS(goodProfile, platform.Version, true, facts, nil), &platform.Pin{}, rootOnly, platform.ErrInvalid},
		{"2 variants of one name", twice(fakeOS(goodProfile, platform.Version, true, facts, nil)), nil, rootOnly, platform.ErrInvalid},
	} {
		t.Run(c.name, func(t *testing.T) {
			sel, err := platform.Select(fstest.MapFS{}, c.os, c.pin, c.problem)
			if !errors.Is(err, c.want) || !errors.Is(err, platform.ErrInvalid) || sel != nil {
				t.Fatalf("Select = %v, %v; want a refusal wrapping %v and ErrInvalid", sel, err, c.want)
			}
		})
	}
}

func TestDecodeProfileRefuses(t *testing.T) {
	for name, raw := range map[string]string{
		"an unknown field":                    strings.Replace(goodProfile, `"variant"`, `"command":"rm","variant"`, 1),
		"no variant":                          strings.Replace(goodProfile, `"variant":"fake",`, "", 1),
		"data after the object":               goodProfile + goodProfile,
		"a path that is not clean":            strings.Replace(goodProfile, "/etc/ssh/d.conf", "/etc/ssh/../d.conf", 1),
		"no privilege separation directory":   strings.Replace(goodProfile, `,"privsep_dir":"/run/sshd"`, "", 1),
		"the root as the sshd_config's place": strings.Replace(goodProfile, "/etc/ssh/sshd_config", "/", 1),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := platform.DecodeProfile([]byte(raw)); err == nil {
				t.Fatal("DecodeProfile accepted it")
			}
		})
	}
}

func TestSelectPinsWhatItChoseAndReportsDriftWhenFactsOrProfileChange(t *testing.T) {
	facts := platform.Facts{OS: "fake", ID: "x"}
	good := platform.Pin{Variant: "fake", SHA256: platform.SHA256([]byte(goodProfile)), Facts: facts.String()}
	sel, err := platform.Select(fstest.MapFS{}, fakeOS(goodProfile, platform.Version, true, facts, nil), nil, rootOnly)
	if err != nil || sel.Pin != good || sel.Drift != "" {
		t.Fatalf("enrolment: %+v, %v; want pin %+v and no drift", sel, err, good)
	}
	changed := goodProfile + "\n"
	for name, c := range map[string]struct {
		os    platform.OS
		drift bool
	}{
		"unchanged facts":   {fakeOS(goodProfile, platform.Version, true, facts, nil), false},
		"changed facts":     {fakeOS(goodProfile, platform.Version, true, platform.Facts{OS: "fake", ID: "y"}, nil), true},
		"unreadable facts":  {fakeOS(goodProfile, platform.Version, true, facts, errFacts), true},
		"a changed profile": {fakeOS(changed, platform.Version, true, facts, nil), true},
	} {
		sel, err := platform.Select(fstest.MapFS{}, c.os, &good, rootOnly)
		if err != nil || (sel.Drift != "") != c.drift {
			t.Errorf("%s: %+v, %v; want drift %v", name, sel, err, c.drift)
		}
	}
}

func TestSelectReadsHostFactsOnlyWhereRootOwnsThem(t *testing.T) {
	host := fstest.MapFS{"etc/facts": {}}
	groupWritable := func(p string) string {
		if p == "/etc/facts" {
			return p + " is group-writable"
		}
		return ""
	}
	for name, read := range map[string]func(fs.FS) error{
		"opened":                func(h fs.FS) error { _, err := fs.ReadFile(h, "etc/facts"); return err },
		"examined for its type": func(h fs.FS) error { _, err := fs.Stat(h, "etc/facts"); return err },
	} {
		o := fakeOS(goodProfile, platform.Version, true, platform.Facts{}, nil)
		o.Detect = func(h fs.FS) (platform.Facts, error) { return platform.Facts{OS: "fake"}, read(h) }
		if _, err := platform.Select(host, o, nil, rootOnly); err != nil {
			t.Fatalf("%s: Select refused a root-owned fact: %v", name, err)
		}
		if sel, err := platform.Select(host, o, nil, groupWritable); !errors.Is(err, platform.ErrInvalid) || sel != nil {
			t.Errorf("%s: Select = %v, %v; want ErrInvalid for a fact that is group-writable", name, sel, err)
		}
	}
}

func TestEveryArgvAPlatformReturnsFitsRunnersPins(t *testing.T) {
	all := func(string) bool { return true }
	linuxWith := func(have func(string) bool, files ...string) platform.Platform {
		host := fstest.MapFS{}
		for _, f := range files {
			host[f] = &fstest.MapFile{}
		}
		o := linux.OS(have)
		p, err := platform.DecodeProfile(o.Variants[0].Profile)
		if err != nil {
			t.Fatal(err)
		}
		return o.Variants[0].New(p, host, host)
	}
	bsdOS := freebsd.OS()
	bsd, err := platform.DecodeProfile(bsdOS.Variants[0].Profile)
	if err != nil {
		t.Fatal(err)
	}
	for name, p := range map[string]platform.Platform{
		"linux with systemd and shadow-utils": linuxWith(all, "run/systemd/system", "lib/systemd/system/ssh.service"),
		"linux with systemd, sshd.service":    linuxWith(all, "run/systemd/system", "usr/lib/systemd/system/sshd.service"),
		"linux with OpenRC and BusyBox":       linuxWith(func(t string) bool { return t == "rc-service" }),
		"linux with the service script":       linuxWith(func(t string) bool { return t == "service" }, "etc/init.d/ssh"),
		"freebsd":                             bsdOS.Variants[0].New(bsd, fstest.MapFS{}, fstest.MapFS{}),
	} {
		t.Run(name, func(t *testing.T) {
			reload, err := p.ReloadSshd()
			if err != nil {
				t.Fatal(err)
			}
			timer, _ := p.RevertTimer("ID1", time.Minute)
			password, _ := p.SetProbePassword("tlmaccess-probe")
			group, _ := p.CreateProbeGroup("tlmaccess-probe")
			for what, a := range map[string]platform.Argv{
				"RevertTimer":        timer,
				"CreateProbeGroup":   group,
				"SetProbePassword":   password,
				"CreateAccount":      p.CreateAccount("alice"),
				"CreateProbeAccount": p.CreateProbeAccount("tlmaccess-probe", "/usr/sbin/nologin"),
				"AddToGroup":         p.AddToGroup("alice", "ops"),
				"RemoveFromGroup":    p.RemoveFromGroup("alice", "ops"),
				"CreateSystemGroup":  p.CreateSystemGroup("tlmaccess"),
				"ReloadSshd":         reload.Argv,
				"ReloadSshd running": reload.Running,
				"ReloadSshd standby": reload.Standby,
			} {
				if a.Name == "" {
					continue
				}
				if err := runner.CheckArgv(a.Name, a.Args, func(n string) (string, error) { return "/usr/bin/" + n, nil }); err != nil {
					t.Errorf("%s: %v", what, err)
				}
			}
		})
	}
}

// A directory that a scan does not list is a path to root that it misses, so each platform must name the ones that its
// init and periodic scripts run from.
func TestPlatformRootSourcesListEveryDirectoryThatRootRunsFilesFrom(t *testing.T) {
	systemd, bsd := (&linux.Linux{}).RootSources(), (&freebsd.FreeBSD{}).RootSources()
	if !slices.Equal(systemd.UnitDirs, systemd.DropInDirs) {
		t.Errorf("drop-in directories %v are not the unit directories %v", systemd.DropInDirs, systemd.UnitDirs)
	}
	for _, row := range []struct {
		name      string
		got, want []string
	}{
		{"linux units", systemd.UnitDirs, []string{"/etc/systemd/system", "/usr/local/lib/systemd/system", "/lib/systemd/system",
			"/run/systemd/transient", "/run/systemd/generator.early", "/run/systemd/generator", "/run/systemd/generator.late",
			"/etc/systemd/system.control", "/run/systemd/system.control", "/etc/systemd/system.attached", "/run/systemd/system.attached"}},
		{"freebsd periodic", bsd.ScriptDirs, []string{"/etc/periodic/daily", "/etc/periodic/security", "/usr/local/etc/periodic/daily", "/usr/local/etc/periodic/security"}},
	} {
		for _, dir := range row.want {
			if !slices.Contains(row.got, dir) {
				t.Errorf("%s: %v lacks %s", row.name, row.got, dir)
			}
		}
	}
}

// The order of the Linux unit directories is precedence, highest first, which rootreach's drop-in judgement reads.
func TestLinuxUnitDirectoriesAreInSystemdsPrecedenceOrder(t *testing.T) {
	want := []string{"/etc/systemd/system.control", "/run/systemd/system.control", "/run/systemd/transient",
		"/run/systemd/generator.early", "/etc/systemd/system", "/etc/systemd/system.attached", "/run/systemd/system",
		"/run/systemd/system.attached", "/run/systemd/generator", "/usr/local/lib/systemd/system", "/usr/lib/systemd/system",
		"/lib/systemd/system", "/run/systemd/generator.late"}
	if got := (&linux.Linux{}).RootSources().UnitDirs; !slices.Equal(got, want) {
		t.Errorf("UnitDirs = %v; want %v", got, want)
	}
}

// The scan reads each root source through the host's fs.FS, which refuses anything but a clean path.
func TestEveryRootSourceIsAnAbsoluteCleanPath(t *testing.T) {
	for name, s := range map[string]platform.RootSources{"linux": (&linux.Linux{}).RootSources(), "freebsd": (&freebsd.FreeBSD{}).RootSources()} {
		for _, group := range [][]string{s.UnitDirs, s.DropInDirs, s.Crontabs, s.RootCrontabs, s.Anacrontabs, s.ScriptDirs, s.CommandPath, s.Sockets, s.Doas} {
			for _, p := range group {
				if why := rootowned.Unclean(p); why != "" {
					t.Errorf("%s: %s", name, why)
				}
			}
		}
	}
}
