package sshconfig

import (
	"errors"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/client/hosts"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

func targetOf(s string) policydoc.Host { return policydoc.Host{Target: s} }

func keyOf(line string) string { return strings.Join(strings.Fields(line)[:2], " ") }

func TestWriteCoversEveryHost(t *testing.T) {
	keys := adminKeyLines(t)
	rows := []struct {
		name                              string
		setup                             func(f *fixture)
		config, noConfig, noKnown, pinned []string
		skipped                           map[string]string
		jumps                             map[string]string
		empty                             bool
		check                             func(t *testing.T, f *fixture)
	}{
		{
			name: "a host with names and addresses, and no port",
			setup: func(f *fixture) {
				f.add("web1", policydoc.Host{Target: "ops@web1.example.test", Names: policydoc.NewList("web", "www.example.test"), Addrs: policydoc.NewList("10.0.0.5", "2001:db8::5")})
			},
			config: []string{
				"MATCH web1,web,www.example.test,10.0.0.5,2001:db8::5",
				"Host web1 web www.example.test 10.0.0.5 2001:db8::5", "    HostName web1.example.test", "    User ops", "    HostKeyAlias web1",
				"    IdentityFile STATE/login/id.pub", "    CertificateFile STATE/login/id-cert.pub", "    IdentityAgent STATE/run/login.sock",
				"    UserKnownHostsFile STATE/ssh/known_hosts", "    IdentitiesOnly yes", "    ForwardAgent no", "    GlobalKnownHostsFile /dev/null",
				"    StrictHostKeyChecking yes", "    UpdateHostKeys no", "    VerifyHostKeyDNS no", "    KnownHostsCommand none",
			},
			noConfig: []string{"Port", "HostKeyAlgorithms", "ProxyJump"},
			pinned:   []string{"web1"},
		},
		{
			name:   "port 2222",
			setup:  func(f *fixture) { f.add("web1", policydoc.Host{Target: "ops@web1.example.test", Port: 2222}) },
			config: []string{"    Port 2222"},
		},
		{
			name:     "port 22 is not written",
			setup:    func(f *fixture) { f.add("web1", policydoc.Host{Target: "ops@web1.example.test", Port: 22}) },
			noConfig: []string{"Port"},
		},
		{
			name:   "a percent sign in the user is doubled and ssh reads it back as 1",
			setup:  func(f *fixture) { f.add("web1", targetOf("a%b@web1.example.test")) },
			config: []string{"    User a%%b"},
			check: func(t *testing.T, f *fixture) {
				if out, err := sshG(t, ConfigPath(f.state), "web1"); err != nil || !strings.Contains(out, "\nuser a%b\n") {
					t.Errorf("ssh -G: %v, and it printed\n%s\nwant it to read the user a%%b", err, out)
				}
			},
		},
		{
			name:   "an IPv6 address as the host of the target",
			setup:  func(f *fixture) { f.add("web1", targetOf("ops@2001:db8::5")) },
			config: []string{"    HostName 2001:db8::5"},
		},
		{
			name:    "a host:port target",
			setup:   func(f *fixture) { f.add("web1", targetOf("ops@web1:2222")) },
			skipped: map[string]string{"web1": "ops@web1:2222"},
		},
		{
			name:    "a bracketed address target",
			setup:   func(f *fixture) { f.add("web1", targetOf("ops@[2001:db8::5]")) },
			skipped: map[string]string{"web1": "ops@[2001:db8::5]"},
		},
		{
			name:    "an address that is not in its 1 spelling",
			setup:   func(f *fixture) { f.add("web1", targetOf("ops@2001:DB8::5")) },
			skipped: map[string]string{"web1": "ops@2001:DB8::5"},
		},
		{
			name:    "a target with no user",
			setup:   func(f *fixture) { f.add("web1", targetOf("web1.example.test")) },
			skipped: map[string]string{"web1": "web1.example.test"},
		},
		{
			name:    "no target, and the pin is still written",
			setup:   func(f *fixture) { f.add("web1", policydoc.Host{}) },
			skipped: map[string]string{"web1": "no target"},
			pinned:  []string{"web1"},
		},
		{
			name: "a host of the policy that hosts.json does not hold",
			setup: func(f *fixture) {
				f.add("web1", targetOf("ops@web1.example.test"))
				f.hosts["web2"] = targetOf("ops@web2.example.test")
			},
			skipped: map[string]string{"web2": "tilism host add web2"},
			noKnown: []string{"web2"},
			pinned:  []string{"web1"},
		},
		{
			name: "a host of hosts.json that the policy does not hold",
			setup: func(f *fixture) {
				f.add("web1", targetOf("ops@web1.example.test"))
				f.pins["gone"] = hosts.Host{Key: edLine(f.t), Pin: hosts.PinKnownHosts}
			},
			noKnown:  []string{"gone"},
			noConfig: []string{"gone"},
			pinned:   []string{"web1"},
		},
		{
			name: "a first-use pin gets a block and a pin, and no certificate algorithm",
			setup: func(f *fixture) {
				f.add("web1", targetOf("ops@web1.example.test"))
				f.pins["web1"] = hosts.Host{Key: edLine(f.t), Pin: hosts.PinFirstUse}
			},
			config:   []string{"Host web1", "    HostKeyAlias web1"},
			noConfig: []string{"HostKeyAlgorithms"},
			pinned:   []string{"web1"},
		},
		{
			name: "a known-hosts pin with a host certificate",
			setup: func(f *fixture) {
				f.add("web1", targetOf("ops@web1.example.test"))
				f.pins["web1"] = hosts.Host{Key: edLine(f.t), Pin: hosts.PinKnownHosts, HostCert: "ssh-ed25519-cert-v01@openssh.com AAAA"}
			},
			config: []string{"    HostKeyAlgorithms ^ssh-ed25519-cert-v01@openssh.com"},
		},
		{
			name: "an admin key of every type",
			setup: func(f *fixture) {
				f.add("web1", targetOf("ops@web1.example.test"))
				f.admin = nil
				for _, line := range keys {
					f.admin = append(f.admin, policydoc.AdminKey{Key: line, Label: "key" + strconv.Itoa(len(f.admin)), Kind: "software"})
				}
			},
			check: func(t *testing.T, f *fixture) {
				kh := filepath.Join(f.state, "ssh", "known_hosts")
				out, err := exec.CommandContext(t.Context(), "ssh-keygen", "-F", "web1", "-f", kh).CombinedOutput() //nolint:gosec // G204: the test's own ssh-keygen line, on a file in its temporary directory
				if err != nil {
					t.Fatalf("ssh-keygen -F: %v\n%s", err, out)
				}
				if got := strings.Count(string(out), "@cert-authority web1 "); got != len(keys) {
					t.Errorf("ssh-keygen reads %d CA lines for web1, want %d:\n%s", got, len(keys), out)
				}
				for typ, line := range keys {
					if !strings.Contains(string(out), keyOf(line)) {
						t.Errorf("ssh-keygen prints no line for the %s admin key:\n%s", typ, out)
					}
				}
			},
		},
		{
			name: "a state path with a space",
			setup: func(f *fixture) {
				f.state = filepath.Join(filepath.Dir(f.state), "my state")
				f.add("web1", targetOf("ops@web1.example.test"))
			},
			config: []string{`    IdentityFile "STATE/login/id.pub"`, `    CertificateFile "STATE/login/id-cert.pub"`, `    IdentityAgent "STATE/run/login.sock"`, `    UserKnownHostsFile "STATE/ssh/known_hosts"`},
			check: func(t *testing.T, f *fixture) {
				out, err := sshG(t, ConfigPath(f.state), "web1")
				if err != nil {
					t.Fatalf("ssh -G: %v\n%s", err, out)
				}
				for _, want := range []string{"\nidentityfile " + f.state + "/login/id.pub\n", "\ncertificatefile " + f.state + "/login/id-cert.pub\n", "\nidentityagent " + f.state + "/run/login.sock\n", f.state + "/ssh/known_hosts"} {
					if !strings.Contains(out, want) {
						t.Errorf("ssh -G printed\n%s\nwant it to hold %q", out, want)
					}
				}
			},
		},
		{
			name:    "no host is pinned",
			setup:   func(f *fixture) { f.hosts["web1"] = targetOf("ops@web1.example.test") },
			skipped: map[string]string{"web1": "tilism host add web1"},
			empty:   true,
		},
		{
			name: "a hop on 1 host",
			setup: func(f *fixture) {
				f.add("bastion", targetOf("ops@bastion.example.test"))
				f.add("web2", targetOf("ops@web2.example.test"))
				f.hops = `{"version":1,"hops":{"web2":["bastion"]}}`
			},
			jumps: map[string]string{"web2": "bastion"},
		},
		{
			name: "a hop that has a hop, 2 in all",
			setup: func(f *fixture) {
				f.add("bastion", targetOf("ops@bastion.example.test"))
				f.add("web2", targetOf("ops@web2.example.test"))
				f.add("web3", targetOf("ops@web3.example.test"))
				f.hops = `{"version":1,"hops":{"web2":["bastion"],"web3":["web2"]}}`
			},
			jumps: map[string]string{"web2": "bastion", "web3": "web2"},
		},
		{
			name: "a hop of a hop of a hop, 3 in all",
			setup: func(f *fixture) {
				f.add("bastion", targetOf("ops@bastion.example.test"))
				for _, n := range []string{"web2", "web3", "web4"} {
					f.add(n, targetOf("ops@"+n+".example.test"))
				}
				f.hops = `{"version":1,"hops":{"web2":["bastion"],"web3":["web2"],"web4":["web3"]}}`
			},
			jumps:   map[string]string{"web2": "bastion", "web3": "web2"},
			skipped: map[string]string{"web4": "longer than 2 hops"},
		},
	}
	for _, tc := range rows {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			tc.setup(f)
			skipped, err := f.write()
			if err != nil {
				t.Fatalf("Write: %v", err)
			}
			config, known := f.config(), f.knownHosts()
			configLines, knownLines := strings.Split(config, "\n"), strings.Split(known, "\n")
			for _, line := range tc.config {
				if rest, ok := strings.CutPrefix(line, "MATCH "); ok {
					line = f.match(rest)
				}
				if line = strings.ReplaceAll(line, "STATE", f.state); !slices.Contains(configLines, line) {
					t.Errorf("the config has no line %q:\n%s", line, config)
				}
			}
			for _, name := range tc.pinned {
				if want := name + " " + keyOf(f.pins[name].Key); !slices.Contains(knownLines, want) {
					t.Errorf("known_hosts has no line %q:\n%s", want, known)
				}
			}
			for _, text := range tc.noConfig {
				if strings.Contains(config, text) {
					t.Errorf("the config holds %q:\n%s", text, config)
				}
			}
			for _, text := range tc.noKnown {
				if strings.Contains(known, text) {
					t.Errorf("known_hosts holds %q:\n%s", text, known)
				}
			}
			if tc.empty && (known != "" || config != configHeader) {
				t.Errorf("known_hosts is %q and the config is %q, want an empty file and the first line only", known, config)
			}
			assertShape(t, f, config, skipped, tc.skipped, tc.jumps)
			if tc.check != nil {
				tc.check(t, f)
			}
		})
	}
}

func assertShape(t *testing.T, f *fixture, config string, skipped []Skipped, wantSkipped, wantJumps map[string]string) {
	t.Helper()
	blocks := blocksOf(config)
	got := map[string]string{}
	for _, s := range skipped {
		got[s.Name] = s.Reason
	}
	for name := range f.hosts {
		_, hasBlock := blocks[name]
		_, isSkipped := got[name]
		if hasBlock == isSkipped {
			t.Errorf("host %s has a block = %v and is in the result = %v, want exactly 1", name, hasBlock, isSkipped)
		}
	}
	if len(got) != len(wantSkipped) {
		t.Errorf("the result names %v, want the hosts %v", got, wantSkipped)
	}
	for name, part := range wantSkipped {
		if !strings.Contains(got[name], part) {
			t.Errorf("the reason for %s is %q, want it to hold %q", name, got[name], part)
		}
	}
	assertNothingUnderMatch(t, config)
	for name, block := range blocks {
		jump, has := option(block, "ProxyJump")
		if want, wanted := wantJumps[name]; has != wanted || jump != want {
			t.Errorf("host %s has ProxyJump %q (%v), want %q (%v)", name, jump, has, want, wanted)
		}
	}
}

// assertNothingUnderMatch fails when a Match line is followed by anything but the Host line of its block, because ssh skips
// every option under a Match whose command fails, and `ensure` may fail.
func assertNothingUnderMatch(t *testing.T, config string) {
	t.Helper()
	lines := strings.Split(config, "\n")
	for i, line := range lines {
		if strings.HasPrefix(line, "Match ") && (i+1 == len(lines) || !strings.HasPrefix(lines[i+1], "Host ")) {
			t.Errorf("the line under %q is not a Host line:\n%s", line, config)
		}
	}
}

// TestAnEnsureThatFailsLeavesTheHostsOptionsInForce runs real ssh over a config whose `ensure` exits 7, as a renewal that
// fails does.
func TestAnEnsureThatFailsLeavesTheHostsOptionsInForce(t *testing.T) {
	f := newFixture(t)
	marker := filepath.Join(filepath.Dir(f.state), "ensure-ran")
	f.exe = script(t, f.exe, `echo ran > "`+marker+`"; exit 7`)
	f.add("web1", targetOf("ops@web1.example.test"))
	if _, err := f.write(); err != nil {
		t.Fatal(err)
	}
	out, err := sshG(t, ConfigPath(f.state), "web1")
	if err != nil || !strings.Contains(out, "\nhostkeyalias web1\n") {
		t.Errorf("ssh -G: %v, and it printed\n%s\nwant the host key alias of the block", err, out)
	}
	if _, err := os.Stat(marker); err != nil {
		t.Errorf("ssh did not run ensure, so the test did not see it fail: %v", err)
	}
}

func TestWriteCoversRootBlocksAndTheLoginAgent(t *testing.T) {
	rescue := policydoc.Host{Target: "ops@db1.example.test", RootAccount: "rescue"}
	long := strings.Repeat("a", 60) // "root." and this are 65 bytes, and a host name that ensure takes has at most 64
	rows := []struct {
		name    string
		setup   func(f *fixture)
		rooted  []string
		skipped map[string]string
		blocks  []string
	}{
		{
			name:   "the owner holds the root account on a host that has one",
			setup:  func(f *fixture) { f.add("db1", rescue); f.grants = []policydoc.Grant{ownerGrant("rescue", "db1")} },
			rooted: []string{"db1"}, blocks: []string{"db1", "root.db1"},
		},
		{
			name: "the owner holds as root on every host, and the host has a root account",
			setup: func(f *fixture) {
				f.add("db1", rescue)
				f.grants = []policydoc.Grant{ownerGrant("root", "*")}
			},
			blocks: []string{"db1"},
		},
		{
			name: "the owner holds the root account of 1 host and root on the other, which has none",
			setup: func(f *fixture) {
				f.add("db1", rescue)
				f.add("web1", targetOf("ops@web1.example.test"))
				f.grants = []policydoc.Grant{ownerGrant("rescue", "db1"), ownerGrant("root", "web1")}
			},
			rooted: []string{"db1"}, blocks: []string{"db1", "root.db1", "web1"},
		},
		{
			name: "a host with no root account that the owner holds as root",
			setup: func(f *fixture) {
				f.add("web1", targetOf("ops@web1.example.test"))
				f.grants = []policydoc.Grant{ownerGrant("root", "web1")}
			},
			blocks: []string{"web1"},
		},
		{
			name: "a host of the policy that is named like the alias",
			setup: func(f *fixture) {
				f.add("db1", rescue)
				f.add("root.db1", targetOf("ops@other.example.test"))
				f.grants = []policydoc.Grant{ownerGrant("rescue", "db1")}
			},
			skipped: map[string]string{"root.db1": "a name of the host root.db1"}, blocks: []string{"db1", "root.db1"},
		},
		{
			name: "a name of another host that is the alias",
			setup: func(f *fixture) {
				f.add("db1", rescue)
				f.add("web1", policydoc.Host{Target: "ops@web1.example.test", Names: policydoc.NewList("root.db1")})
				f.grants = []policydoc.Grant{ownerGrant("rescue", "db1")}
			},
			skipped: map[string]string{"root.db1": "a name of the host web1"}, blocks: []string{"db1", "web1"},
		},
		{
			name: "a host name so long that the alias is no host name",
			setup: func(f *fixture) {
				f.add(long, policydoc.Host{Target: "ops@db1.example.test", RootAccount: "rescue"})
				f.grants = []policydoc.Grant{ownerGrant("rescue", long)}
			},
			skipped: map[string]string{"root." + long: "not a host name that ensure takes"}, blocks: []string{long},
		},
	}
	for _, tc := range rows {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			tc.setup(f)
			skipped, err := f.write()
			if err != nil {
				t.Fatalf("Write: %v", err)
			}
			config := f.config()
			blocks := blocksOf(config)
			gotBlocks := slices.Sorted(maps.Keys(blocks))
			if want := slices.Sorted(slices.Values(tc.blocks)); !slices.Equal(gotBlocks, want) {
				t.Errorf("the config has the blocks %v, want %v:\n%s", gotBlocks, want, config)
			}
			got := map[string]string{}
			for _, s := range skipped {
				got[s.Name] = s.Reason
			}
			if len(got) != len(tc.skipped) {
				t.Errorf("the result names %v, want the aliases %v", got, tc.skipped)
			}
			for alias, part := range tc.skipped {
				if !strings.Contains(got[alias], part) {
					t.Errorf("the reason for %s is %q, want it to hold %q", alias, got[alias], part)
				}
			}
			assertNothingUnderMatch(t, config)
			for _, host := range tc.rooted {
				if _, ok := blocks["root."+host]; !ok {
					t.Fatalf("the config has no root block for %s:\n%s", host, config)
				}
				if !slices.Contains(strings.Split(config, "\n"), f.match(host+",root."+host)) {
					t.Errorf("the Match line of %s does not end with its alias:\n%s", host, config)
				}
				for key, want := range map[string]string{"User": "rescue", "HostKeyAlias": host, "HostName": "db1.example.test"} {
					if value, _ := option(blocks["root."+host], key); value != want {
						t.Errorf("the root block of %s has %s %q, want %q", host, key, value, want)
					}
				}
			}
			for name, block := range blocks {
				for key, want := range map[string]string{
					"IdentityFile": f.state + "/login/id.pub", "IdentityAgent": f.state + "/run/login.sock", "ForwardAgent": "no",
				} {
					if value, _ := option(block, key); value != want {
						t.Errorf("the block %s has %s %q, want %q", name, key, value, want)
					}
				}
			}
		})
	}
}

func TestEveryBlockLogsInThroughTheHolderAndForwardsNothing(t *testing.T) {
	f := newFixture(t)
	f.add("db1", policydoc.Host{Target: "ops@db1.example.test", RootAccount: "rescue"})
	f.grants = []policydoc.Grant{ownerGrant("rescue", "db1")}
	if _, err := f.write(); err != nil {
		t.Fatal(err)
	}
	cfg := filepath.Join(filepath.Dir(f.state), "forwarding")
	f.put(cfg, "Include "+ConfigPath(f.state)+"\nHost *\n    ForwardAgent yes\n    IdentityAgent SSH_AUTH_SOCK\n")
	for host, user := range map[string]string{"db1": "ops", "root.db1": "rescue"} {
		out, err := sshG(t, cfg, host)
		if err != nil {
			t.Fatalf("ssh -G %s: %v\n%s", host, err, out)
		}
		for _, want := range []string{"\nuser " + user + "\n", "\nidentityagent " + f.state + "/run/login.sock\n", "\nforwardagent no\n", "\nidentityfile " + f.state + "/login/id.pub\n"} {
			if !strings.Contains(out, want) {
				t.Errorf("ssh -G %s printed\n%s\nwant it to hold %q", host, out, want)
			}
		}
	}
}

func TestKnownHostsHoldsOnlyWhatTheHeadAndTheStoreBothHold(t *testing.T) {
	f := newFixture(t)
	f.add("web1", targetOf("ops@web1.example.test"))
	f.add("web2", targetOf("ops@web2.example.test"))
	f.hosts["web3"] = targetOf("ops@web3.example.test")
	f.pins["gone"] = hosts.Host{Key: edLine(t), Pin: hosts.PinKnownHosts}
	f.admin[0].Key += " laptop@home"
	f.pins["web1"] = hosts.Host{Key: f.pins["web1"].Key + " root@web1", Pin: hosts.PinKnownHosts}
	if _, err := f.write(); err != nil {
		t.Fatal(err)
	}
	ca := "@cert-authority %s " + keyOf(f.admin[0].Key) + "\n"
	want := strings.ReplaceAll(ca, "%s", "web1") + "web1 " + keyOf(f.pins["web1"].Key) + "\n" +
		strings.ReplaceAll(ca, "%s", "web2") + "web2 " + keyOf(f.pins["web2"].Key) + "\n"
	if got := f.knownHosts(); got != want {
		t.Errorf("known_hosts is\n%s\nwant\n%s", got, want)
	}
}

func TestAnUnusableHopListStillRewritesKnownHosts(t *testing.T) {
	f := newFixture(t)
	removedKey := keyOf(f.admin[0].Key)
	f.add("web1", targetOf("ops@web1.example.test"))
	f.add("gone", targetOf("ops@gone.example.test"))
	if _, err := f.write(); err != nil {
		t.Fatal(err)
	}
	before, old := f.config(), f.knownHosts()
	if !strings.Contains(old, "\ngone ") || !strings.Contains(old, removedKey) {
		t.Fatalf("the old known_hosts does not trust what the test removes:\n%s", old)
	}
	delete(f.hosts, "gone")
	f.admin = []policydoc.AdminKey{{Key: edLine(t), Label: "phone", Kind: "software"}}
	f.hops = `{"version":2,"hops":{}}`
	skipped, err := f.write()
	if !errors.Is(err, ErrHops) || skipped != nil {
		t.Fatalf("Write = %v, %v; want %v and no result", skipped, err, ErrHops)
	}
	if f.config() != before {
		t.Errorf("the config changed to\n%s", f.config())
	}
	if now := f.knownHosts(); strings.Contains(now, "\ngone ") || strings.Contains(now, removedKey) {
		t.Errorf("known_hosts still trusts what the head dropped:\n%s", now)
	}
}

func TestWriteRefusesAStateOrABinaryThatSSHWouldExpand(t *testing.T) {
	t.Run("a state path with a percent sign", func(t *testing.T) {
		f := newFixture(t)
		f.state += "%"
		f.add("web1", targetOf("ops@web1.example.test"))
		if _, err := f.write(); !errors.Is(err, ErrUnsafePath) {
			t.Fatalf("Write = %v, want %v", err, ErrUnsafePath)
		}
		if _, err := os.Lstat(f.state); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("the state directory exists after a refused path: %v", err)
		}
	})
	t.Run("a binary path with a quote", func(t *testing.T) {
		f := newFixture(t)
		f.add("web1", targetOf("ops@web1.example.test"))
		if _, err := f.write(); err != nil {
			t.Fatal(err)
		}
		before := f.config()
		f.add("web2", targetOf("ops@web2.example.test"))
		f.exe = filepath.Join(filepath.Dir(f.exe), "it's")
		if _, err := f.write(); !errors.Is(err, ErrUnsafePath) {
			t.Fatalf("Write = %v, want %v", err, ErrUnsafePath)
		}
		if f.config() != before {
			t.Errorf("the config changed to\n%s", f.config())
		}
		if !strings.Contains(f.knownHosts(), "\nweb2 ssh-ed25519 ") {
			t.Errorf("known_hosts has no pin for the host that was added:\n%s", f.knownHosts())
		}
	})
}

func TestWriteRefusesAStateWhoseLoginSocketCannotBeBound(t *testing.T) {
	f := newFixture(t)
	f.state = filepath.Join(filepath.Dir(f.state), strings.Repeat("s", 120))
	f.add("web1", targetOf("ops@web1.example.test"))
	if skipped, err := f.write(); err == nil || errors.Is(err, ErrUnsafePath) {
		t.Fatalf("Write = %v, %v; want an error that is about the socket", skipped, err)
	}
	if _, err := os.Lstat(ConfigPath(f.state)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the config exists after a refused socket path: %v", err)
	}
	if !strings.Contains(f.knownHosts(), "\nweb1 ssh-ed25519 ") {
		t.Errorf("known_hosts has no pin for web1:\n%s", f.knownHosts())
	}
}

func TestAFailedConfigWriteIsAnErrorAfterKnownHosts(t *testing.T) {
	f := newFixture(t)
	f.add("web1", targetOf("ops@web1.example.test"))
	f.put(filepath.Join(ConfigPath(f.state), "occupied"), "x")
	skipped, err := f.write()
	if err == nil {
		t.Fatalf("Write = %v, nil; want an error for a config path that is a directory", skipped)
	}
	if got := f.knownHosts(); !strings.Contains(got, "web1 ssh-ed25519 ") {
		t.Errorf("known_hosts is %q, want the pin of web1", got)
	}
}

func TestWriteIntoOutLeavesTheStatesSSHDirectoryAlone(t *testing.T) {
	f := newFixture(t)
	f.add("web1", targetOf("ops@web1.example.test"))
	droppedKey := keyOf(f.admin[0].Key)
	if _, err := f.write(); err != nil {
		t.Fatal(err)
	}
	config, known := f.config(), f.knownHosts()
	if !strings.Contains(known, droppedKey) {
		t.Fatalf("the state's known_hosts does not trust the key that the test drops:\n%s", known)
	}
	f.admin = []policydoc.AdminKey{{Key: edLine(t), Label: "phone", Kind: "software"}}
	in := Input{State: f.state, Exe: f.exe, Head: f.head(), Hosts: f.pins}

	t.Run("a directory of its own", func(t *testing.T) {
		in := in
		in.Out = filepath.Join(t.TempDir(), "run")
		if _, err := Write(in); err != nil {
			t.Fatal(err)
		}
		if f.config() != config || f.knownHosts() != known {
			t.Errorf("the state's ssh directory changed:\n%s\n%s", f.config(), f.knownHosts())
		}
		outKnown := f.read(filepath.Join(in.Out, "ssh", "known_hosts"))
		if strings.Contains(outKnown, droppedKey) {
			t.Errorf("the new known_hosts trusts the dropped key:\n%s", outKnown)
		}
		block := blocksOf(f.read(in.ConfigFile()))["web1"]
		for key, want := range map[string]string{
			"UserKnownHostsFile": filepath.Join(in.Out, "ssh", "known_hosts"),
			"IdentityFile":       filepath.Join(f.state, "login", "id.pub"),
		} {
			if got, _ := option(block, key); got != want {
				t.Errorf("%s is %q, want %q", key, got, want)
			}
		}
	})
	t.Run("a directory that ssh would expand", func(t *testing.T) {
		in := in
		in.Out = filepath.Join(t.TempDir(), "run%")
		if _, err := Write(in); !errors.Is(err, ErrUnsafePath) {
			t.Fatalf("Write = %v, want %v", err, ErrUnsafePath)
		}
		if _, err := os.Lstat(in.Out); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("the refused directory exists: %v", err)
		}
	})
}
