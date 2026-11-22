package nonettest

import (
	"fmt"
	"strings"
	"testing"
)

func goFile(imports []string, body string) string {
	return "package p\n\nimport (\n" + strings.Join(imports, "\n") + "\n)\n\n" + body
}

func callsOf(pkg string, idents ...string) string {
	var b strings.Builder
	b.WriteString("func f() {\n")
	for _, id := range idents {
		fmt.Fprintf(&b, "\t_ = %s.%s\n", pkg, id)
	}
	return b.String() + "}\n"
}

func TestTheSourceGuardFindsEachPatternAndNothingInnocent(t *testing.T) {
	socket := []string{"Socket", "Socketpair", "Connect", "Bind", "Listen", "NetlinkRIB"}
	probe := Exemption{File: "n.go", Func: "Probe", Uses: []string{"golang.org/x/sys/unix.Socket"}}
	tests := []struct {
		name       string
		src        string
		exemptions []Exemption
		want       []string
	}{
		{"net", goFile([]string{`"net"`}, callsOf("net", "DialTimeout", "ListenPacket", "FileConn", "FileListener",
			"FilePacketConn", "LookupHost", "ResolveTCPAddr", "Resolver", "DefaultResolver", "InterfaceByName")),
			nil, []string{"net.DialTimeout", "net.ListenPacket", "net.FileConn", "net.FileListener", "net.FilePacketConn",
				"net.LookupHost", "net.ResolveTCPAddr", "net.Resolver", "net.DefaultResolver", "net.InterfaceByName"}},
		{"syscall", goFile([]string{`"syscall"`}, callsOf("syscall", socket...)), nil,
			[]string{"syscall.Socket", "syscall.Socketpair", "syscall.Connect", "syscall.Bind", "syscall.Listen", "syscall.NetlinkRIB"}},
		{"x/sys/unix", goFile([]string{`"golang.org/x/sys/unix"`}, callsOf("unix", socket...)), nil,
			[]string{"unix.Socket", "unix.Socketpair", "unix.Connect", "unix.Bind", "unix.Listen", "unix.NetlinkRIB"}},
		{"x/crypto/ssh", goFile([]string{`"golang.org/x/crypto/ssh"`}, callsOf("ssh", "Dial")), nil, []string{"ssh.Dial"}},
		{"go-tpm/tpmutil", goFile([]string{`"github.com/google/go-tpm/tpmutil"`}, callsOf("tpmutil", "OpenTPM", "NewEmulatorReadWriteCloser")), nil,
			[]string{"tpmutil.OpenTPM", "tpmutil.NewEmulatorReadWriteCloser"}},
		{"go-tpm/tpm2/transport", goFile([]string{`"github.com/google/go-tpm/tpm2/transport"`}, callsOf("transport", "OpenTPM")), nil,
			[]string{"transport.OpenTPM"}},
		{"go-tpm/legacy/tpm2", goFile([]string{`"github.com/google/go-tpm/legacy/tpm2"`}, callsOf("tpm2", "OpenTPM")), nil,
			[]string{"tpm2.OpenTPM"}},
		{"the device opener that tpmkey uses", goFile([]string{`"github.com/google/go-tpm/tpm2/transport/linuxtpm"`, `"github.com/google/go-tpm/tpm2/transport"`},
			callsOf("linuxtpm", "Open")+"var _ transport.TPMCloser\n"), nil, nil},
		{"an alias of net", goFile([]string{`n "net"`}, callsOf("n", "Dial")), nil, []string{"net.Dial in f"}},
		{"a dot import of net", goFile([]string{`. "net"`}, "var _ = ParseIP\n"), nil, []string{"dot import"}},
		{"an exempt identifier outside its function", goFile([]string{`"golang.org/x/sys/unix"`},
			"var _ = unix.Socket\n"+callsOf("unix", "Socket")+"func Probe() { _ = unix.Socket }\n"), []Exemption{probe},
			[]string{"unix.Socket in package level", "unix.Socket in f"}},
		{"a watched identifier that its function's exemption does not name", goFile([]string{`"golang.org/x/sys/unix"`},
			"func Probe() { _ = unix.Socket; _ = unix.Connect }\n"), []Exemption{probe}, []string{"unix.Connect in Probe"}},
		{"an exemption whose function no longer names its identifier", goFile([]string{`"golang.org/x/sys/unix"`},
			"func Probe() { _ = unix.Close }\n"), []Exemption{probe}, []string{"stale exemption"}},
		{"an exemption for a file that the scan did not read", "package p\n",
			[]Exemption{{File: "absent.go", Func: "Probe", Uses: []string{"net.FileConn"}}}, []string{"absent.go is exempt"}},
		{"a file that does not parse", "package p\nfunc (", nil, []string{"does not parse"}},
		{"another package that an alias names net", goFile([]string{`net "example.test/mynet"`}, callsOf("net", "Dial")), nil, nil},
		{"names that are not watched", goFile([]string{`"net"`, `"golang.org/x/sys/unix"`},
			"// net.Dial\nvar s = \"net.Dial\"\nfunc f() { _ = net.ParseIP; _ = unix.Openat }\n"), nil, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := sourceFindings(map[string][]byte{"n.go": []byte(tt.src)}, tt.exemptions)
			if len(got) != len(tt.want) {
				t.Fatalf("findings = %q, want %d containing %q", got, len(tt.want), tt.want)
			}
			for i, w := range tt.want {
				if !strings.Contains(got[i], w) {
					t.Errorf("finding %d = %q, want it to contain %q", i, got[i], w)
				}
			}
		})
	}
}

func TestOnlyReviewedThirdPartyPackagesImportNet(t *testing.T) {
	module := &struct {
		Path string
		Main bool
	}{"github.com/tilism-labs/tilism-access", true}
	ssh := listed{ImportPath: "golang.org/x/crypto/ssh", Imports: []string{"net", "net/netip"}}
	tests := []struct {
		name     string
		pkgs     []listed
		reviewed []string
		want     []string
	}{
		{"a third-party package that is not listed", []listed{ssh}, nil, []string{"golang.org/x/crypto/ssh"}},
		{"a listed package, one of this module and one of the standard library", []listed{
			ssh,
			{ImportPath: "github.com/tilism-labs/tilism-access/internal/host/loginprobe", Imports: []string{"net"}, Module: module},
			{ImportPath: "net/http", Imports: []string{"net"}, Standard: true},
			{ImportPath: "golang.org/x/sys/unix", Imports: []string{"syscall"}},
		}, []string{"golang.org/x/crypto/ssh"}, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := unreviewedNetImporters(tt.pkgs, tt.reviewed)
			if strings.Join(got, ",") != strings.Join(tt.want, ",") {
				t.Errorf("unreviewed importers = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestADeniedPathCoversItsSubpackagesOnly(t *testing.T) {
	tests := []struct {
		pkg, denied string
		want        bool
	}{
		{"github.com/varlink/go/varlink", "github.com/varlink", true},
		{"github.com/coreos/go-systemd/v22/dbus", "github.com/coreos/go-systemd/v22/dbus", true},
		{"github.com/varlinkx", "github.com/varlink", false},
	}
	for _, tt := range tests {
		if got := under(tt.pkg, tt.denied); got != tt.want {
			t.Errorf("under(%q, %q) = %t, want %t", tt.pkg, tt.denied, got, tt.want)
		}
	}
}
