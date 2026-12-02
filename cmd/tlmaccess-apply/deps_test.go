package main

import (
	"testing"

	"github.com/tilism-labs/tilism-access/internal/nonettest"
)

// tlmaccess-apply runs as root and must not be able to reach the network, so the binary, and every package that it
// links, depends on no network client package.
func TestTheBinaryImportsNoNetworkClientPackage(t *testing.T) {
	nonettest.NoNetworkClientImports(t, "github.com/tilism-labs/tilism-access/cmd/tlmaccess-apply")
}

func TestTheBinaryLinksNothingOfTheOwnersToolAndNoDBusOrVarlinkClient(t *testing.T) {
	nonettest.NoDependencyOn(t, "github.com/tilism-labs/tilism-access/cmd/tlmaccess-apply", "github.com/tilism-labs/tilism-access/internal/client",
		"github.com/godbus", "github.com/coreos/go-systemd/dbus", "github.com/coreos/go-systemd/v22/dbus", "github.com/varlink")
}

func TestApplysOwnCodeOpensNoSocketBeyondItsTwoProbes(t *testing.T) {
	nonettest.NoNetworkCallsOutside(t,
		nonettest.Exemption{
			File: "internal/host/loginprobe/loginprobe.go", Func: "socketpair",
			Uses: []string{"golang.org/x/sys/unix.Socketpair", "net.FileConn"},
		},
		nonettest.Exemption{
			File: "internal/host/netdenial/netdenial.go", Func: "Probe",
			Uses: []string{"golang.org/x/sys/unix.Socket"},
		},
		nonettest.Exemption{
			File: "internal/host/cmd/hostaddrs.go", Func: "hostAddrs",
			Uses: []string{"net.Interfaces"},
		})
}

// golang.org/x/crypto/ssh and go-tpm's tpmutil link net, and the source guard above holds that apply calls none of them with
// a network address or an emulator. The unit's kernel denial allows AF_UNIX, so an emulator's socket is held off by the
// source guard alone.
func TestOnlyTheReviewedLibrariesOfApplyImportNet(t *testing.T) {
	nonettest.OnlyReviewedThirdPartyImportNet(t, "golang.org/x/crypto/ssh", "github.com/google/go-tpm/tpmutil")
}
