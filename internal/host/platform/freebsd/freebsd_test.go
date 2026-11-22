package freebsd_test

import (
	"errors"
	"io/fs"
	"testing"
	"testing/fstest"

	"github.com/tilism-labs/tilism-access/internal/host/platform"
	"github.com/tilism-labs/tilism-access/internal/host/platform/freebsd"
)

type unreadable struct{ fs.FS }

func (unreadable) Open(string) (fs.File, error) { return nil, fs.ErrPermission }

func rootOnly(string) string { return "" }

func TestDetectNamesTheApplianceMarkerAndFailsWhenOneCannotBeExamined(t *testing.T) {
	for _, c := range []struct {
		name string
		host fs.FS
		want platform.Facts
		fail bool
	}{
		{"a plain server", fstest.MapFS{}, platform.Facts{OS: "freebsd"}, false},
		{"OPNsense", fstest.MapFS{"usr/local/opnsense/version": {}}, platform.Facts{OS: "freebsd", Marker: "/usr/local/opnsense/version"}, false},
		{"a marker that cannot be examined", unreadable{fstest.MapFS{}}, platform.Facts{}, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			got, err := freebsd.Detect(c.host)
			if (err != nil) != c.fail || got != c.want {
				t.Fatalf("Detect = %+v, %v; want %+v, failure %v", got, err, c.want, c.fail)
			}
		})
	}
}

func TestSelectRefusesAnApplianceAsBaseFreeBSD(t *testing.T) {
	host := fstest.MapFS{"etc/pfSense-rc": {}}
	if sel, err := platform.Select(host, freebsd.OS(), nil, rootOnly); !errors.Is(err, platform.ErrInvalid) || sel != nil {
		t.Fatalf("Select on an appliance = %v, %v; want ErrInvalid", sel, err)
	}
	if sel, err := platform.Select(fstest.MapFS{}, freebsd.OS(), nil, rootOnly); err != nil || sel.Pin.Variant != "base" {
		t.Fatalf("Select on a plain server = %+v, %v; want variant base", sel, err)
	}
}
