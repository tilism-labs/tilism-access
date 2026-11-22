package policydoc

import (
	"errors"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/rootgroups"
)

func TestCheckRootGroupsJudgesEachHostByItsOwnFamilyAndRoles(t *testing.T) {
	build := func(global string, own map[string]string) Doc {
		d := baseDoc()
		d.Roles = put(d.Roles, "ops", Role{Account: "ops", Groups: NewList(global)})
		for host, group := range own {
			h, _ := d.Hosts.Get(host)
			h.Roles = put(h.Roles, "ops", Role{Account: "ops", Groups: NewList(group)})
			d.Hosts = put(d.Hosts, host, h)
		}
		return d
	}
	family := func(host string) rootgroups.Family {
		if host == "s1" {
			return rootgroups.Linux
		}
		return rootgroups.FreeBSD
	}
	unknown := func(string) rootgroups.Family { return rootgroups.Unknown }
	for _, row := range []struct {
		name     string
		doc      Doc
		familyOf func(string) rootgroups.Family
		want     error
		path     string
	}{
		{"docker, which the freebsd host's list lacks, once the linux host replaces it", build("docker", map[string]string{"s1": "adm"}), family, nil, ""},
		{"operator, which the linux host's list lacks, on the freebsd host", build("operator", nil), family, ErrRootGroup, `roles["ops"].groups[0]`},
		{"docker on the linux host that does not replace it", build("docker", map[string]string{"s2": "adm"}), family, ErrRootGroup, `roles["ops"].groups[0]`},
		{"docker replaced on each host, so the global role is never applied", build("docker", map[string]string{"s1": "adm", "s2": "adm"}), family, nil, ""},
		{"a host's own role in docker", build("adm", map[string]string{"s1": "docker"}), family, ErrRootGroup, `hosts["s1"].roles["ops"].groups[0]`},
		{"a group of the other family in a host's own role", build("adm", map[string]string{"s1": "operator", "s2": "docker"}), family, nil, ""},
		{"a host of an unknown family", build("adm", map[string]string{"s1": "operator"}), unknown, ErrRootGroup, `hosts["s1"].roles["ops"].groups[0]`},
		{"the base document", baseDoc(), family, nil, ""},
	} {
		t.Run(row.name, func(t *testing.T) {
			err := CheckRootGroups(row.doc, row.familyOf)
			var fe *FieldError
			if !errors.Is(err, row.want) || (row.want != nil && (!errors.As(err, &fe) || fe.Path != row.path)) {
				t.Errorf("CheckRootGroups = %v; want %v at %q", err, row.want, row.path)
			}
		})
	}
}
