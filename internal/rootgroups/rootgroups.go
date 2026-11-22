// Package rootgroups is the one table of supplementary groups that reach root, or read what root keeps secret, per OS
// family. The owner's compile and apply both ask this package, so a group is added here and nowhere else.
package rootgroups

import (
	"slices"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/names"
)

// Family is the OS family of a host. Anything other than [Linux] and [FreeBSD] is judged as [Unknown].
type Family string

const (
	Linux   Family = "linux"
	FreeBSD Family = "freebsd"
	Unknown Family = ""
)

// families holds the groups of each OS family. A group is on a list when it reaches root or reads root's credentials; a
// group that only reads logs or the screen is left off.
var families = map[Family][]string{
	FreeBSD: {
		// wheel is su and the sudoers of most installs, operator reads the raw disks, and kmem reads /dev/kmem. Left out:
		// tty (writes to terminals), audit (reads the audit trail), network and dialer (device nodes, no root), daemon
		// (spool directories).
		"wheel", "kmem", "operator",
	},
	Linux: {
		// sudo, wheel and admin are the sudoers groups of Debian, Red Hat and old Ubuntu, root is the group of root's own
		// files, and shadow reads the password hashes.
		"sudo", "wheel", "admin", "root", "shadow",
		// docker, dockerroot, lxd, incus, incus-admin, microk8s and snap_microk8s start containers as root with any
		// host path mounted.
		"docker", "dockerroot", "lxd", "incus", "incus-admin", "microk8s", "snap_microk8s",
		// libvirt and libvirtd start guests as root, and libvirt-qemu owns the guests' disks and memory. kvm is not
		// here: /dev/kvm runs only the member's own guests.
		"libvirt", "libvirtd", "libvirt-qemu",
		// disk reads and writes the raw disks, and kmem reads /dev/mem.
		"disk", "kmem",
		// staff writes /usr/local, which root's PATH reaches, and src writes /usr/src on Debian, where DKMS builds as root.
		"staff", "src",
		// input injects key events into a root console.
		"input",
	},
}

// FamilyOf is the family that an OS name from platform.Facts.OS stands for, and false for an OS with no list of its own.
// A caller that gets false stops, because the union of every list lacks the group that only an unlisted family has.
func FamilyOf(os string) (Family, bool) {
	family := Family(os)
	_, listed := families[family]
	return family, listed
}

// Reaches reports whether group is on the list of family, and judges a family with no list, such as [Unknown], by every
// family's list. Apply takes the family from its own root-owned platform.Facts.OS, never from a document or the
// coordinator.
func Reaches(family Family, group string) bool {
	if list, ok := families[family]; ok {
		return slices.Contains(list, group)
	}
	for _, list := range families {
		if slices.Contains(list, group) {
			return true
		}
	}
	return false
}

type Pair struct {
	Account string `bundle:"account"`
	Group   string `bundle:"group"`
}

// NewlyRefused returns the first pair of wanted whose group [Reaches] root on a host of family and that is not among
// applied, so a group added to the table later cannot make a host refuse its own applied state.
func NewlyRefused(family Family, applied, wanted []Pair) (Pair, bool) {
	return NewlyRefusedBy(applied, wanted, func(group string) bool { return Reaches(family, group) })
}

// NewlyRefusedBy is [NewlyRefused] with reaches saying whether a group reaches root, for a caller such as apply that
// knows a group with the gid of a listed one reaches root too.
func NewlyRefusedBy(applied, wanted []Pair, reaches func(group string) bool) (Pair, bool) {
	for _, p := range wanted {
		if !slices.Contains(applied, p) && reaches(p.Group) {
			return p, true
		}
	}
	return Pair{}, false
}

// Groups is the names on the list of family, none for a family with no list.
func Groups(family Family) []string { return slices.Clone(families[family]) }

// Seeds returns a seed for each account of pairs that joins a group that [Reaches] root on family, for the walk of
// [names.RootReaching]. Apply adds these to the document's own seeds, so that an applied pair, which is never refused
// again, keeps its account under the rules about accounts that reach root.
func Seeds(family Family, pairs []Pair) []names.Seed {
	return SeedsBy(pairs, func(group string) bool { return Reaches(family, group) })
}

// SeedsBy is [Seeds] for a caller that knows more than the list does, as [NewlyRefusedBy] is for [NewlyRefused]. Apply
// passes the judgement that refuses a newly granted pair, so an account in a group with the gid of a listed one is
// seeded as it was refused.
func SeedsBy(pairs []Pair, reaches func(group string) bool) []names.Seed {
	var seeds []names.Seed
	for _, p := range pairs {
		if reaches(p.Group) {
			seeds = append(seeds, names.Seed{Account: p.Account, Reason: "it joins group " + canon.Quote([]byte(p.Group)) + ", which reaches root"})
		}
	}
	return seeds
}
