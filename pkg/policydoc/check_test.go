package policydoc

import (
	"errors"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/pkg/bundle"
)

var now = time.Unix(1_700_000_000, 0)

func TestNeedCountsTheSignaturesAChangeTakes(t *testing.T) {
	tablet := AdminKey{Key: keyN(30), Label: "tablet", Kind: "se"}
	for _, row := range []struct {
		name string
		edit func(d *Doc)
		want int
	}{
		{"nothing changes", func(*Doc) {}, 1},
		{"an admin key is added", func(d *Doc) { d.AdminKeys = NewList(append(items(d.AdminKeys), tablet)...) }, 2},
		{"an admin key is removed", func(d *Doc) {
			d.AdminKeys, d.ReadKeys = NewList(items(d.AdminKeys)[:2]...), List[ReadKey]{}
		}, 2},
		{"a read key is added", func(d *Doc) {
			d.ReadKeys = NewList(append(items(d.ReadKeys), ReadKey{Key: p384N(31), Device: "laptop"})...)
		}, 2},
		{"an admin key is replaced by text that is no key, which Parse refuses and a draft may hold", func(d *Doc) {
			d.AdminKeys = NewList(append([]AdminKey{{Key: "not a key", Label: "laptop", Kind: "se"}}, items(d.AdminKeys)[1:]...)...)
		}, 2},
		{"an admin key is relabelled", func(d *Doc) {
			d.AdminKeys = NewList(append([]AdminKey{{Key: keyN(1), Label: "mac", Kind: "se"}}, items(d.AdminKeys)[1:]...)...)
		}, 2},
		{"an admin key is rewritten as its FIDO twin with the same label and kind", func(d *Doc) {
			twin := AdminKey{Key: lineOf(fidoTwinOf(t, signerN(1).PublicKey())), Label: "laptop", Kind: "se"}
			d.AdminKeys = NewList(append([]AdminKey{twin}, items(d.AdminKeys)[1:]...)...)
		}, 2},
		{"an admin key changes kind", func(d *Doc) {
			d.AdminKeys = NewList(append([]AdminKey{{Key: keyN(1), Label: "laptop", Kind: "recovery"}}, items(d.AdminKeys)[1:]...)...)
		}, 2},
		{"a read key moves to another device", func(d *Doc) { d.ReadKeys = NewList(ReadKey{Key: p384N(4), Device: "laptop"}) }, 2},
		{"a read key's seal key is replaced", func(d *Doc) {
			d.ReadKeys = NewList(ReadKey{Key: p384N(4), Device: "phone", SealKey: sealKeyN(2)})
		}, 2},
		{"a break-glass key is replaced", func(d *Doc) { d.BreakGlass = NewList(keyN(34)) }, 2},
		{"an owner grant is retargeted", func(d *Doc) {
			d.Grants = NewList(append(items(d.Grants)[1:], Grant{Who: "owner", As: "deploy", On: "s1"})...)
		}, 2},
		{"the threshold is lowered", func(d *Doc) { d.AdminThreshold = 1 }, 2},
		{"the threshold is raised", func(d *Doc) { d.AdminThreshold = 3 }, 2},
		{"a console is added", func(d *Doc) { d.Services.ConsoleURL = "https://console.example.test" }, 2},
		{"the routine CA, the narrowing key, the CA's URL and the grants change", func(d *Doc) {
			d.RoutineCA, d.NarrowingKey, d.Services.CAURL = keyN(32), keyN(33), "https://ca2.example.test"
			d.Grants = NewList(Grant{Who: "owner", As: "deploy", On: "*"})
		}, 1},
	} {
		t.Run(row.name, func(t *testing.T) {
			next := baseDoc()
			row.edit(&next)
			if got := Need(baseDoc(), next); got != row.want {
				t.Errorf("Need = %d; want %d", got, row.want)
			}
		})
	}
}

func TestNeedCostsTheThresholdForAConsoleThatMovesOrGoes(t *testing.T) {
	head := baseDoc()
	head.Services.ConsoleURL = "https://console.example.test"
	for _, row := range []struct {
		name string
		url  string
	}{
		{"the console moves", "https://console2.example.test"},
		{"the console is removed", ""},
	} {
		t.Run(row.name, func(t *testing.T) {
			next := head
			next.Services.ConsoleURL = row.url
			if got := Need(head, next); got != 2 {
				t.Errorf("Need = %d; want the head's threshold, 2", got)
			}
		})
	}
}

func TestNeedCostsTheThresholdOnlyToDropARevokedHostKey(t *testing.T) {
	head := baseDoc()
	head.RevokedHostKeys = NewList(keyN(40))
	for _, row := range []struct {
		name string
		keys List[string]
		want int
	}{
		{"a revoked host key is added", NewList(keyN(40), keyN(41)), 1},
		{"a revoked host key is dropped", NewList[string](), 2},
		{"a revoked host key is replaced", NewList(keyN(41)), 2},
		{"a revoked host key gets a comment", NewList(keyN(40) + " old-web1"), 1},
	} {
		t.Run(row.name, func(t *testing.T) {
			next := baseDoc()
			next.RevokedHostKeys = row.keys
			if got := Need(head, next); got != row.want {
				t.Errorf("Need = %d; want %d", got, row.want)
			}
		})
	}
}

func TestNeedResolvesOwnerGrantsToTheHostsTheyCover(t *testing.T) {
	head := baseDoc()
	head.Grants = NewList(Grant{Who: "owner", As: "deploy", On: "tag:web"})
	head.Hosts = put(head.Hosts, "s2", Host{Addrs: NewList("192.0.2.11"), Tags: NewList("db"), RootAccount: "admin"})
	tagged := func(host string, tags ...string) func(d *Doc) {
		return func(d *Doc) {
			h, _ := d.Hosts.Get(host)
			h.Tags = NewList(tags...)
			d.Hosts = put(d.Hosts, host, h)
		}
	}
	for _, row := range []struct {
		name string
		edit func(d *Doc)
		want int
	}{
		{"nothing changes", func(*Doc) {}, 1},
		{"a host that the grant did not cover is tagged web", tagged("s2", "db", "web"), 2},
		{"a host that the grant covered loses the tag", tagged("s1", "other"), 2},
		{"an owner grant for another account is added", func(d *Doc) {
			d.Grants = NewList(append(items(d.Grants), Grant{Who: "owner", As: "logs", On: "tag:web"})...)
		}, 2},
		{"a host is added with the tag", func(d *Doc) { d.Hosts = put(d.Hosts, "s3", Host{Tags: NewList("web")}) }, 2},
		{"a host is added that no owner grant covers", func(d *Doc) { d.Hosts = put(d.Hosts, "s3", Host{Tags: NewList("cache")}) }, 1},
		{"a host that the grant covered is removed", func(d *Doc) {
			d.Hosts = ents(Entry[Host]{Name: "s2", Value: Host{Tags: NewList("db")}})
		}, 1},
		{"a host changes a tag that no owner grant names", tagged("s2", "cache"), 1},
	} {
		t.Run(row.name, func(t *testing.T) {
			next := head
			row.edit(&next)
			if got := Need(head, next); got != row.want {
				t.Errorf("Need = %d; want %d", got, row.want)
			}
		})
	}
}

func TestNeedHoldsARemovedHostThatComesBackTagged(t *testing.T) {
	first := baseDoc()
	first.Grants = NewList(Grant{Who: "owner", As: "deploy", On: "tag:web"})
	first.Hosts = ents(Entry[Host]{Name: "s1", Value: Host{Tags: NewList("db")}}, Entry[Host]{Name: "s2", Value: Host{Tags: NewList("db")}})
	removed := first
	removed.Hosts = ents(Entry[Host]{Name: "s2", Value: Host{Tags: NewList("db")}})
	again := removed
	again.Hosts = put(removed.Hosts, "s1", Host{Tags: NewList("web")})
	if got := Need(first, removed); got != 1 {
		t.Errorf("removing the host: Need = %d; want 1", got)
	}
	if got := Need(removed, again); got != 2 {
		t.Errorf("adding it back tagged web: Need = %d; want 2", got)
	}
}

func TestCheckRefuses(t *testing.T) {
	addAdmin := func(d *Doc) {
		d.AdminKeys = NewList(append(items(d.AdminKeys), AdminKey{Key: keyN(30), Label: "tablet", Kind: "se"})...)
	}
	setAdmins := func(admins ...AdminKey) func(d *Doc) {
		return func(d *Doc) { d.AdminKeys = NewList(admins...) }
	}
	laptop, phone := AdminKey{Key: keyN(1), Label: "laptop", Kind: "se"}, AdminKey{Key: keyN(2), Label: "phone", Kind: "software"}
	backup := AdminKey{Key: keyN(3), Label: "backup-1", Kind: "recovery"}
	twinLaptop := AdminKey{Key: lineOf(fidoTwinOf(t, signerN(1).PublicKey())), Label: "laptop", Kind: "se"}
	twinBackup := AdminKey{Key: lineOf(fidoTwinOf(t, signerN(3).PublicKey())), Label: "backup-1", Kind: "recovery"}
	recoveryHead := func(d *Doc) { d.AdminKeys, d.AdminThreshold = NewList(laptop, phone, backup), 1 }
	noRecoveryAtOne := func(d *Doc) { d.AdminThreshold = 1 }
	deviceAndBackup := func(d *Doc) { d.AdminKeys, d.ReadKeys, d.AdminThreshold = NewList(laptop, backup), List[ReadKey]{}, 1 }
	for _, row := range []struct {
		name string
		head func(d *Doc)
		edit func(d *Doc)
		by   []int
		want error
	}{
		{"a change of the grants that 1 admin key signs", nil, func(d *Doc) { d.Grants = NewList(Grant{Who: "owner", As: "deploy", On: "*"}) }, []int{1}, nil},
		{"a change of the admin keys that 2 admin keys sign", nil, addAdmin, []int{1, 3}, nil},
		{"a change of the admin keys that 1 admin key signs", nil, addAdmin, []int{1}, ErrQuorum},
		{"a change that only a key outside the admin keys signs", nil, func(*Doc) {}, []int{20}, ErrQuorum},
		{"a change of the admin keys that 1 admin key and the key it adds sign", nil, addAdmin, []int{1, 30}, ErrQuorum},
		{"a change that replaces 2 admin keys and that only the head's keys sign", nil, setAdmins(
			AdminKey{Key: keyN(40), Label: "laptop", Kind: "se"}, AdminKey{Key: keyN(41), Label: "phone", Kind: "software"}, AdminKey{Key: keyN(3), Label: "backup-1", Kind: "sk"},
		), []int{1, 2}, ErrQuorum},
		{"an admin key rewritten as its FIDO twin, which the key's own encoding signs", nil, func(d *Doc) {
			d.AdminKeys = NewList(append([]AdminKey{twinLaptop}, items(d.AdminKeys)[1:]...)...)
		}, []int{1, 2}, ErrQuorum},
		{"at threshold 1, a key that is no recovery key removes the recovery key", recoveryHead, setAdmins(laptop, phone), []int{1}, ErrQuorum},
		{"at threshold 1, a key that is no recovery key designates its own", recoveryHead, func(d *Doc) {
			d.AdminKeys = NewList(append(items(d.AdminKeys), AdminKey{Key: keyN(30), Label: "tablet", Kind: "recovery"})...)
		}, []int{1, 30}, ErrQuorum},
		{"at threshold 1, 2 keys that are no recovery key raise the threshold", recoveryHead, func(d *Doc) { d.AdminThreshold = 2 }, []int{1, 2}, ErrQuorum},
		{"at threshold 1, a head with no recovery key, whose key designates its own", noRecoveryAtOne, func(d *Doc) {
			d.AdminKeys = NewList(append(items(d.AdminKeys), AdminKey{Key: keyN(30), Label: "tablet", Kind: "recovery"})...)
		}, []int{1, 30}, ErrQuorum},
		{"at threshold 1, a key that is no recovery key rewrites the recovery key as its FIDO twin", recoveryHead, setAdmins(laptop, phone, twinBackup), []int{1}, ErrQuorum},
		{"at threshold 1, the device key and the recovery key, each counting for every count, raise the threshold of the 2 to 2", deviceAndBackup, func(d *Doc) { d.AdminThreshold = 2 }, []int{1, 3}, nil},
		{"at threshold 1, a key that is no recovery key moves the console", recoveryHead, func(d *Doc) {
			d.Services.ConsoleURL = "https://console.example.test"
		}, []int{1}, ErrQuorum},
		{"at threshold 1, the recovery key alone moves the console", recoveryHead, func(d *Doc) {
			d.Services.ConsoleURL = "https://console.example.test"
		}, []int{3}, nil},
		{"at threshold 1, a head with no recovery key, whose key moves the console", noRecoveryAtOne, func(d *Doc) {
			d.Services.ConsoleURL = "https://console.example.test"
		}, []int{1}, nil},
		{"at threshold 1, a key that is no recovery key relabels the recovery key", recoveryHead, setAdmins(laptop, phone, AdminKey{Key: keyN(3), Label: "spare", Kind: "recovery"}), []int{1}, nil},
		{"at threshold 1, the recovery key alone replaces every other admin key", recoveryHead, func(d *Doc) {
			d.AdminKeys, d.ReadKeys = NewList(AdminKey{Key: keyN(40), Label: "mac", Kind: "se"}, backup), List[ReadKey]{}
		}, []int{3}, nil},
		{"another tenant", nil, func(d *Doc) { d.Tenant = tenantB }, []int{1}, ErrChain},
		{"a version that skips 1", nil, func(d *Doc) { d.Version = 3 }, []int{1}, ErrChain},
		{"a previous that is not the head's hash", nil, func(d *Doc) { d.Previous = Hash([]byte("another")) }, []int{1}, ErrChain},
		{"a document that has expired", nil, func(d *Doc) { d.Expires = now.Unix() }, []int{1}, ErrExpired},
		{"a change of the admin keys that has expired and that 1 admin key signs", nil, func(d *Doc) { addAdmin(d); d.Expires = now.Unix() }, []int{1}, ErrExpired},
	} {
		t.Run(row.name, func(t *testing.T) {
			headDoc := baseDoc()
			if row.head != nil {
				row.head(&headDoc)
			}
			head := parsed(t, headDoc, []int{1, 2}, []int{1, 2})
			next := headDoc
			next.Version, next.Previous = 2, head.Hash()
			row.edit(&next)
			p := parsed(t, next, []int{1, 2, 3, 20, 30}, row.by)
			err := Check(head, p, now)
			if row.want == nil {
				if err != nil {
					t.Fatalf("Check = %v", err)
				}
				return
			}
			if !errors.Is(err, row.want) {
				t.Errorf("Check = %v; want %v", err, row.want)
			}
		})
	}
}

func TestCheckAcceptsOptingInToAQuorumWithOneKeyOfTheHead(t *testing.T) {
	headDoc := baseDoc()
	headDoc.AdminThreshold = 1
	head := parsed(t, headDoc, []int{1, 2, 3}, []int{1})
	next := baseDoc()
	next.Version, next.Previous = 2, head.Hash()
	next.AdminKeys = NewList(append(items(next.AdminKeys), AdminKey{Key: keyN(30), Label: "tablet", Kind: "se"})...)
	if err := Check(head, parsed(t, next, []int{1, 2, 3, 30}, []int{1, 30}), now); err != nil {
		t.Fatalf("Check = %v", err)
	}
}

func TestClosureShortfallCountsTheNeedOfAClosure(t *testing.T) {
	laptop, phone := AdminKey{Key: keyN(1), Label: "laptop", Kind: "se"}, AdminKey{Key: keyN(2), Label: "phone", Kind: "device"}
	backup := AdminKey{Key: keyN(3), Label: "backup-1", Kind: "sk"}
	keyFile := AdminKey{Key: keyN(4), Label: "desktop", Kind: KindSoftware}
	r1, r2 := AdminKey{Key: keyN(5), Label: "recovery-1", Kind: KindRecovery}, AdminKey{Key: keyN(6), Label: "recovery-2", Kind: KindRecovery}
	head := func(threshold uint64, admins ...AdminKey) func([]ssh.PublicKey) error {
		d := baseDoc()
		d.AdminKeys, d.AdminThreshold = NewList(admins...), threshold
		return func(signers []ssh.PublicKey) error { return ClosureShortfall(d, signers) }
	}
	by := func(ns ...int) []ssh.PublicKey {
		keys := make([]ssh.PublicKey, len(ns))
		for i, n := range ns {
			keys[i] = signerN(n).PublicKey()
		}
		return keys
	}
	for _, row := range []struct {
		name      string
		need      func([]ssh.PublicKey) error
		signers   []ssh.PublicKey
		want      error
		wantCount int
	}{
		{"a head at threshold 2 with a recovery key that a device and the backup security key sign", head(2, laptop, backup, r1), by(1, 3), nil, 0},
		{"a head at threshold 1 with no recovery key that 1 device signs", head(1, laptop, phone), by(1), nil, 0},
		{"a head at threshold 2 that 1 device and 2 recovery keys sign", head(2, laptop, phone, r1, r2), by(1, 5, 6), ErrQuorum, 1},
		{"a head at threshold 2 that a device and its FIDO twin sign", head(2, laptop, phone, r1),
			[]ssh.PublicKey{signerN(1).PublicKey(), fidoTwinOf(t, signerN(1).PublicKey())}, ErrQuorum, 1},
		{"a head at threshold 2 with 1 device and 2 recovery keys, before anyone signs", head(2, laptop, r1, r2), nil, ErrCannotClose, 0},
		{"a head at threshold 1 that only a key of kind software signs", head(1, laptop, keyFile), by(4), ErrQuorum, 1},
		{"a head at threshold 2 with 1 device and 1 key of kind software, which both sign", head(2, laptop, keyFile), by(1, 4), ErrCannotClose, 0},
	} {
		t.Run(row.name, func(t *testing.T) {
			err := row.need(row.signers)
			if row.want == nil {
				if err != nil {
					t.Fatalf("the need = %v", err)
				}
				return
			}
			var shortErr *ShortError
			count := 0
			if errors.As(err, &shortErr) {
				count = shortErr.Count
			}
			if !errors.Is(err, row.want) || count != row.wantCount {
				t.Errorf("the need = %v (count %d); want %v of count %d", err, count, row.want, row.wantCount)
			}
		})
	}
}

func TestNamespaceKeysAreTheAdminKeysAndClosureKeysLeaveOutRecoveryKeysAndKeyFiles(t *testing.T) {
	notAKey := baseDoc()
	notAKey.AdminKeys = NewList(
		AdminKey{Key: "not a key", Label: "laptop", Kind: "se"},
		AdminKey{Key: keyN(2), Label: "phone", Kind: "software"},
		AdminKey{Key: keyN(3), Label: "backup-1", Kind: "sk"},
	)
	withRecovery := baseDoc()
	withRecovery.AdminKeys = NewList(append(items(withRecovery.AdminKeys), AdminKey{Key: keyN(20), Label: "recovery-1", Kind: KindRecovery})...)
	for _, row := range []struct {
		name string
		keys func(Doc) []ssh.PublicKey
		head Doc
		want []int
	}{
		{"the admin keys, and no other key of the document", NamespaceKeys, baseDoc(), []int{1, 2, 3}},
		{"an admin line that is no key", NamespaceKeys, notAKey, []int{2, 3}},
		{"the admin keys of a head with a recovery key, which keep it", NamespaceKeys, withRecovery, []int{1, 2, 3, 20}},
		{"a closure's keys, which leave out the recovery key and the key of kind software", ClosureKeys, withRecovery, []int{1, 3}},
	} {
		t.Run(row.name, func(t *testing.T) {
			var want []string
			for _, n := range row.want {
				want = append(want, string(signerN(n).PublicKey().Marshal()))
			}
			var got []string
			for _, k := range row.keys(row.head) {
				got = append(got, string(k.Marshal()))
			}
			if !slices.Equal(got, want) {
				t.Errorf("the keys are %d keys, and they are not the keys %v in order", len(got), row.want)
			}
		})
	}
}

func secondVersion(d *Doc) { d.Version, d.Previous = 2, Hash([]byte("v1")) }

func TestCheckFirstRefuses(t *testing.T) {
	for _, row := range []struct {
		name      string
		edit      func(d *Doc)
		anchor    []int
		threshold int
		version   uint64
		trust, by []int
		want      error
	}{
		{"a first document that 2 of its own admin keys and of the anchor sign", func(*Doc) {}, []int{1, 2, 3}, 2, 0, []int{1, 2, 3}, []int{1, 2}, nil},
		{"a document that follows another", func(d *Doc) { d.Version, d.Previous = 2, Hash(nil) }, []int{1, 2, 3}, 2, 0, []int{1, 2, 3}, []int{1, 2}, ErrChain},
		{"a document that has expired", func(d *Doc) { d.Expires = now.Unix() }, []int{1, 2, 3}, 2, 0, []int{1, 2, 3}, []int{1, 2}, ErrExpired},
		{"a document that has expired and 1 key signs", func(d *Doc) { d.Expires = now.Unix() }, []int{1, 2, 3}, 2, 0, []int{1, 2, 3}, []int{1}, ErrExpired},
		{"an anchor with a threshold of 0", func(*Doc) {}, []int{1, 2, 3}, 0, 0, []int{1, 2, 3}, []int{1, 2}, ErrQuorum},
		{"1 of its own admin keys, with a threshold of 2", func(*Doc) {}, []int{1, 2, 3}, 1, 0, []int{1, 2, 3}, []int{1}, ErrQuorum},
		{"a document that lowers the anchor's threshold and is signed by 1 key", func(d *Doc) {
			d.AdminKeys, d.AdminThreshold, d.ReadKeys = NewList(items(d.AdminKeys)[:2]...), 1, List[ReadKey]{}
		}, []int{1, 2, 3}, 2, 0, []int{1, 2, 3}, []int{1}, ErrQuorum},
		{"2 keys of the anchor that are not its own admin keys", func(*Doc) {}, []int{20, 21}, 2, 0, []int{20, 21}, []int{20, 21}, ErrQuorum},
		{"its own quorum, with 1 of the anchor's 2 keys needed", func(*Doc) {}, []int{1, 40, 41}, 2, 0, []int{1, 2, 3, 40, 41}, []int{1, 2}, ErrQuorum},
		{"the document of the anchored version and hash, whose previous the anchor does not know", secondVersion, []int{1, 2, 3}, 2, 2, []int{1, 2, 3}, []int{1, 2}, nil},
		{"the anchored hash with another version", secondVersion, []int{1, 2, 3}, 2, 3, []int{1, 2, 3}, []int{1, 2}, ErrChain},
		{"the anchored version with another hash", func(d *Doc) { secondVersion(d); d.Expires++ }, []int{1, 2, 3}, 2, 2, []int{1, 2, 3}, []int{1, 2}, ErrChain},
		{"the document that the anchor names, which has expired", func(d *Doc) { secondVersion(d); d.Expires = now.Unix() }, []int{1, 2, 3}, 2, 2, []int{1, 2, 3}, []int{1, 2}, nil},
		{"an anchor at a version with fewer keys than the document's admin keys", secondVersion, []int{1, 2}, 2, 2, []int{1, 2, 3}, []int{1, 2}, ErrInvalid},
		{"an anchor at a version with another threshold than the document's", secondVersion, []int{1, 2, 3}, 1, 2, []int{1, 2, 3}, []int{1, 2}, ErrInvalid},
	} {
		t.Run(row.name, func(t *testing.T) {
			d := baseDoc()
			row.edit(&d)
			anchor := Anchor{Threshold: row.threshold}
			for _, n := range row.anchor {
				anchor.Keys = append(anchor.Keys, keyN(n))
			}
			if row.version != 0 {
				named := baseDoc()
				secondVersion(&named)
				if d.Expires == now.Unix() {
					named.Expires = d.Expires
				}
				anchor.Version, anchor.Hash = row.version, Hash(encoded(t, named))
			}
			err := CheckFirst(parsed(t, d, row.trust, row.by), anchor, now)
			if !errors.Is(err, row.want) || (row.want == nil && err != nil) {
				t.Errorf("CheckFirst = %v; want %v", err, row.want)
			}
		})
	}
}

func keyLines(from, to int) []string {
	var lines []string
	for n := from; n <= to; n++ {
		lines = append(lines, keyN(n))
	}
	return lines
}

func TestCheckAnchorRefuses(t *testing.T) {
	for _, row := range []struct {
		name      string
		keys      []string
		threshold int
		version   uint64
		hash      string
		want      error
	}{
		{"15 keys and a threshold of 15", keyLines(1, 15), 15, 0, "", nil},
		{"a comma in a key's comment", []string{keyN(1) + " a,b", keyN(2)}, 1, 0, "", ErrKey},
		{"a key that is repeated", []string{keyN(1), keyN(2), keyN(1)}, 2, 0, "", ErrKey},
		{"a line over the 16 keys that an anchor may hold", keyLines(1, 17), 2, 0, "", ErrLimit},
		{"a threshold of 0", keyLines(1, 3), 0, 0, "", ErrQuorum},
		{"a threshold of 16", keyLines(1, 16), 16, 0, "", ErrQuorum},
		{"a threshold above the number of keys", keyLines(1, 3), 4, 0, "", ErrQuorum},
		{"a version and the hash of its document", keyLines(1, 3), 2, 2, Hash([]byte("v2")), nil},
		{"a hash and no version", keyLines(1, 3), 2, 0, Hash([]byte("v2")), ErrInvalid},
		{"a version and no hash", keyLines(1, 3), 2, 2, "", ErrInvalid},
		{"a version and a hash that is not sha256 and 64 lower-case hex digits", keyLines(1, 3), 2, 2, "sha256:" + strings.ToUpper(strings.Repeat("a", 64)), ErrInvalid},
	} {
		t.Run(row.name, func(t *testing.T) {
			err := CheckAnchor(Anchor{Keys: row.keys, Threshold: row.threshold, Version: row.version, Hash: row.hash})
			if !errors.Is(err, row.want) || (row.want == nil && err != nil) {
				t.Errorf("CheckAnchor = %v; want %v", err, row.want)
			}
		})
	}
}

func TestSignedByCountsAKeyAndItsFIDOTwinOnce(t *testing.T) {
	key1, twin1 := signerN(1).PublicKey(), fidoTwinOf(t, signerN(1).PublicKey())
	for _, row := range []struct {
		name    string
		signers []ssh.PublicKey
		want    int
	}{
		{"an admin key and its FIDO twin", []ssh.PublicKey{key1, twin1}, 1},
		{"the FIDO twin of an admin key alone", []ssh.PublicKey{twin1}, 1},
		{"an admin key and another admin key", []ssh.PublicKey{key1, signerN(2).PublicKey()}, 2},
		{"the FIDO twin of an admin key and another admin key", []ssh.PublicKey{twin1, signerN(2).PublicKey()}, 2},
	} {
		t.Run(row.name, func(t *testing.T) {
			if got := signedBy(row.signers, keyLines(1, 3)); got != row.want {
				t.Errorf("signedBy = %d; want %d", got, row.want)
			}
		})
	}
}

func TestCheckAnchorReadKeysRefuses(t *testing.T) {
	anchor := Anchor{Keys: keyLines(1, 3), Threshold: 2}
	withRead := Anchor{Keys: []string{keyN(1), keyN(2), p384N(11)}, Threshold: 2}
	reads := []string{p384N(10), p384N(11), p384N(12), p384N(13), p384N(14)}
	for _, row := range []struct {
		name   string
		anchor Anchor
		lines  []string
		want   error
	}{
		{"no read keys", anchor, nil, nil},
		{"4 read keys, an ecdsa-sha2-nistp384 and 3 ecdsa-sha2-nistp256", anchor, []string{p384N(10), lineOf(twinKeyN(1)), lineOf(twinKeyN(2)), lineOf(twinKeyN(3))}, nil},
		{"5 read keys", anchor, reads, ErrLimit},
		{"a line that is no key", anchor, []string{"not a key"}, ErrKey},
		{"an ssh-ed25519 key", anchor, []string{keyN(10)}, ErrKey},
		{"a FIDO sk-ssh-ed25519 key", anchor, []string{lineOf(fidoTwinOf(t, signerN(10).PublicKey()))}, ErrKey},
		{"a FIDO sk-ecdsa key", anchor, []string{lineOf(skKeyN(1))}, ErrKey},
		{"2 lines that are 1 secret under 2 comments", anchor, []string{p384N(10), p384N(10) + " other"}, ErrKey},
		{"a read key that is an admin key of the anchor", withRead, []string{p384N(10), p384N(11)}, ErrKey},
		{"an anchor that CheckAnchor refuses", Anchor{Keys: keyLines(1, 3)}, []string{p384N(10)}, ErrQuorum},
	} {
		t.Run(row.name, func(t *testing.T) {
			err := CheckAnchorReadKeys(row.anchor, row.lines)
			if !errors.Is(err, row.want) || (row.want == nil && err != nil) {
				t.Errorf("CheckAnchorReadKeys = %v; want %v", err, row.want)
			}
		})
	}
}

func tagMax(t *testing.T, v any, field string) int {
	t.Helper()
	f, ok := reflect.TypeOf(v).FieldByName(field)
	if !ok {
		t.Fatalf("%T has no field %s", v, field)
	}
	for _, opt := range strings.Split(f.Tag.Get("bundle"), ",") {
		if n, ok := strings.CutPrefix(opt, "max="); ok {
			limit, err := strconv.Atoi(n)
			if err != nil {
				t.Fatalf("%T.%s: %v", v, field, err)
			}
			return limit
		}
	}
	t.Fatalf("%T.%s has no max= in its bundle tag", v, field)
	return 0
}

func TestAdminKeyCapsAreBundleMaxAdminKeys(t *testing.T) {
	for _, row := range []struct {
		v     any
		field string
	}{
		{Doc{}, "AdminKeys"},
		{KeyList{}, "AdminKeys"},
		{bundle.Grants{}, "AdminKeys"},
	} {
		if got := tagMax(t, row.v, row.field); got != bundle.MaxAdminKeys {
			t.Errorf("%T.%s has max=%d, and bundle.MaxAdminKeys is %d", row.v, row.field, got, bundle.MaxAdminKeys)
		}
	}
}

func TestTheRecoveryKeysTagIsBundleMaxRecoveryKeys(t *testing.T) {
	if got := tagMax(t, bundle.Grants{}, "RecoveryKeys"); got != bundle.MaxRecoveryKeys {
		t.Errorf("bundle.Grants.RecoveryKeys has max=%d, and bundle.MaxRecoveryKeys is %d", got, bundle.MaxRecoveryKeys)
	}
}
