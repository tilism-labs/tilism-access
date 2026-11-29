package linux_test

import (
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/tilism-labs/tilism-access/internal/host/platform"
)

// Anything but the kernel's own boot_id and uptime format is an error and never a reading, since a wrong boot could
// hold a window past its span.
func TestBootReadsOnlyTheKernelsBootIDAndUptime(t *testing.T) {
	const id = "3f2e1d0c-4b5a-4968-8776-655443322110"
	for _, c := range []struct {
		name, bootID, uptime string
		want                 platform.Boot
		fail                 bool
	}{
		{"the kernel's files", id + "\n", "350735.47 234388.90\n", platform.Boot{ID: id, Since: 350735*time.Second + 470*time.Millisecond}, false},
		{"a boot ID of 37 characters", id + "0\n", "1.00 1.00\n", platform.Boot{}, true},
		{"a boot ID in upper case", strings.ToUpper(id) + "\n", "1.00 1.00\n", platform.Boot{}, true},
		{"an uptime that is not the kernel's line", id + "\n", "-5.00 1.00\n", platform.Boot{}, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			host := fstest.MapFS{"proc/sys/kernel/random/boot_id": {Data: []byte(c.bootID)}, "proc/uptime": {Data: []byte(c.uptime)}}
			if got, err := build(t, host).Boot(); (err != nil) != c.fail || got != c.want {
				t.Errorf("Boot = %+v, %v; want %+v, failure %v", got, err, c.want, c.fail)
			}
		})
	}
}
