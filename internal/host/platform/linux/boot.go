package linux

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/tilism-labs/tilism-access/internal/host/platform"
)

const (
	bootIDFile = "proc/sys/kernel/random/boot_id"
	// uptimeFile is the seconds since boot, a suspend included, read as a file so that the package stays free of system
	// calls.
	uptimeFile  = "proc/uptime"
	maxBootRead = 64
)

// uptimeGrammar is the kernel's uptime line. 9 digits of seconds is 31 years, which keeps the reading inside a
// time.Duration.
var uptimeGrammar = regexp.MustCompile(`^([0-9]{1,9})\.([0-9]{2}) [0-9]+\.[0-9]{2}\n$`)

// Boot is the kernel's boot_id and uptime. A file that is not in the kernel's grammar is an error and never a reading,
// since a window that a wrong boot ID or clock matched could be held past its span.
func (l *Linux) Boot() (platform.Boot, error) {
	raw, err := readCapped(l.host, bootIDFile, maxBootRead)
	if err != nil {
		return platform.Boot{}, fmt.Errorf("the boot ID: %w", err)
	}
	id, ok := strings.CutSuffix(string(raw), "\n")
	if !ok || !platform.ValidBootID(id) {
		return platform.Boot{}, fmt.Errorf("the boot ID %s is not a lower-case UUID", strconv.Quote(string(raw)))
	}
	raw, err = readCapped(l.host, uptimeFile, maxBootRead)
	if err != nil {
		return platform.Boot{}, fmt.Errorf("the boot clock: %w", err)
	}
	m := uptimeGrammar.FindStringSubmatch(string(raw))
	if m == nil {
		return platform.Boot{}, fmt.Errorf("the boot clock %s is not the kernel's uptime line", strconv.Quote(string(raw)))
	}
	// The grammar holds both to digits that an int64 takes, so neither parse can fail.
	secs, _ := strconv.ParseInt(m[1], 10, 64)
	hundredths, _ := strconv.ParseInt(m[2], 10, 64)
	return platform.Boot{ID: id, Since: time.Duration(secs)*time.Second + time.Duration(hundredths)*10*time.Millisecond}, nil
}
