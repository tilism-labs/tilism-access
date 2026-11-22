package revert

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tilism-labs/tilism-access/pkg/bundle"
)

// Only root can write the record, so one that does not decode is damage, and the run goes no further with it.
func TestARecordThatCannotBeBelievedIsRefusedAndRevertsNothing(t *testing.T) {
	good := fmt.Sprintf(`{"confirmed":%q,"deadline":100,"id":"ABCDEFGHIJKLMNOPQRSTUVWXYZ","unconfirmed":[%q],"window":60}`, confirmedHash, unconfirmedHash)
	listed := func(n int) string {
		hashes := make([]string, n)
		for i := range hashes {
			hashes[i] = fmt.Sprintf("%q", bundle.RecordID(fmt.Appendf(nil, "document %d", i)))
		}
		return strings.Join(hashes, ",")
	}
	withList := func(list string) string {
		return strings.Replace(good, fmt.Sprintf("[%q]", unconfirmedHash), "["+list+"]", 1)
	}
	for name, content := range map[string]string{
		"a hash that is not one":                             strings.Replace(good, "sha256:", "md5:", 1),
		"an unconfirmed hash that is not one":                strings.Replace(good, unconfirmedHash, "sha256:abc", 1),
		"no unconfirmed document":                            withList(""),
		"an unconfirmed document twice":                      withList(listed(1) + "," + listed(1)),
		"more unconfirmed documents than Arm allows":         withList(listed(maxUnconfirmed + 1)),
		"a deadline of 0":                                    strings.Replace(good, `"deadline":100`, `"deadline":0`, 1),
		"a negative window":                                  strings.Replace(good, `"window":60`, `"window":-1`, 1),
		"a window as long as the deadline is from the epoch": strings.Replace(good, `"window":60`, `"window":100`, 1),
		"an id that Arm never makes":                         strings.Replace(good, "ABCDEFGHIJKLMNOPQRSTUVWXYZ", "../../etc/passwd", 1),
		"a replaced deadline on a record of 1 change":        `{"before":{"deadline":40,"id":"ABCDEFGHIJKLMNOPQRSTUVWXYZ","window":30},` + good[1:],
		"a replaced deadline whose id Arm never makes":       `{"before":{"deadline":40,"id":"../../etc/passwd","window":30},` + withList(listed(2))[1:],
		"a field that is not known":                          strings.Replace(good, `"id"`, `"extra":1,"id"`, 1),
		"data that is not canonical":                         " " + good,
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t, systemd(t))
			must(t, os.WriteFile(filepath.Join(r.stateDir, RecordName), []byte(content), 0o600))
			// The danger line is this error, so it must say that the change that waits is not held to its deadline.
			if res, err := r.guard.RevertIfExpired(t.Context(), t0); !errors.Is(err, ErrRecord) || !strings.Contains(err.Error(), "deadline") || res.Reverted || r.live() != "" {
				t.Errorf("RevertIfExpired = %+v, %v, live %q; want ErrRecord naming the deadline and nothing published", res, err, r.live())
			}
		})
	}
}
