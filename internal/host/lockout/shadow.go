package lockout

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/tilism-labs/tilism-access/internal/names"
)

const day = 24 * time.Hour

// shadowFact says why pam_unix's account check would turn a away by its shadow entry at now, or "": its expiry has
// passed, its last change is 0, or its password is past its maximum age with the inactive days after it. An entry that
// can't be read or doesn't parse is a reason too. An account that apply makes is not judged, since useradd gives it a
// fresh entry.
func (c Checker) shadowFact(ctx context.Context, a account, now time.Time) string {
	if a.unmade {
		return ""
	}
	entry, found, err := c.nss().Getent(ctx, "shadow", a.name)
	switch {
	case err != nil:
		return a.name + "'s shadow entry can't be read: " + names.Plain(err.Error(), maxReadError)
	case !found:
		return a.name + " has no shadow entry, so whether its account has expired can't be told"
	}
	f, err := shadowFields(entry, a.name)
	if err != nil {
		return a.name + "'s shadow entry can't be read: " + err.Error()
	}
	today := now.Unix() / int64(day/time.Second)
	switch {
	case f.expire != -1 && today >= f.expire:
		return fmt.Sprintf("%s's account expired on %s (shadow's expire field is %d)", a.name, date(f.expire), f.expire)
	case f.lastChange == 0:
		return a.name + " must change its password (shadow's last change field is 0)"
	// Linux-PAM 1.7 tests `passed >= sp_max` and `passed >= inact`, a day stricter than 1.5.3's `>`, so this takes 1.7's,
	// which fails closed under both.
	case today < f.lastChange || f.max == -1 || today-f.lastChange < f.max:
		return ""
	case f.inactive != -1 && today-f.lastChange >= f.max+f.inactive:
		return fmt.Sprintf("%s's account expired, since its password passed its maximum age and its inactive days (shadow's max field is %d, its inactive field %d and its last change %s)",
			a.name, f.max, f.inactive, date(f.lastChange))
	}
	return fmt.Sprintf("%s must change its password, which is past its maximum age (shadow's max field is %d and its last change %s)", a.name, f.max, date(f.lastChange))
}

// shadow are the fields of a shadow entry that pam_unix's account check reads, in days since 1970, each -1 when it is
// empty.
type shadow struct{ lastChange, max, inactive, expire int64 }

var shadowDays = []int{2, 4, 6, 7}

func shadowFields(entry, name string) (shadow, error) {
	f := strings.Split(entry, ":")
	if len(f) != 9 || f[0] != name {
		return shadow{}, fmt.Errorf("it has %d fields, not 9, or another account's name", len(f))
	}
	days := make([]int64, len(shadowDays))
	for i, at := range shadowDays {
		days[i] = -1
		if f[at] == "" {
			continue
		}
		n, err := strconv.ParseInt(f[at], 10, 64)
		if err != nil || n < 0 {
			return shadow{}, fmt.Errorf("field %d is not a count of days", at+1)
		}
		days[i] = n
	}
	return shadow{lastChange: days[0], max: days[1], inactive: days[2], expire: days[3]}, nil
}

func date(n int64) string { return time.Unix(n*int64(day/time.Second), 0).UTC().Format(time.DateOnly) }
