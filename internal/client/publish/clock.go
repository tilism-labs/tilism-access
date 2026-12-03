package publish

import "time"

// Clock is t as the owner reads the time of day: local, with its zone, because a time with no zone reads as the reader's
// own, which a remote shell or a laptop that travelled need not share.
func Clock(t time.Time) string { return t.Local().Format("15:04 MST") }

// When is t as [Clock] writes it with its date first, for a time that may fall on another day than the one the owner reads
// it on.
func When(t time.Time) string { return t.Local().Format("2006-01-02 15:04 MST") }
