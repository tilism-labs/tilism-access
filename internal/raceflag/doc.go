// Package raceflag says whether the binary was built with the race detector, which Go exposes no flag for at run time. A
// test whose measure the detector changes reads On to pick its bound.
package raceflag
