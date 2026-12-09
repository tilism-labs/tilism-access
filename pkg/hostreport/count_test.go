package hostreport

import (
	"errors"
	"maps"
	"reflect"
	"testing"

	"github.com/tilism-labs/tilism-access/pkg/bundle"
)

func TestLoginIDDiffersInEveryFieldOfALoginAndTheHost(t *testing.T) {
	base := largestLogin()
	id := LoginID("s2", base)
	if got := LoginID("s3", base); got == id {
		t.Error("a different host gives the same ID")
	}
	typ := reflect.TypeFor[Login]()
	for i := range typ.NumField() {
		t.Run(typ.Field(i).Name, func(t *testing.T) {
			l := base
			switch p := reflect.ValueOf(&l).Elem().Field(i).Addr().Interface().(type) {
			case *string:
				*p = "x" + *p
			case *uint64:
				*p--
			default:
				t.Fatalf("the field is a %T, which this test does not change", p)
			}
			if got := LoginID("s2", l); got == id {
				t.Errorf("a different %s gives the same ID", typ.Field(i).Name)
			}
		})
	}
}

func TestLoginIDKeepsTheBoundaryBetweenFields(t *testing.T) {
	login := func(from, keyID string) Login { l := baseLogin(); l.From, l.KeyID = from, keyID; return l }
	for _, row := range []struct {
		name string
		a, b Login
	}{
		{"text moved between from and key ID", login("a", "bc"), login("ab", "c")},
		{"text that holds the separator of a joined ID", login("a:b", "c"), login("a", "b:c")},
	} {
		t.Run(row.name, func(t *testing.T) {
			if LoginID("s2", row.a) == LoginID("s2", row.b) {
				t.Errorf("%+v and %+v have the same ID", row.a, row.b)
			}
		})
	}
}

func loginsOf(t testing.TB, host string, seq uint64, logins ...Login) []byte {
	return encode(t, LoginReport{Host: host, Logins: bundle.NewList(logins...), Seq: seq, TS: 1_700_000_100})
}

func TestCountLoginsCountsTheMostInAnyOneReport(t *testing.T) {
	a, b := baseLogin(), baseLogin()
	b.Serial++
	idA, idB := LoginID("s2", a), LoginID("s2", b)
	for _, row := range []struct {
		name     string
		payloads func(t *testing.T) [][]byte
		want     map[string]int
	}{
		{"a login twice in 1 report is 2 logins", func(t *testing.T) [][]byte {
			return [][]byte{loginsOf(t, "s2", 1, a, a)}
		}, map[string]int{idA: 2}},
		{"the same login in 2 reports is counted once, as a crash can log it again", func(t *testing.T) [][]byte {
			return [][]byte{loginsOf(t, "s2", 1, a), loginsOf(t, "s2", 2, a, b)}
		}, map[string]int{idA: 1, idB: 1}},
		{"2 reports count the higher of their counts", func(t *testing.T) [][]byte {
			return [][]byte{loginsOf(t, "s2", 1, a), loginsOf(t, "s2", 2, a, a, b), loginsOf(t, "s2", 3, a)}
		}, map[string]int{idA: 2, idB: 1}},
		{"a report resent as the same bytes is 1 report", func(t *testing.T) [][]byte {
			r := loginsOf(t, "s2", 1, a)
			return [][]byte{r, r}
		}, map[string]int{idA: 1}},
	} {
		t.Run(row.name, func(t *testing.T) {
			got, err := CountLogins("s2", row.payloads(t))
			if err != nil {
				t.Fatal(err)
			}
			if !maps.Equal(got, row.want) {
				t.Errorf("got %v, want %v", got, row.want)
			}
		})
	}
}

func TestCountLoginsRefusesAReportOfAnotherHost(t *testing.T) {
	a := baseLogin()
	if _, err := CountLogins("s2", [][]byte{loginsOf(t, "s2", 1, a), loginsOf(t, "s3", 2, a)}); !errors.Is(err, bundle.ErrScope) {
		t.Errorf("got %v, want %v", err, bundle.ErrScope)
	}
}

func TestCountLoginsRefusesTwoDifferentReportsWithOneSeq(t *testing.T) {
	a := baseLogin()
	b := a
	b.Serial++
	_, err := CountLogins("s2", [][]byte{loginsOf(t, "s2", 5, a), loginsOf(t, "s2", 5, b)})
	if !errors.Is(err, ErrSeqReused) {
		t.Errorf("got %v, want %v", err, ErrSeqReused)
	}
}
