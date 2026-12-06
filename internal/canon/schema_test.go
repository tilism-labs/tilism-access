package canon

import (
	"reflect"
	"sync"
	"testing"
)

func TestCompileGivesEveryCallerOfATypeTheSameSchema(t *testing.T) {
	type fresh struct {
		A string     `bundle:"a"`
		B *tstLimits `bundle:"b,omitempty"`
	}
	typ := reflect.TypeFor[fresh]()
	got := make([]*node, 8)
	var wg sync.WaitGroup
	for i := range got {
		wg.Go(func() { got[i] = compile(typ) })
	}
	wg.Wait()
	later := compile(typ)
	for i, n := range got {
		if n != later {
			t.Fatalf("caller %d got schema %p, and a later call got %p", i, n, later)
		}
	}
}
