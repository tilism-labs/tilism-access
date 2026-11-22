package canon

import "testing"

func TestNewListCopiesItsItems(t *testing.T) {
	items := []string{"a", "b"}
	l := NewList(items...)
	items[0] = "changed"
	if got := l.At(0); got != "a" {
		t.Errorf("At(0) = %q after the caller wrote to its slice, want \"a\"", got)
	}
}
