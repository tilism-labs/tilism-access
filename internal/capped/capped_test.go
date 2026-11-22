package capped

import (
	"bytes"
	"testing"
)

func TestWriterKeepsTheFirstBytesAndSaysWhenItDroppedAny(t *testing.T) {
	for _, c := range []struct {
		name      string
		writes    []string
		want      string
		truncated bool
	}{
		{"nothing written", nil, "", false},
		{"exactly the cap", []string{"abc", "de"}, "abcde", false},
		{"one byte past it", []string{"abc", "def"}, "abcde", true},
		{"a write far past it", []string{"abcdefghij"}, "abcde", true},
		{"a write after it is full", []string{"abcde", "f"}, "abcde", true},
	} {
		w := New(5)
		for _, s := range c.writes {
			if n, err := w.Write([]byte(s)); n != len(s) || err != nil {
				t.Fatalf("%s: Write(%q) = %d, %v", c.name, s, n, err)
			}
		}
		if !bytes.Equal(w.Bytes(), []byte(c.want)) || w.Truncated() != c.truncated {
			t.Errorf("%s: kept %q, truncated %v; want %q, %v", c.name, w.Bytes(), w.Truncated(), c.want, c.truncated)
		}
	}
}

func TestTailKeepsTheLastBytesAndSaysWhenItDroppedAny(t *testing.T) {
	for _, c := range []struct {
		name      string
		writes    []string
		want      string
		truncated bool
	}{
		{"nothing written", nil, "", false},
		{"exactly the cap", []string{"abc", "de"}, "abcde", false},
		{"one byte past it", []string{"abc", "def"}, "bcdef", true},
		{"a write far past it", []string{"abcdefghij"}, "fghij", true},
		{"a write after it is full", []string{"abcde", "f", "gh"}, "defgh", true},
		{"small writes past twice the cap", []string{"ab", "cd", "ef", "gh", "ij", "kl"}, "hijkl", true},
	} {
		w := NewTail(5)
		for _, s := range c.writes {
			if n, err := w.Write([]byte(s)); n != len(s) || err != nil {
				t.Fatalf("%s: Write(%q) = %d, %v", c.name, s, n, err)
			}
		}
		if !bytes.Equal(w.Bytes(), []byte(c.want)) || w.Truncated() != c.truncated {
			t.Errorf("%s: kept %q, truncated %v; want %q, %v", c.name, w.Bytes(), w.Truncated(), c.want, c.truncated)
		}
	}
}

func TestTailTextReplacesACharacterTheCutBeganInside(t *testing.T) {
	w := NewTail(3)
	_, _ = w.Write([]byte("éé"))
	if got, want := w.String(), "�é"; got != want {
		t.Errorf("String = %q, want %q", got, want)
	}
}

func TestTailIsSafeToReadWhileItIsWritten(t *testing.T) {
	w := NewTail(16)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for range 1000 {
			_, _ = w.Write([]byte("0123456789"))
		}
	}()
	for {
		_ = w.Bytes()
		_ = w.String()
		_ = w.Truncated()
		select {
		case <-done:
			return
		default:
		}
	}
}
