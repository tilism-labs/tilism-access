package console

import (
	"bytes"
	"strings"
	"sync"
	"testing"
)

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func TestTheTerminalConfirmsANewConsoleOnlyWithYOrYes(t *testing.T) {
	tests := []struct {
		typed   string
		want    bool
		wantErr error
	}{
		{"y\n", true, nil},
		{" Yes\r\n", true, nil},
		{"n\n", false, nil},
		{"\n", false, nil},
		{"", false, ErrCancelled},
	}
	for _, tt := range tests {
		var out bytes.Buffer
		got, err := NewWords(TypedAnswers(strings.NewReader(tt.typed)), &out).NewConsole(t.Context(), "", site)
		if got != tt.want || err != tt.wantErr { //nolint:errorlint // the sentinel itself
			t.Errorf("%q: NewConsole = %v, %v, want %v, %v", tt.typed, got, err, tt.want, tt.wantErr)
		}
	}
}
