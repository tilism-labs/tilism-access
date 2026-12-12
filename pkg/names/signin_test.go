package names

import (
	"strings"
	"testing"
)

func TestASignInMethodsAttributesHaveOneSpellingEach(t *testing.T) {
	tests := []struct {
		name string
		ok   func(string) bool
		s    string
		want bool
	}{
		{"a credential ID of 16 bytes", ValidCredentialID, "AAECAwQFBgcICQoLDA0ODw", true},
		{"a credential ID whose last character has unused bits set", ValidCredentialID, "AAECAwQFBgcICQoLDA0ODx", false},
		{"a padded credential ID", ValidCredentialID, "AAECAwQFBgcICQoLDA0ODw==", false},
		{"an empty credential ID", ValidCredentialID, "", false},
		{"a credential ID over 1,364 characters", ValidCredentialID, strings.Repeat("A", 1366), false},
		{"a Google subject of 255 bytes", googleSubject, strings.Repeat("1", maxSubject), true},
		{"a Google subject of 256 bytes", googleSubject, strings.Repeat("1", maxSubject+1), false},
		{"a Google subject with a quote", googleSubject, `110"169`, false},
		{"a Google subject with a backslash", googleSubject, `110\169`, false},
		{"an empty Google subject", googleSubject, "", false},
	}
	for _, tt := range tests {
		if got := tt.ok(tt.s); got != tt.want {
			t.Errorf("%s: %v, want %v", tt.name, got, tt.want)
		}
	}
}

func googleSubject(s string) bool { return ValidSubject(MethodGoogle, s) }
