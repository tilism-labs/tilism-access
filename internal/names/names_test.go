package names

import (
	"strings"
	"testing"
)

func TestNameGrammarsRefuseWhatSshdOrSudoReadAsSyntax(t *testing.T) {
	for _, row := range []struct {
		name string
		fn   func(string) bool
		in   string
		ok   bool
	}{
		{"a host name of labels", ValidHost, "s2.example.com", true},
		{"a host name with an empty label", ValidHost, "a..b", false},
		{"a host name that starts with a hyphen", ValidHost, "-o", false},
		{"a label that ends with a hyphen", ValidHost, "a-.b", false},
		{"a host name with a slash", ValidHost, "a/b", false},
		{"a host name of 3 labels and 66 bytes", ValidHost, strings.Repeat("a", 31) + "." + strings.Repeat("a", 31) + ".aa", false},
		{"a host name of 64 bytes in 3 labels", ValidHost, strings.Repeat("a", 31) + "." + strings.Repeat("a", 29) + ".aa", true},
		{"a label of 64 bytes", ValidHost, strings.Repeat("a", 64), false},
		{"a host name whose last label is all digits", ValidHost, "10.0.0.01", false},
		{"a host name of digits only", ValidHost, "167772161", false},
		{"a host name whose last label starts with 0X", ValidHost, "0X0A000001", false},
		{"a host name whose last label is digits and then a letter", ValidHost, "web.1a", true},
		{"a host name whose first label starts with 0x", ValidHost, "0xa.example", true},
		{"a lower-case host name", ValidLowerHost, "s2.example.com", true},
		{"a host name with an upper-case letter", ValidLowerHost, "S2", false},

		{"a lower-case UUID tenant ID", ValidTenant, "0b1f4c9e-7a3d-4e52-9c86-3d2a1f0e5b74", true},
		{"a tenant ID with an upper-case digit", ValidTenant, "0B1f4c9e-7a3d-4e52-9c86-3d2a1f0e5b74", false},
		{"a tenant ID that is a host name", ValidTenant, "a1.example.test", false},
		{"a tenant ID with a hyphen at byte 9", ValidTenant, "0b1f4c9e7-a3d-4e52-9c86-3d2a1f0e5b74", false},
		{"a tenant ID of 35 bytes", ValidTenant, "0b1f4c9e-7a3d-4e52-9c86-3d2a1f0e5b7", false},
		{"a tenant ID that is empty", ValidTenant, "", false},

		{"an account name", ValidAccount, "_deploy-1", true},
		{"an account name that starts with a digit", ValidAccount, "1a", false},
		{"an account name with a dot", ValidAccount, "a.b", false},
		{"an account name of 33 bytes", ValidAccount, strings.Repeat("a", 33), false},
		{"an account name that is empty", ValidAccount, "", false},

		{"a local part with a plus", ValidLocal, "a+b", true},
		{"a local part that starts with an underscore", ValidLocal, "_a", true},
		{"a local part that starts with a digit", ValidLocal, "1a", false},
		{"a local part of 42 bytes", ValidLocal, strings.Repeat("a", 42), false},
		{"a local part with an at sign", ValidLocal, "a@b", false},

		{"a principal", ValidPrincipal, "deploy@web1", true},
		{"a principal with no host", ValidPrincipal, "deploy", false},
		{"a principal of a reserved account", ValidPrincipal, "toor@web1", false},
		{"a principal whose host has an upper-case letter", ValidPrincipal, "deploy@Web1", false},

		{"the tenant scope", ValidScope, "tenant", true},
		{"a server scope", ValidScope, "server:web1", true},
		{"a server scope with a bad host name", ValidScope, "server:-o", false},
		{"a server scope with no name", ValidScope, "server:", false},
		{"a server scope whose name has an upper-case letter", ValidScope, "server:Web1", false},
		{"a host name with no prefix", ValidScope, "web1", false},

		{"an address list", ValidLineFrom, "192.0.2.0/24,2001:db8::/32", true},
		{"an address list with a space", ValidLineFrom, "192.0.2.1 ", false},
		{"an address list that is empty", ValidLineFrom, "", false},
		{"an address list over 200 bytes", ValidLineFrom, strings.Repeat("1", 201), false},

		{"a certificate ID", ValidCertID, "agent-m:req.1@s2", true},
		{"a certificate ID of 128 bytes", ValidCertID, strings.Repeat("a", 128), true},
		{"a certificate ID that is empty", ValidCertID, "", false},
		{"a certificate ID of 129 bytes", ValidCertID, strings.Repeat("a", 129), false},
		{"a certificate ID with a control character", ValidCertID, "a\nb", false},
		{"a certificate ID with a non-ASCII character", ValidCertID, "é", false},
		{"a certificate ID with a hash, where ssh-keygen -k ends the line", ValidCertID, "a#1", false},

		{"a previous hash", ValidPreviousHash, "sha256:" + strings.Repeat("a1", 32), true},
		{"a previous hash in upper case", ValidPreviousHash, "sha256:" + strings.Repeat("A1", 32), false},
		{"a previous hash of 63 digits", ValidPreviousHash, "sha256:" + strings.Repeat("a", 63), false},
		{"a previous hash of 65 digits", ValidPreviousHash, "sha256:" + strings.Repeat("a", 65), false},
		{"a previous hash of another algorithm", ValidPreviousHash, "sha512:" + strings.Repeat("a", 64), false},

		{"a 16-byte ID", ValidHex16, strings.Repeat("0f", 16), true},
		{"a 16-byte ID in upper case", ValidHex16, strings.Repeat("0F", 16), false},
		{"a 16-byte ID of 31 digits", ValidHex16, strings.Repeat("a", 31), false},

		{"a decimal of 2^64-1", ValidDecimal, "18446744073709551615", true},
		{"a decimal that is 0", ValidDecimal, "0", true},
		{"a decimal that is empty", ValidDecimal, "", false},
		{"a decimal with a leading zero", ValidDecimal, "01", false},
		{"a decimal with a sign", ValidDecimal, "+1", false},
		{"a decimal of 2^64", ValidDecimal, "18446744073709551616", false},
		{"a decimal longer than 2^64-1", ValidDecimal, strings.Repeat("1", 21), false},

		{"a CI token", ValidCIToken, "ghs_Ab0-9_x.Y", true},
		{"a CI token of 256 bytes", ValidCIToken, strings.Repeat("a", MaxCIToken), true},
		{"a CI token that is empty", ValidCIToken, "", false},
		{"a CI token of 257 bytes", ValidCIToken, strings.Repeat("a", MaxCIToken+1), false},
		{"a CI token with a character outside the set", ValidCIToken, "ab/cd", false},
	} {
		t.Run(row.name, func(t *testing.T) {
			if got := row.fn(row.in); got != row.ok {
				t.Errorf("%q: got %v, want %v", row.in, got, row.ok)
			}
		})
	}
}

func TestValidFingerprintRefusesAnOversizeStringBeforeItDecodes(t *testing.T) {
	oversize := "SHA256:" + strings.Repeat("A", 1<<20)
	if !ValidFingerprint("SHA256:" + strings.Repeat("A", 43)) {
		t.Fatal("the fingerprint of 32 zero bytes is refused")
	}
	var got bool
	if allocs := testing.AllocsPerRun(10, func() { got = ValidFingerprint(oversize) }); allocs != 0 || got {
		t.Errorf("an oversize fingerprint gave %v with %v allocations, want false with none", got, allocs)
	}
}
