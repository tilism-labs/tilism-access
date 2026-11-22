package sshsig

import (
	"bytes"
	"errors"
	"testing"
)

var fuzzKeyLines = []string{
	"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDC9hvfq3HVbjbV430bvMNMuCPbpgqyP+mrQRgpD9DJN",
	"ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBBDmsl8dP3iw282VGQGFHbBZJv/fBps5VJSySWHB6+bOva8Q5TI2ex7FaEa/e061FDFTGkZUCHKfiB3fs/3JKE0=",
	"sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAINVMhhkkEps3XSngvxXp1MeiX1E90L7hyJ3lqEBa8/w2AAAABHNzaDo=",
	"sk-ecdsa-sha2-nistp256@openssh.com AAAAInNrLWVjZHNhLXNoYTItbmlzdHAyNTZAb3BlbnNzaC5jb20AAAAIbmlzdHAyNTYAAABBBOFp8zbfXFhvrJbAyLYwPIfT4BqarajHdNMcRAt0S7EiGCulE+Mg10m+D8clxAV3AMhALAs5P33O0vr2iiqkWNkAAAAEc3NoOg==",
	"ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQC+YD1PVlAxwdR7aVl22bAaGRd4GdBLRmNtS5wXsagu+CQ+Fba+nZvRQ69STtegFVcQGYTMQ2+I2MBiNhYdqcUaLS5pKdxL5LGPoZQmihdwWg4ZCNM11sDQk0aFAGDce7yurWsedHpdSiIzOsexuFngXv/ci31OBUCuMeWFL6wFBFIDwYulI07lWpFG0KPI6miwb63YoyqnepX/z8yGiJ8DESKRFHZIxNqgrNZPsbrVQ7PP2I/HO7y6xQh3yOvS+oxZdb8xfbFCalMzdPknfHmeW33XrhvEhlpkggxGxLfrbWGla6UWy+xSs2xa6/rbtxSA2r8tnoJm6bUniRVC7LPf",
}

var refusals = []error{ErrArmor, ErrFormat, ErrNamespace, ErrHashAlgorithm, ErrSignatureAlgorithm, ErrUntrustedKey, ErrBadSignature, ErrUserPresence}

func isRefusal(err error) bool {
	for _, r := range refusals {
		if errors.Is(err, r) {
			return true
		}
	}
	return false
}

// FuzzVerify requires that no input panics, that every refusal wraps a sentinel, and that an accepted signature is
// accepted in the encoding of its own parsed fields.
func FuzzVerify(f *testing.F) {
	keys, err := ParseKeys(fuzzKeyLines)
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, namespace string, msg, armored []byte) {
		pk, err := Verify(keys, namespace, msg, armored)
		if err != nil {
			if !isRefusal(err) {
				t.Fatalf("a refusal that wraps no sentinel: %v", err)
			}
			return
		}
		if namespace == "" || pk == nil {
			t.Fatalf("accepted with namespace %q and key %v", namespace, pk)
		}
		// The accepted blob must be the one encoding of its fields. Re-encoding what was parsed and getting other bytes
		// would mean the parser took a form that the encoder never writes.
		raw, err := dearmor(armored)
		if err != nil {
			t.Fatalf("accepted a block that does not dearmor: %v", err)
		}
		p, err := parseBlob(raw)
		if err != nil {
			t.Fatalf("accepted a blob that does not parse: %v", err)
		}
		if !bytes.Equal(p.marshal(), raw) {
			t.Fatal("an accepted signature is not the encoding of its own fields")
		}
	})
}

// FuzzDearmor drives the armor reader alone, which takes text from outside. A block it accepts must come back
// byte for byte from the decoded blob, and a refusal must be ErrArmor.
func FuzzDearmor(f *testing.F) {
	f.Fuzz(func(t *testing.T, armored []byte) {
		raw, err := dearmor(armored)
		if err != nil {
			if !errors.Is(err, ErrArmor) {
				t.Fatalf("a refusal that wraps no ErrArmor: %v", err)
			}
			return
		}
		again, err := dearmor(armor(raw))
		if err != nil || !bytes.Equal(again, raw) {
			t.Fatalf("armor then dearmor changed the blob: %v", err)
		}
	})
}

// FuzzPreimageNamespace drives the preimage reader that signing gates use. A preimage it accepts has no shorter or
// longer form that it also accepts.
func FuzzPreimageNamespace(f *testing.F) {
	f.Fuzz(func(t *testing.T, data []byte) {
		ns, ok := PreimageNamespace(data)
		if !ok {
			return
		}
		if ns == "" {
			t.Fatal("accepted an empty namespace")
		}
		if _, ok := PreimageNamespace(data[:len(data)-1]); ok {
			t.Fatal("accepted a preimage and the same preimage cut by 1 byte")
		}
		if _, ok := PreimageNamespace(append(bytes.Clone(data), 0)); ok {
			t.Fatal("accepted a preimage and the same preimage plus 1 byte")
		}
	})
}
