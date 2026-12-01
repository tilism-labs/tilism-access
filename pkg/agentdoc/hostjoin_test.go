package agentdoc

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

func TestReadJoinCodeReadsA12CharacterCodeByTheStepsOfPairingMd(t *testing.T) {
	for _, row := range []struct {
		name, typed string
		ok          bool
	}{
		{"the code as the server shows it", "4F7K-29QD-M3XP", true},
		{"lower case", "4f7k-29qd-m3xp", true},
		{"no hyphens", "4F7K29QDM3XP", true},
		{"a trailing tab", "4F7K-29QD-M3XP\t", true},
		{"1 of its 2 hyphens", "4F7K-29QDM3XP", false},
		{"spaces for the hyphens", "4F7K 29QD M3XP", false},
		{"a letter where the 2nd hyphen goes", "4F7K-29QDXM3XP", false},
		{"a code of 8", "29QD-M3XP", false},
		{"11 characters", "4F7K-29QD-M3X", false},
	} {
		t.Run(row.name, func(t *testing.T) {
			code, err := ReadJoinCode([]byte(row.typed))
			if !row.ok {
				if !errors.Is(err, ErrTypo) {
					t.Fatalf("ReadJoinCode = %+v, %v, want ErrTypo", code, err)
				}
				return
			}
			if err != nil || code.Handle != "4F7K" || code.Secret() != "29QDM3XP" || hex.EncodeToString(code.PRS()) != "126eda0fb6" {
				t.Fatalf("ReadJoinCode = %s %s %x, %v, want 4F7K 29QDM3XP 126eda0fb6", code.Handle, code.Secret(), code.PRS(), err)
			}
		})
	}
}

func TestJoinSecretIsTheCodeThatReadJoinCodeReadsBack(t *testing.T) {
	prs := [5]byte{0x12, 0x6e, 0xda, 0x0f, 0xb6}
	secret := JoinSecret(prs)
	code, err := ReadJoinCode([]byte("4F7K" + secret))
	if secret != "29QDM3XP" || err != nil || !bytes.Equal(code.PRS(), prs[:]) {
		t.Errorf("JoinSecret = %s, which reads back as %x, %v; want 29QDM3XP and %x", secret, code.PRS(), err, prs)
	}
}

func TestAccountCheckIsTheWorkedExampleWhateverTheKeysOrder(t *testing.T) {
	const tenant = "0b9c7a0e-5d41-4c1e-9a3b-2f6d8e1c4a77"
	k1 := parseKey(t, "ecdsa-sha2-nistp384 AAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAAAIbmlzdHAzODQAAABhBIv2Fw8GulN7aoC4EC3wIkL+ijzbltzxZeMf4aqi795Clqe5f2hRYDpd8yCRtBihAjO8PXI2u8gvEdbdFLVul0qd1k67qp0HZNwKZxKbFu6L58AANXMhuYDrLKc9bDV8rA==")
	k2 := parseKey(t, "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOpKbGPinFIKvvVQexMuxfmVR3auvr57kkIe6mkURtIs")
	k3 := parseKey(t, "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIIqHX/8es4RRV3rNWv7kBUVlaN18ieCQhjoFV7x69J8X")
	for _, row := range []struct {
		name      string
		keys      []ssh.PublicKey
		threshold int
		want      string
	}{
		{"the anchor's order", []ssh.PublicKey{k1, k2, k3}, 2, "9K3K-9CYS-05KH-GE7Z"},
		{"the sorted order", []ssh.PublicKey{k3, k2, k1}, 2, "9K3K-9CYS-05KH-GE7Z"},
		{"the threshold 3", []ssh.PublicKey{k1, k2, k3}, 3, "NAG4-6BNK-KXPD-2Y7E"},
		{"keys 2 and 3", []ssh.PublicKey{k2, k3}, 2, "SZHY-EJ56-JHW5-V9DS"},
		{"a key listed twice", []ssh.PublicKey{k1, k1, k2, k3}, 2, "9K3K-9CYS-05KH-GE7Z"},
	} {
		t.Run(row.name, func(t *testing.T) {
			if got, err := AccountCheck(tenant, row.threshold, row.keys); err != nil || got != row.want {
				t.Errorf("AccountCheck = %s, %v, want %s", got, err, row.want)
			}
		})
	}
	for _, row := range []struct {
		name, tenant string
		threshold    int
	}{
		{"the threshold 0", tenant, 0},
		{"an upper-case tenant", strings.ToUpper(tenant), 2},
	} {
		t.Run(row.name, func(t *testing.T) {
			if got, err := AccountCheck(row.tenant, row.threshold, []ssh.PublicKey{k1, k2}); err == nil {
				t.Errorf("AccountCheck = %s, want an error", got)
			}
		})
	}
}

func TestAJoinCodeFormatsAndLogsAsItsHandleAlone(t *testing.T) {
	code, err := ReadJoinCode([]byte("4F7K-29QD-M3XP"))
	if err != nil {
		t.Fatal(err)
	}
	var log bytes.Buffer
	slog.New(slog.NewJSONHandler(&log, nil)).Info("join", "code", code)
	for _, got := range []string{fmt.Sprintf("%v", code), fmt.Sprintf("%+v", code), fmt.Sprintf("%#v", code), log.String()} {
		if !strings.Contains(got, "4F7K") || strings.Contains(got, "29QD") || strings.Contains(got, "18 110") {
			t.Errorf("a join code is written as %s, want its handle and no secret", got)
		}
	}
}

func TestAJoinCodeInsideAnotherValueWritesNoSecret(t *testing.T) {
	code, err := ReadJoinCode([]byte("4F7K-29QD-M3XP"))
	if err != nil {
		t.Fatal(err)
	}
	type holder struct {
		Code JoinCode
		code JoinCode
	}
	h := holder{Code: code, code: code}
	js, err := json.Marshal(h)
	if err != nil {
		t.Fatal(err)
	}
	for _, got := range []string{fmt.Sprintf("%v", h), fmt.Sprintf("%+v", h), fmt.Sprintf("%#v", h), string(js)} {
		if strings.Contains(got, "29QD") || strings.Contains(got, "126eda0fb6") || strings.Contains(got, "18 110") {
			t.Errorf("a value that holds a join code is written as %s, which holds its secret", got)
		}
	}
}

func parseKey(t *testing.T, line string) ssh.PublicKey {
	t.Helper()
	k, _, _, _, err := ssh.ParseAuthorizedKey([]byte(line))
	if err != nil {
		t.Fatal(err)
	}
	return k
}
