package join

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/agentdoc"
)

func signinExample(t *testing.T) SigninView {
	t.Helper()
	key, err := names.KeyLine("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIIqHX/8es4RRV3rNWv7kBUVlaN18ieCQhjoFV7x69J8X")
	if err != nil {
		t.Fatal(err)
	}
	return SigninView{
		Tenant: "0b9c7a0e-5d41-4c1e-9a3b-2f6d8e1c4a77", RequestID: "2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f", Key: key,
		N: bytes.Repeat([]byte{0x44}, 32), E: bytes.Repeat([]byte{0x55}, 32),
		Head: "sha256:ab998269d4c3b58714867444408a0f3ace5b0d0cf57a02b8e729d719eb3c1658",
	}
}

func TestTheConfirmationTakesOnlyTheTypedOrScannedConfirmationOfItsRun(t *testing.T) {
	v := signinExample(t)
	end := time.Unix(1_000_600, 0)
	before := end.Add(-time.Second)
	var refused *agentdoc.PayloadError
	for _, row := range []struct {
		name  string
		scan  bool
		input string
		now   time.Time
		is    func(error) bool
	}{
		{"typed with its hyphen", false, "1fvd-k9qf", before, func(err error) bool { return err == nil }},
		{"scanned", true, "tlmaccess-pair:1:device-signin:2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f::confirm:1FVDK9QF", before, func(err error) bool { return err == nil }},
		{"a typo", false, "1FVD", before, func(err error) bool { return errors.Is(err, agentdoc.ErrTypo) }},
		{"the pairing code typed", false, "Q81P2ZE7", before, func(err error) bool { return errors.Is(err, ErrConfirmDiffers) }},
		{"the run's own code payload", true, "tlmaccess-pair:1:device-signin:2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f::code:Q81P2ZE7", before, func(err error) bool { return errors.As(err, &refused) }},
		{"at the run's end", false, "1FVDK9QF", end, func(err error) bool { return errors.Is(err, ErrSigninEnded) }},
	} {
		t.Run(row.name, func(t *testing.T) {
			c, err := v.ConfirmReader(end)
			if err != nil {
				t.Fatal(err)
			}
			read := c.Match
			if row.scan {
				read = c.MatchScan
			}
			if err := read([]byte(row.input), row.now); !row.is(err) {
				t.Fatalf("%s = %v", row.name, err)
			}
			if s := fmt.Sprintf("%v %+v %#v", c, c, c); bytes.Contains([]byte(s), []byte("1FVD")) {
				t.Fatalf("a ConfirmReader prints its code: %s", s)
			}
		})
	}
}

func TestTheSwapProofIsSentOnlyForThisDevicesOwnCode(t *testing.T) {
	v := signinExample(t)
	secret := "66666666666666666666666666666666"
	proof, err := v.SwapProof([]byte("tlmaccess-pair:1:device-signin:2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f::code:Q81P2ZE7:" + secret))
	if err != nil || hex.EncodeToString(proof[:]) != "cd39290d8afcba8fb9961474c43e4833e8ac072ed730adbe033ad6fb3f90378d" {
		t.Fatalf("SwapProof = %x, %v, want pairing.md's sign-in proof", proof, err)
	}
	if _, err := v.SwapProof([]byte("tlmaccess-pair:1:device-signin:2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f::code:QSNN3M6T:" + secret)); !errors.Is(err, ErrMismatch) {
		t.Fatalf("SwapProof of another code = %v, want %v", err, ErrMismatch)
	}
}

func TestASecondAnswerEndsTheRun(t *testing.T) {
	first, other := bytes.Repeat([]byte{0x55}, 32), bytes.Repeat([]byte{0x56}, 32)
	for _, row := range []struct {
		name          string
		taken, served []byte
		want          []byte
		err           error
	}{
		{"the first answer", nil, first, first, nil},
		{"the same answer again", first, first, first, nil},
		{"another answer", first, other, nil, ErrSecondAnswer},
	} {
		got, err := FirstAnswer(row.taken, row.served)
		if !bytes.Equal(got, row.want) || !errors.Is(err, row.err) {
			t.Fatalf("%s: FirstAnswer = %x, %v, want %x, %v", row.name, got, err, row.want, row.err)
		}
	}
}
