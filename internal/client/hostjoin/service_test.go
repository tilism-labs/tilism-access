package hostjoin

import (
	"context"
	"errors"
	"strings"
	"testing"

	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
	"github.com/tilism-labs/tilism-access/pkg/svc"
)

func TestEachCallOfAServiceSignsWithTheTokenKindOfItsProcedure(t *testing.T) {
	service, err := svc.New("https://coordinator.example.com", coordinatorPin, "", "")
	if err != nil {
		t.Fatal(err)
	}
	errSigned := errors.New("signed")
	var asked []string
	signer := func(kind string) func(aud, proc string, body []byte) (string, error) {
		return func(_, proc string, _ []byte) (string, error) {
			asked = append(asked, kind+" "+proc[strings.LastIndex(proc, "/")+1:])
			return "", errSigned
		}
	}
	s := Service{S: service, Tenant: "33583464-253b-431c-838f-320048caeb19", Read: signer("read"), Call: signer("call")}
	ctx := context.Background()
	calls := []struct {
		want string
		call func() error
	}{
		{"call ClaimHostJoin", func() error { _, err := s.Claim(ctx, "ABCD"); return err }},
		{"call AnswerHostJoin", func() error { _, err := s.Answer(ctx, &ownerv1.AnswerHostJoinRequest{}); return err }},
		{"read WaitHostJoin", func() error { _, err := s.Wait(ctx, []byte("sid"), nil); return err }},
		{"call CancelHostJoin", func() error { _, err := s.Cancel(ctx, []byte("sid")); return err }},
	}
	for _, c := range calls {
		asked = nil
		if err := c.call(); err == nil {
			t.Errorf("%s returned no error, though its signer refused", c.want)
		}
		if len(asked) != 1 || asked[0] != c.want {
			t.Errorf("the signers were asked %q, want [%s]", asked, c.want)
		}
	}
}
