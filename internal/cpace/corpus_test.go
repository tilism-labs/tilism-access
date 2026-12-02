package cpace

import (
	"bytes"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/tilism-labs/tilism-access/testvectors"
)

const hostJoinRunRole = "run"

var hostJoinSides = map[string]func(t *testing.T, value func(name string) []byte) error{
	"server": serverVerdict,
	"device": deviceVerdict,
}

var hostJoinOtherRunners = []string{"reader", "check"}

var hostJoinRefusals = map[string]error{"Point": ErrPoint, "Confirm": ErrConfirm}

func serverVerdict(t *testing.T, value func(string) []byte) error {
	t.Helper()
	i, _, err := start(Bound{PRS: value("PRS"), SID: value("sid"), AD: value("ADa")}, bytes.NewReader(value("ya")))
	if err != nil {
		t.Fatal(err)
	}
	_, err = i.Finish(value("Yb"), value("ADb"), value("Tb"))
	return err
}

func deviceVerdict(t *testing.T, value func(string) []byte) error {
	t.Helper()
	r, _, _, err := respond(Bound{PRS: value("PRS"), SID: value("sid"), AD: value("ADb")}, value("Ya"), value("ADa"), bytes.NewReader(value("yb")))
	if err != nil {
		return err
	}
	return r.Confirm(value("Ta"))
}

func TestEveryHostjoinCaseGetsItsVerdictFromTheSideItNames(t *testing.T) {
	cases, err := testvectors.Load("hostjoin")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(cases, func(c testvectors.Case) bool { return strings.HasPrefix(c.ID, hostJoinRunRole+"-") }) {
		t.Fatal("the hostjoin family has no full run, so the run's own checks would not run")
	}
	for _, c := range cases {
		if first, _, _ := strings.Cut(c.ID, "-"); slices.Contains(hostJoinOtherRunners, first) {
			continue
		}
		t.Run(c.ID, func(t *testing.T) {
			runs := decodeCases(t, hostJoinRunRole, c.File(hostJoinRunRole))
			if len(runs) != 1 {
				t.Fatalf("the run file holds %d cases, want 1", len(runs))
			}
			run := runs[0]
			side, _, _ := strings.Cut(c.ID, "-")
			if side == hostJoinRunRole {
				if c.Want != testvectors.Accept || c.Files.Len() != 1 {
					t.Fatalf("the full run is an accept that changes nothing, and this wants %s with %d files", c.Want, c.Files.Len())
				}
				checkFullRun(t, run)
				return
			}
			verdict, want := hostJoinSides[side], hostJoinRefusals[c.Reason]
			if verdict == nil || want == nil || c.Want != testvectors.Refuse {
				t.Fatalf("a case of a side is a refusal of the server or the device, Point or Confirm, and this is %s %s %q", side, c.Want, c.Reason)
			}
			read := map[string]bool{}
			value := func(name string) []byte {
				read[name] = true
				if b := c.File(name); b != nil {
					return b
				}
				return run.value(t, name)
			}
			if err := verdict(t, value); !errors.Is(err, want) {
				t.Errorf("the %s gives %v, want %v", side, err, want)
			}
			// A changed value that the side never reads would leave the case the full run.
			for f := range c.Files.All() {
				if f.Name != hostJoinRunRole && !read[f.Name] {
					t.Errorf("the case changes %s, which the %s does not read before its verdict", f.Name, side)
				}
			}
		})
	}
}

func checkFullRun(t *testing.T, c vectorCase) {
	t.Helper()
	if got := c.in(t, "CI"); !bytes.Equal(ci, got) {
		t.Fatalf("the package's CI is %x, want the profile's %x", ci, got)
	}
	prs, sid, adA, adB := c.in(t, "PRS"), c.in(t, "sid"), c.in(t, "ADa"), c.in(t, "ADb")
	server, device := Bound{PRS: prs, SID: sid, AD: adA}, Bound{PRS: prs, SID: sid, AD: adB}
	i, ya, err := start(server, bytes.NewReader(c.in(t, "ya")))
	if err != nil {
		t.Fatal(err)
	}
	r, yb, tb, err := respond(device, ya, adA, bytes.NewReader(c.in(t, "yb")))
	if err != nil {
		t.Fatal(err)
	}
	ta, err := i.Finish(yb, adB, tb)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Confirm(ta); err != nil {
		t.Fatal(err)
	}

	g, err := calculateGenerator(prs, ci, sid)
	if err != nil {
		t.Fatal(err)
	}
	k := scalarMultVfy(scalarOf(t, c.in(t, "ya")), yb)
	if kb := scalarMultVfy(scalarOf(t, c.in(t, "yb")), ya); !bytes.Equal(k, kb) {
		t.Fatalf("the server's K %x is not the device's %x", k, kb)
	}
	sessionKey := isk(sid, k, transcriptIR(ya, adA, yb, adB))
	checkOutputs(t, c, map[string][]byte{
		"g": g.Bytes(), "Ya": ya, "Yb": yb, "K": k, "ISK": sessionKey, "mac_key": macKey(sid, sessionKey),
		"Ta": ta, "Tb": tb,
	})
}

func (c vectorCase) value(t *testing.T, name string) []byte {
	t.Helper()
	if _, ok := c.Inputs[name]; ok {
		return c.in(t, name)
	}
	return field(t, c.Outputs, name)
}
