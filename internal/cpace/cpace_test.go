package cpace

import (
	"bytes"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"slices"
	"testing"

	"github.com/gtank/ristretto255"
)

type vectorCase struct {
	Function string            `json:"function"`
	ID       string            `json:"id"`
	Inputs   map[string]string `json:"inputs"`
	Outputs  map[string]string `json:"outputs"`
}

func loadCases(t *testing.T, file string) []vectorCase {
	t.Helper()
	raw, err := fs.ReadFile(os.DirFS("../../testvectors/hostjoin"), file)
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Cases []vectorCase `json:"cases"`
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatalf("%s: %v", file, err)
	}
	if len(f.Cases) == 0 {
		t.Fatalf("%s has no cases", file)
	}
	return f.Cases
}

func (c vectorCase) in(t *testing.T, name string) []byte { t.Helper(); return field(t, c.Inputs, name) }

func field(t *testing.T, fields map[string]string, name string) []byte {
	t.Helper()
	s, ok := fields[name]
	if !ok {
		t.Fatalf("the case has no %q", name)
	}
	return unhex(t, s)
}

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func checkOutputs(t *testing.T, c vectorCase, got map[string][]byte) {
	t.Helper()
	for name := range c.Outputs {
		g, ok := got[name]
		if !ok {
			t.Fatalf("output %q is not checked", name)
		}
		if want := field(t, c.Outputs, name); !bytes.Equal(g, want) {
			t.Errorf("%s = %x, want %x", name, g, want)
		}
	}
}

func scalarOf(t *testing.T, b []byte) *ristretto255.Scalar {
	t.Helper()
	y, err := sampleScalar(bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(y.Bytes(), b) {
		t.Fatalf("sampleScalar changed %x to %x", b, y.Bytes())
	}
	return y
}

func elementOf(t *testing.T, b []byte) *ristretto255.Element {
	t.Helper()
	e, err := ristretto255.NewIdentityElement().SetCanonicalBytes(b)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

// transcriptOC is the draft's transcript_oc, of the parallel setting, which the profile does not use. It is here so
// that every case of the draft's file runs.
func transcriptOC(ya, adA, yb, adB []byte) []byte {
	a, b := lvCat(ya, adA), lvCat(yb, adB)
	if bytes.Compare(a, b) < 0 {
		a, b = b, a
	}
	return slices.Concat([]byte("oc"), a, b)
}

func TestSuiteFunctionsMatchTheDraftsCases(t *testing.T) {
	transcripts := map[string]func(ya, adA, yb, adB []byte) []byte{"ir": transcriptIR, "oc": transcriptOC}
	for _, c := range loadCases(t, "cpace-draft21-ristretto255.json") {
		t.Run(c.ID, func(t *testing.T) {
			got := map[string][]byte{}
			transcript := func(kind string) []byte {
				return transcripts[kind](c.in(t, "Ya"), c.in(t, "ADa"), c.in(t, "Yb"), c.in(t, "ADb"))
			}
			switch c.Function {
			case "prepend_len":
				got["result"] = lvCat(c.in(t, "data"))
			case "lv_cat":
				got["result"] = lvCat(c.in(t, "a0"), c.in(t, "a1"), c.in(t, "a2"), c.in(t, "a3"))
			case "transcript_ir", "transcript_oc":
				got["result"] = transcript(c.Function[len("transcript_"):])
			case "calculate_generator":
				if d := string(c.in(t, "DSI")); d != dsi {
					t.Fatalf("the case's DSI is %q, want %q", d, dsi)
				}
				// The draft's cases have a CI of their own, not the profile's.
				prs, caseCI, sid := c.in(t, "PRS"), c.in(t, "CI"), c.in(t, "sid")
				g, err := calculateGenerator(prs, caseCI, sid)
				if err != nil {
					t.Fatal(err)
				}
				gs := generatorString(prs, caseCI, sid)
				h := sha512.Sum512(gs)
				got["generator_string"], got["hash"], got["g"] = gs, h[:], g.Bytes()
			case "message_a":
				got["Ya"] = scalarMult(scalarOf(t, c.in(t, "ya")), elementOf(t, c.in(t, "g")))
			case "message_b":
				got["Yb"] = scalarMult(scalarOf(t, c.in(t, "yb")), elementOf(t, c.in(t, "g")))
			case "scalar_mult_vfy":
				if _, ok := c.Inputs["X"]; ok {
					s, x := scalarOf(t, c.in(t, "s")), c.in(t, "X")
					got["scalar_mult_vfy"] = scalarMultVfy(s, x)
					if _, ok := c.Outputs["scalar_mult"]; ok {
						got["scalar_mult"] = scalarMult(s, elementOf(t, x))
					}
					break
				}
				ka := scalarMultVfy(scalarOf(t, c.in(t, "ya")), c.in(t, "Yb"))
				kb := scalarMultVfy(scalarOf(t, c.in(t, "yb")), c.in(t, "Ya"))
				if !bytes.Equal(ka, kb) {
					t.Fatalf("A's K %x is not B's %x", ka, kb)
				}
				got["K"] = ka
			case "isk_ir", "isk_oc":
				if d := string(c.in(t, "DSI_ISK")); d != dsi+"_ISK" {
					t.Fatalf("the case's DSI_ISK is %q, want %q", d, dsi+"_ISK")
				}
				sid, k, tr := c.in(t, "sid"), c.in(t, "K"), transcript(c.Function[len("isk_"):])
				got["transcript"] = tr
				got["preimage"] = slices.Concat(lvCat(c.in(t, "DSI_ISK"), sid, k), tr)
				got["ISK"] = isk(sid, k, tr)
			case "sid_output_ir", "sid_output_oc":
				h := sha512.Sum512(slices.Concat([]byte("CPaceSidOutput"), transcript(c.Function[len("sid_output_"):])))
				got["sid_output"] = h[:]
			default:
				t.Fatalf("no check for the draft's function %q", c.Function)
			}
			checkOutputs(t, c, got)
		})
	}
}

func TestFullRunMatchesTheProfilesVector(t *testing.T) {
	for _, c := range loadCases(t, "profile-full-run.json") {
		t.Run(c.ID, func(t *testing.T) {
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
		})
	}
}

func honestBounds() (server, device Bound) {
	server = Bound{
		PRS: []byte{0x12, 0x6e, 0xda, 0x0f, 0xb6},
		SID: bytes.Repeat([]byte{0x5a}, 16),
		AD:  []byte(`{"offer":1}`),
	}
	device = server
	device.AD = []byte(`{"answer":1}`)
	return server, device
}

func mustStart(t *testing.T, b Bound) (*Initiator, []byte) {
	t.Helper()
	i, ya, err := Start(b)
	if err != nil {
		t.Fatal(err)
	}
	return i, ya
}

func mustRespond(t *testing.T, b Bound, ya, adA []byte) (*Responder, []byte, []byte) {
	t.Helper()
	r, yb, tb, err := Respond(b, ya, adA)
	if err != nil {
		t.Fatal(err)
	}
	return r, yb, tb
}

func flipped(b []byte) []byte {
	c := bytes.Clone(b)
	c[0] ^= 1
	return c
}

func TestRunRefuses(t *testing.T) {
	tests := []struct {
		name string
		want error
		run  func(t *testing.T) error
	}{
		{"a short Ya", ErrPoint, func(t *testing.T) error {
			server, device := honestBounds()
			_, ya := mustStart(t, server)
			_, _, _, err := Respond(device, ya[:31], server.AD)
			return err
		}},
		{"an undecodable Yb", ErrPoint, func(t *testing.T) error {
			server, device := honestBounds()
			i, ya := mustStart(t, server)
			_, _, tb := mustRespond(t, device, ya, server.AD)
			_, err := i.Finish(unhex(t, "2b3c6b8c4f3800e7aef6864025b4ed79bd599117e427c41bd47d93d654b4a51c"), device.AD, tb)
			return err
		}},
		{"Ya reflected as Yb", ErrPoint, func(t *testing.T) error {
			server, _ := honestBounds()
			i, ya := mustStart(t, server)
			_, err := i.Finish(ya, server.AD, make([]byte, sha512.Size))
			return err
		}},
		{"the identity as Ya", ErrPoint, func(t *testing.T) error {
			server, device := honestBounds()
			_, _, _, err := Respond(device, ristretto255.NewIdentityElement().Bytes(), server.AD)
			return err
		}},
		{"a flipped bit in Tb", ErrConfirm, func(t *testing.T) error {
			server, device := honestBounds()
			i, ya := mustStart(t, server)
			_, yb, tb := mustRespond(t, device, ya, server.AD)
			_, err := i.Finish(yb, device.AD, flipped(tb))
			return err
		}},
		{"a flipped bit in Ta", ErrConfirm, func(t *testing.T) error {
			server, device := honestBounds()
			i, ya := mustStart(t, server)
			r, yb, tb := mustRespond(t, device, ya, server.AD)
			ta, err := i.Finish(yb, device.AD, tb)
			if err != nil {
				t.Fatal(err)
			}
			return r.Confirm(flipped(ta))
		}},
		{"a swapped ADa", ErrConfirm, func(t *testing.T) error {
			server, device := honestBounds()
			i, ya := mustStart(t, server)
			_, yb, tb := mustRespond(t, device, ya, []byte(`{"offer":2}`))
			_, err := i.Finish(yb, device.AD, tb)
			return err
		}},
		{"a swapped ADb", ErrConfirm, func(t *testing.T) error {
			server, device := honestBounds()
			i, ya := mustStart(t, server)
			_, yb, tb := mustRespond(t, device, ya, server.AD)
			_, err := i.Finish(yb, []byte(`{"answer":2}`), tb)
			return err
		}},
		{"a wrong PRS", ErrConfirm, func(t *testing.T) error {
			server, device := honestBounds()
			device.PRS = []byte{0x12, 0x6e, 0xda, 0x0f, 0xb7}
			i, ya := mustStart(t, server)
			_, yb, tb := mustRespond(t, device, ya, server.AD)
			_, err := i.Finish(yb, device.AD, tb)
			return err
		}},
		{"a wrong sid", ErrConfirm, func(t *testing.T) error {
			server, device := honestBounds()
			device.SID = bytes.Repeat([]byte{0x5b}, 16)
			i, ya := mustStart(t, server)
			_, yb, tb := mustRespond(t, device, ya, server.AD)
			_, err := i.Finish(yb, device.AD, tb)
			return err
		}},
		{"a role swap with 2 initiators", ErrConfirm, func(t *testing.T) error {
			server, _ := honestBounds()
			other := server
			other.AD = []byte(`{"offer":2}`)
			i, ya := mustStart(t, server)
			i2, ya2 := mustStart(t, other)
			mk2, err := i2.macKeyWith(ya, server.AD)
			if err != nil {
				t.Fatal(err)
			}
			_, err = i.Finish(ya2, other.AD, tag(mk2, ya2, other.AD))
			return err
		}},
		{"a Ta for a Responder that Respond did not make", ErrConfirm, func(*testing.T) error {
			return new(Responder).Confirm(tag(nil, nil, nil))
		}},
		{"an expected Ta from a Responder that Respond did not make", ErrConfirm, func(*testing.T) error {
			if ta := new(Responder).ExpectedTa(); ta != nil {
				return fmt.Errorf("the expected Ta is %d bytes", len(ta))
			}
			return ErrConfirm
		}},
		{"a PRS of 4 bytes", errBound, func(*testing.T) error {
			server, _ := honestBounds()
			server.PRS = server.PRS[:4]
			_, _, err := Start(server)
			return err
		}},
		{"a sid of 1 byte from the coordinator", errBound, func(t *testing.T) error {
			server, device := honestBounds()
			_, ya := mustStart(t, server)
			device.SID = device.SID[:1]
			_, _, _, err := Respond(device, ya, server.AD)
			return err
		}},
		{"an empty AD", errBound, func(*testing.T) error {
			server, _ := honestBounds()
			server.AD = nil
			_, _, err := Start(server)
			return err
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.run(t); !errors.Is(err, tc.want) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
		})
	}
}

func TestSideRefusesASecondPeerMessageAfterAFailedOne(t *testing.T) {
	tests := []struct {
		name string
		run  func(t *testing.T) (first, second error)
	}{
		{"Finish", func(t *testing.T) (error, error) {
			server, device := honestBounds()
			i, ya := mustStart(t, server)
			_, yb, tb := mustRespond(t, device, ya, server.AD)
			_, first := i.Finish(yb, device.AD, flipped(tb))
			_, second := i.Finish(yb, device.AD, tb)
			return first, second
		}},
		{"Confirm", func(t *testing.T) (error, error) {
			server, device := honestBounds()
			i, ya := mustStart(t, server)
			r, yb, tb := mustRespond(t, device, ya, server.AD)
			ta, err := i.Finish(yb, device.AD, tb)
			if err != nil {
				t.Fatal(err)
			}
			return r.Confirm(flipped(ta)), r.Confirm(ta)
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			first, second := tc.run(t)
			if !errors.Is(first, ErrConfirm) {
				t.Fatalf("the first gave %v, want %v", first, ErrConfirm)
			}
			if !errors.Is(second, ErrUsed) {
				t.Fatalf("the second gave %v, want %v", second, ErrUsed)
			}
		})
	}
}

func TestExpectedTaIsTheTaOfItsOwnRun(t *testing.T) {
	taOfRun := func() (expected, ta []byte) {
		server, device := honestBounds()
		i, ya := mustStart(t, server)
		r, yb, tb := mustRespond(t, device, ya, server.AD)
		ta, err := i.Finish(yb, device.AD, tb)
		if err != nil {
			t.Fatal(err)
		}
		return r.ExpectedTa(), ta
	}
	expected, ta := taOfRun()
	_, other := taOfRun()
	if !bytes.Equal(expected, ta) || bytes.Equal(expected, other) {
		t.Errorf("the expected Ta equals the run's own Ta %t and another run's %t", bytes.Equal(expected, ta), bytes.Equal(expected, other))
	}
}
