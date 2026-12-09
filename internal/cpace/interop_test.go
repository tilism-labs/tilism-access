package cpace

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"testing"

	"github.com/gtank/ristretto255"
)

type interopIn struct {
	Runs   []map[string]string `json:"runs"`
	Points []map[string]string `json:"points"`
}

func readJSON(t *testing.T, path string, v any) {
	t.Helper()
	raw, err := os.ReadFile(path) //nolint:gosec // G304: a file that INTEROP_IN or INTEROP_PEER names
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, v); err != nil {
		t.Fatal(err)
	}
}

func fromHex(t *testing.T, r map[string]string, name string) []byte {
	t.Helper()
	b, err := hex.DecodeString(r[name])
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return b
}

func TestInteropWithTheReference(t *testing.T) {
	inPath, outPath := os.Getenv("INTEROP_IN"), os.Getenv("INTEROP_OUT")
	if inPath == "" || outPath == "" {
		t.Skip("INTEROP_IN and INTEROP_OUT are not set")
	}
	var in interopIn
	readJSON(t, inPath, &in)
	peers := map[string]map[string]string{}
	if p := os.Getenv("INTEROP_PEER"); p != "" {
		var peer interopIn
		readJSON(t, p, &peer)
		for _, r := range peer.Runs {
			peers[r["name"]] = r
		}
	}
	out := struct {
		Runs   []map[string]any `json:"runs"`
		Points []map[string]any `json:"points"`
	}{Runs: []map[string]any{}, Points: []map[string]any{}}
	for _, r := range in.Runs {
		out.Runs = append(out.Runs, interopRun(t, r, peers[r["name"]]))
	}
	for _, p := range in.Points {
		out.Points = append(out.Points, interopPoint(t, p))
	}
	raw, err := json.MarshalIndent(out, "", " ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(outPath, raw, 0o600); err != nil { //nolint:gosec // G703: the path that INTEROP_OUT names, for compare.py
		t.Fatal(err)
	}
}

func interopRun(t *testing.T, r, peer map[string]string) map[string]any {
	t.Helper()
	prs, runCI, sid := fromHex(t, r, "PRS"), fromHex(t, r, "CI"), fromHex(t, r, "sid")
	adA, adB := fromHex(t, r, "ADa"), fromHex(t, r, "ADb")
	rawA, rawB := fromHex(t, r, "ya"), fromHex(t, r, "yb")
	ya, err := sampleScalar(bytes.NewReader(rawA))
	if err != nil {
		t.Fatal(err)
	}
	yb, err := sampleScalar(bytes.NewReader(rawB))
	if err != nil {
		t.Fatal(err)
	}
	g, err := calculateGenerator(prs, runCI, sid)
	if err != nil {
		t.Fatal(err)
	}
	yaPt, ybPt := scalarMult(ya, g), scalarMult(yb, g)
	k := scalarMultVfy(ya, ybPt)
	if !bytes.Equal(k, scalarMultVfy(yb, yaPt)) {
		t.Fatal("the 2 sides' K differ")
	}
	transcript := transcriptIR(yaPt, adA, ybPt, adB)
	iskV := isk(sid, k, transcript)
	mk := macKey(sid, iskV)
	res := map[string]any{
		"generator_string": generatorString(prs, runCI, sid), "g": g.Bytes(), "ya": ya.Bytes(), "yb": yb.Bytes(),
		"Ya": yaPt, "Yb": ybPt, "K": k, "transcript": transcript, "ISK": iskV, "mac_key": mk,
		"Ta": tag(mk, yaPt, adA), "Tb": tag(mk, ybPt, adB),
	}
	if bytes.Equal(runCI, ci) && len(prs) == prsLen && len(sid) == sidLen {
		interopAPI(t, r, peer, res)
	}
	for name, v := range res {
		if b, ok := v.([]byte); ok {
			res[name] = hex.EncodeToString(b)
		}
	}
	res["name"] = r["name"]
	return res
}

func interopAPI(t *testing.T, r, peer map[string]string, res map[string]any) {
	t.Helper()
	prs, sid := fromHex(t, r, "PRS"), fromHex(t, r, "sid")
	adA, adB := fromHex(t, r, "ADa"), fromHex(t, r, "ADb")
	server, device := Bound{PRS: prs, SID: sid, AD: adA}, Bound{PRS: prs, SID: sid, AD: adB}
	rawA, rawB := bytes.NewReader(fromHex(t, r, "ya")), bytes.NewReader(fromHex(t, r, "yb"))
	i, ya, err := start(server, rawA)
	if err != nil {
		t.Fatal(err)
	}
	dev, yb, tb, err := respond(device, ya, adA, rawB)
	if err != nil {
		t.Fatal(err)
	}
	ta, err := i.Finish(yb, adB, tb)
	if err != nil {
		t.Fatal(err)
	}
	if err := dev.Confirm(ta); err != nil {
		t.Fatal(err)
	}
	for name, got := range map[string][]byte{"Ya": ya, "Yb": yb, "Ta": ta, "Tb": tb} {
		if want, _ := res[name].([]byte); !bytes.Equal(got, want) {
			t.Fatalf("%s from the production path is %x, the suite functions give %x", name, got, res[name])
		}
	}
	res["api"] = "start, respond, Finish, Confirm"
	if peer != nil {
		res["peer"] = interopPeer(t, r, peer, server, device)
	}
}

func interopPeer(t *testing.T, r, peer map[string]string, server, device Bound) map[string]any {
	t.Helper()
	adA, adB := server.AD, device.AD
	peerYa, peerYb, peerTa, peerTb := fromHex(t, peer, "Ya"), fromHex(t, peer, "Yb"), fromHex(t, peer, "Ta"), fromHex(t, peer, "Tb")
	finish := func(tb []byte) ([]byte, error) {
		i, _, err := start(server, bytes.NewReader(fromHex(t, r, "ya")))
		if err != nil {
			t.Fatal(err)
		}
		return i.Finish(peerYb, adB, tb)
	}
	confirm := func(ta []byte) (yb, tb []byte, err error) {
		dev, yb, tb, err := respond(device, peerYa, adA, bytes.NewReader(fromHex(t, r, "yb")))
		if err != nil {
			t.Fatal(err)
		}
		return yb, tb, dev.Confirm(ta)
	}
	ta, errFinish := finish(peerTb)
	_, errFlippedTb := finish(flipped(peerTb))
	yb, tb, errConfirm := confirm(peerTa)
	_, _, errFlippedTa := confirm(flipped(peerTa))
	return map[string]any{
		"initiator_accepts_peer_Tb":    errFinish == nil,
		"initiator_Ta":                 hex.EncodeToString(ta),
		"initiator_rejects_flipped_Tb": errors.Is(errFlippedTb, ErrConfirm),
		"responder_Yb":                 hex.EncodeToString(yb),
		"responder_Tb":                 hex.EncodeToString(tb),
		"responder_accepts_peer_Ta":    errConfirm == nil,
		"responder_rejects_flipped_Ta": errors.Is(errFlippedTa, ErrConfirm),
	}
}

// interopPoint's scalar_mult is null when X does not decode, because the draft defines it only on elements.
func interopPoint(t *testing.T, p map[string]string) map[string]any {
	t.Helper()
	s, err := ristretto255.NewScalar().SetCanonicalBytes(fromHex(t, p, "s"))
	if err != nil {
		t.Fatal(err)
	}
	x := fromHex(t, p, "X")
	res := map[string]any{"name": p["name"], "vfy": hex.EncodeToString(scalarMultVfy(s, x)), "mult": nil}
	if e, err := ristretto255.NewIdentityElement().SetCanonicalBytes(x); err == nil {
		res["mult"] = hex.EncodeToString(scalarMult(s, e))
	}
	return res
}
