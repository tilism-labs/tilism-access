"""Compares the Go and reference outputs of 1 check, byte for byte.

compare.py LABEL IN.json GO.json REF.json [GO_PEER.json REF_PEER.json]

GO.json and REF.json are the 2 implementations' independent runs of IN.json. When IN.json has "expected" (the
draft's or the profile's vectors), both are also compared with it. GO_PEER.json is the Go run given REF.json as the
peer, and REF_PEER.json is the reference run given GO.json: they hold each side's verdicts on the other's messages.
Exits 1 on any difference.
"""

import json
import sys

VALUES = ["generator_string", "g", "ya", "yb", "Ya", "Yb", "K", "transcript", "ISK", "mac_key", "Ta", "Tb"]
label, in_path, go_path, ref_path = sys.argv[1:5]
inp, go, ref = (json.load(open(p)) for p in (in_path, go_path, ref_path))
checked, failures = 0, []


def same(what, a, b):
    global checked
    checked += 1
    if a != b:
        at = next((i for i, (x, y) in enumerate(zip(a or "", b or "")) if x != y), min(len(a or ""), len(b or "")))
        failures.append("%s differs from hex char %d: %s vs %s" % (what, at, (a or "")[at:at + 24], (b or "")[at:at + 24]))


def by_name(doc, key):
    return {r["name"]: r for r in doc[key]}


for name, g in by_name(go, "runs").items():
    r = by_name(ref, "runs")[name]
    exp = inp.get("expected", {}).get(name, {})
    for v in VALUES:
        if v in g and v in r:
            same("%s.%s go/ref" % (name, v), g[v], r[v])
    for v, want in exp.items():
        same("%s.%s go/expected" % (name, v), g[v], want)
        same("%s.%s ref/expected" % (name, v), r[v], want)
    print("run %s: api=%s" % (name, g.get("api", "suite functions only")))

for name, g in by_name(go, "points").items():
    r = by_name(ref, "points")[name]
    exp = inp.get("expected_points", {}).get(name, {})
    for v in ("mult", "vfy"):
        same("%s.%s go/ref" % (name, v), g[v], r[v])
        if exp.get(v) is not None:
            same("%s.%s go/expected" % (name, v), g[v], exp[v])
            same("%s.%s ref/expected" % (name, v), r[v], exp[v])

if len(sys.argv) > 5:
    go2, ref2 = by_name(json.load(open(sys.argv[5])), "runs"), by_name(json.load(open(sys.argv[6])), "runs")
    for name in go2:
        gp, rp = go2[name]["peer"], ref2[name]["peer"]
        g, r = by_name(go, "runs")[name], by_name(ref, "runs")[name]
        for who, p in (("go", gp), ("ref", rp)):
            for verdict in ("initiator_accepts_peer_Tb", "initiator_rejects_flipped_Tb", "responder_accepts_peer_Ta", "responder_rejects_flipped_Ta"):
                same("%s.%s.%s" % (name, who, verdict), p[verdict], True)
            same("%s.%s.initiator_Ta equals its own Ta" % (name, who), p["initiator_Ta"], (g if who == "go" else r)["Ta"])
            same("%s.%s.responder_Yb equals its own Yb" % (name, who), p["responder_Yb"], (g if who == "go" else r)["Yb"])
            same("%s.%s.responder_Tb equals its own Tb" % (name, who), p["responder_Tb"], (g if who == "go" else r)["Tb"])
        same("%s: Ta that the go server returns equals the ref server's" % name, gp["initiator_Ta"], rp["initiator_Ta"])
        same("%s: Tb that the go device returns equals the ref device's" % name, gp["responder_Tb"], rp["responder_Tb"])

print("%s: %s, %d values compared" % (label, "FAIL" if failures else "PASS", checked))
for f in failures:
    print("  MISMATCH", f)
sys.exit(1 if failures else 0)
