"""Computes a CPACE-RISTR255-SHA512 run with the CFRG draft's own sage code (initiator-responder setting).

Runs inside the sage container: sage -python -I ref_driver.py IN.json OUT.json [PEER.json]
/build/sagelib holds the preparsed reference (see build_ref.sh). The reference supplies calculate_generator,
sample_scalar, scalar_mult, scalar_mult_vfy, lv_cat, generator_string and transcript_ir. Its ISK function lives in
CPace_testvectors.sage, which cannot be imported without the montgomery and weierstrass groups, so the 2 lines of
CPace_ISK are written out here over the reference's own lv_cat, transcript_ir and H_SHA512. The reference has no
section 10.4 code, so mac_key and the tags come from hashlib and hmac.

Input:  {"runs": [{name, PRS, CI, sid, ADa, ADb, ya, yb}], "points": [{name, s, X}]}, all values hex. ya and yb are
        the raw 32 bytes that go to sample_scalar.
PEER:   the other implementation's output for the same runs. It adds a "peer" object to each run's output, with this
        side's verdicts on the peer's Yb, Tb, Ya and Ta.
"""

import hashlib
import hmac
import json
import os
import sys

sys.path.insert(0, "/build")
os.chdir("/build")

import sagelib.CPace_coffee as coffee  # noqa: E402
from sagelib.CPace_coffee import G_CoffeeEcosystem  # noqa: E402
from sagelib.CPace_hashing import H_SHA512  # noqa: E402
from sagelib.CPace_string_utils import generator_string, lv_cat, transcript_ir  # noqa: E402
from sagelib.ristretto_decaf import Ed25519Point  # noqa: E402

H = H_SHA512()
G = G_CoffeeEcosystem(Ed25519Point)
assert G.name == "ristretto255" and G.DSI == b"CPaceRistretto255" and G.DSI_ISK == b"CPaceRistretto255_ISK"


def b(x):
    return bytes(x)


def sample_scalar(raw):
    coffee.random_bytes = lambda n: raw  # the reference draws from random_bytes; feed it the fixed bytes
    return b(G.sample_scalar())


def tag(mac_key, y, ad):
    return hmac.new(mac_key, lv_cat(y, ad), hashlib.sha512).digest()


def keys(sid, scalar, peer_y, ya, ad_a, yb, ad_b):
    """K, ISK and mac_key of 1 side, which holds scalar and the peer's element peer_y."""
    k = b(G.scalar_mult_vfy(scalar, peer_y))
    if k == b(G.I):
        raise ValueError("K is the identity")
    isk = H.hash(lv_cat(G.DSI_ISK, sid, k) + transcript_ir(ya, ad_a, yb, ad_b))
    return k, isk, hashlib.sha512(b"CPaceMac" + sid + isk).digest()


def flip(x):
    return bytes([x[0] ^ 1]) + x[1:]


def run(r, peer):
    prs, ci, sid = bytes.fromhex(r["PRS"]), bytes.fromhex(r["CI"]), bytes.fromhex(r["sid"])
    ad_a, ad_b = bytes.fromhex(r["ADa"]), bytes.fromhex(r["ADb"])
    ya, yb = sample_scalar(bytes.fromhex(r["ya"])), sample_scalar(bytes.fromhex(r["yb"]))
    g = b(G.calculate_generator(H, prs, ci, sid))
    ya_pt, yb_pt = b(G.scalar_mult(ya, g)), b(G.scalar_mult(yb, g))
    k, isk, mk = keys(sid, ya, yb_pt, ya_pt, ad_a, yb_pt, ad_b)
    assert keys(sid, yb, ya_pt, ya_pt, ad_a, yb_pt, ad_b) == (k, isk, mk), "the 2 sides disagree"
    out = {
        "generator_string": generator_string(G.DSI, prs, ci, sid, H.s_in_bytes)[0],
        "g": g, "ya": ya, "yb": yb, "Ya": ya_pt, "Yb": yb_pt, "K": k,
        "transcript": transcript_ir(ya_pt, ad_a, yb_pt, ad_b), "ISK": isk, "mac_key": mk,
        "Ta": tag(mk, ya_pt, ad_a), "Tb": tag(mk, yb_pt, ad_b),
    }
    out = {name: v.hex() for name, v in out.items()}
    out["name"] = r["name"]
    if peer is not None:
        out["peer"] = peer_verdicts(sid, ya, yb, g, ad_a, ad_b, {n: bytes.fromhex(v) for n, v in peer.items() if n in ("Ya", "Yb", "Ta", "Tb")})
    return out


def peer_verdicts(sid, ya, yb, g, ad_a, ad_b, p):
    """This side as the initiator against the peer's Yb and Tb, and as the responder against the peer's Ya and Ta."""
    own_ya, own_yb = b(G.scalar_mult(ya, g)), b(G.scalar_mult(yb, g))
    _, _, mk_i = keys(sid, ya, p["Yb"], own_ya, ad_a, p["Yb"], ad_b)
    _, _, mk_r = keys(sid, yb, p["Ya"], p["Ya"], ad_a, own_yb, ad_b)
    return {
        "initiator_accepts_peer_Tb": tag(mk_i, p["Yb"], ad_b) == p["Tb"],
        "initiator_Ta": tag(mk_i, own_ya, ad_a).hex(),
        "initiator_rejects_flipped_Tb": tag(mk_i, p["Yb"], ad_b) != flip(p["Tb"]),
        "responder_Yb": own_yb.hex(),
        "responder_Tb": tag(mk_r, own_yb, ad_b).hex(),
        "responder_accepts_peer_Ta": tag(mk_r, p["Ya"], ad_a) == p["Ta"],
        "responder_rejects_flipped_Ta": tag(mk_r, p["Ya"], ad_a) != flip(p["Ta"]),
    }


def point(p):
    s, x = bytes.fromhex(p["s"]), bytes.fromhex(p["X"])
    try:
        mult = b(G.scalar_mult(s, x)).hex()
    except Exception:  # the reference's decode raises on an element that does not decode
        mult = None
    return {"name": p["name"], "mult": mult, "vfy": b(G.scalar_mult_vfy(s, x)).hex()}


def main():
    inp = json.load(open(sys.argv[1]))
    peers = {r["name"]: r for r in json.load(open(sys.argv[3]))["runs"]} if len(sys.argv) > 3 else {}
    out = {
        "runs": [run(r, peers.get(r["name"]) if peers else None) for r in inp.get("runs", [])],
        "points": [point(p) for p in inp.get("points", [])],
    }
    json.dump(out, open(sys.argv[2], "w"), indent=1)


main()
