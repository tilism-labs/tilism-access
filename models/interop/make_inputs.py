"""Writes the inputs of the 3 interop checks as JSON under IO_DIR (argv[1]); argv[2] is the repo's testvectors/hostjoin.

a.json  the draft's ristretto255 vectors (Appendix B.3), as 1 run plus the 3 scalar_mult_vfy cases, with expected.
b.json  the profile's full run (profile-full-run.json), with expected.
c.json  1 fresh run: random PRS, sid and scalars, and offer and answer ADs of real shape, both over 127 bytes.
"""

import base64
import json
import os
import secrets
import sys

io_dir, vec_dir = sys.argv[1], sys.argv[2]


def cases(name):
    return {c["id"]: c for c in json.load(open(os.path.join(vec_dir, name)))["cases"]}


def write(name, doc):
    json.dump(doc, open(os.path.join(io_dir, name), "w"), indent=1)


def scalar_bytes():
    """32 random bytes with the top nibble clear, so that the profile's sample_scalar and the reference's agree."""
    raw = bytearray(secrets.token_bytes(32))
    raw[31] &= 0x0F
    return bytes(raw)


def b64(n):
    return base64.b64encode(secrets.token_bytes(n)).decode()


# a: the draft's vectors
d = cases("cpace-draft21-ristretto255.json")
gen, ma, mb, kk, isk = (d[k] for k in ("calculate-generator", "message-a", "message-b", "secret-point-k", "isk-ir"))
run_a = {
    "name": "draft-b3", "PRS": gen["inputs"]["PRS"], "CI": gen["inputs"]["CI"], "sid": gen["inputs"]["sid"],
    "ADa": ma["inputs"]["ADa"], "ADb": mb["inputs"]["ADb"], "ya": ma["inputs"]["ya"], "yb": mb["inputs"]["yb"],
}
expected_a = {
    "generator_string": gen["outputs"]["generator_string"], "g": gen["outputs"]["g"],
    "Ya": ma["outputs"]["Ya"], "Yb": mb["outputs"]["Yb"], "K": kk["outputs"]["K"],
    "transcript": isk["outputs"]["transcript"], "ISK": isk["outputs"]["ISK"],
}
points = []
expected_points = {}
for cid in ("scalar-mult-vfy-valid", "scalar-mult-vfy-invalid-not-an-encoding", "scalar-mult-vfy-invalid-identity"):
    c = d[cid]
    points.append({"name": cid, "s": c["inputs"]["s"], "X": c["inputs"]["X"]})
    expected_points[cid] = {"vfy": c["outputs"]["scalar_mult_vfy"], "mult": c["outputs"].get("scalar_mult")}
write("a.json", {"runs": [run_a], "points": points, "expected": {"draft-b3": expected_a}, "expected_points": expected_points})

# b: the profile's full run
full = cases("profile-full-run.json")["full-run"]
run_b = {"name": "profile-full-run", **{k: full["inputs"][k] for k in ("PRS", "CI", "sid", "ADa", "ADb", "ya", "yb")}}
expected_b = {k: full["outputs"][k] for k in ("g", "Ya", "Yb", "K", "ISK", "mac_key", "Ta", "Tb")}
write("b.json", {"runs": [run_b], "expected": {"profile-full-run": expected_b}})

# c: a fresh run
ci = bytes.fromhex(full["inputs"]["CI"])
ad_a = json.dumps({"v": 1, "hostname": "h-" + secrets.token_hex(3), "os": "linux", "arch": "amd64",
                   "addrs": ["10.%d.%d.%d" % tuple(secrets.token_bytes(3)), "2001:db8::%x" % secrets.randbelow(65536)],
                   "host_pub": "ssh-ed25519 " + b64(51), "report_pub": "ssh-ed25519 " + b64(51),
                   "delegate_pub": "ecdsa-sha2-nistp256 " + b64(104)}, sort_keys=True, separators=(",", ":")).encode()
ad_b = json.dumps({"v": 1, "tenant": secrets.token_hex(16), "server": "h-x", "labels": ["phone", "laptop"],
                   "anchor": {"admin_keys": ["ssh-ed25519 " + b64(51) for _ in range(3)], "threshold": 2,
                              "coordinator_pin": "sha256:" + secrets.token_hex(32)}},
                  sort_keys=True, separators=(",", ":")).encode()
assert len(ad_a) > 127 and len(ad_b) > 127, (len(ad_a), len(ad_b))
run_c = {"name": "fresh", "PRS": secrets.token_hex(5), "CI": ci.hex(), "sid": secrets.token_hex(16),
         "ADa": ad_a.hex(), "ADb": ad_b.hex(), "ya": scalar_bytes().hex(), "yb": scalar_bytes().hex()}
write("c.json", {"runs": [run_c]})
print("ADa %d bytes, ADb %d bytes" % (len(ad_a), len(ad_b)))
