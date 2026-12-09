# Formal models of the host join and the pairing code

These are symbolic models of the 2 custom protocols that the owner sees: the CPace host join of `spec/hostjoin.md`
and the pairing code of `spec/pairing.md`. They were written for the 2026-12-07 audit against the specs at
`93bca1522b59abb58d2cefe228d92b0485e9bcc9`, and every rule cites the spec line it models. They model the spec text,
not the Go code. The CPace code is checked separately, against the CFRG draft's reference, by `interop/`.

## Running them

Each prover runs in a container that the files here build. Logs go to `$LOGDIR`, which defaults to
`~/.cache/tlmaccess-models`. Each container is capped at 8 GB and 4 CPUs, because Tamarin can exhaust memory on a
theory that does not terminate.

```
docker build -t tlmaccess-proverif models
docker build -f models/Dockerfile.tamarin -t tlmaccess-tamarin models
models/run.sh models/proverif/hostjoin_secret.pv hostjoin
models/run-tamarin.sh models/tamarin/pairing_signin.spthy 600 -D=TYPED
```

The host join is in ProVerif 2.05, whose `weaksecret` states offline guessing of a low-entropy code directly. The
pairing code is in Tamarin 1.12.0 with Maude 3.5.1, because its argument is about order (the attacker fixes its value
before an honest nonce exists), and ProVerif's abstraction of fresh names loses that order and reports false attacks.

| File | Flags | What it models |
|---|---|---|
| `proverif/hostjoin.pvl` | | The join's primitives and the server's and the device's steps |
| `proverif/hostjoin_secret.pv` | | Both server paths, the code secret |
| `proverif/hostjoin_weak.pv` | | Offline guessing of 1 code |
| `proverif/hostjoin_leak_terminal.pv` | | Terminal path, the code known to someone else |
| `proverif/hostjoin_leak_file.pv` | | Code-file path, the code known to someone else |
| `tamarin/pairing_signin.spthy` | `TYPED`, `SWAP` or `QR`, and optionally `NOCOMMIT` | device-signin |
| `tamarin/pairing_invite.spthy` | `TYPED`, `SWAP` or `QR`, and optionally `NOPIN` | device-invite |

`NOCOMMIT` and `NOPIN` take commit-then-reveal out. They are not the spec. They show which paths rest on it.

## Abstractions

- ristretto255 is a perfect prime-order group with 1 Diffie-Hellman equation, which ProVerif completes only over
  generator bases. The aborts for a Y that does not decode and for K equal to the identity are not modelled, because a
  symbolic group has no such elements. The reflection abort is.
- SHA-256, SHA-512, HMAC and SSHSIG are perfect. The 80-bit account check therefore has no second preimage at all.
- The 40-bit pairing codes are not perfect. Their equations give the attacker a free second preimage for any 1 slot
  that it controls, once it knows every other input, which stands for the 2^40 offline grind. The online chance that a
  value fixed in advance matches, 2^-40 per input, is outside the model.
- Byte framing (`S()`, `lv_cat`) is an injective tuple. Constant inputs that both sides fill alike, such as labels,
  flows and the tenant, are left out of the pairing codes.
- There is no clock and no counter. The host join's 900-second life and 5-code cap, and the pairing's 3 inputs per
  run, are over-approximated by unbounded runs that each take 1 answer or 1 input.
- The owner's screens and hands are private channels, which an attacker can also read, and the owner may carry a code
  into any run, the attacker's runs included. The owner's judgement in compare and confirm is not modelled.
- An admin key set and its threshold are 1 term each. The host join's offer carries `host_pub` and `report_pub` only,
  and its answer carries the tenant, the server name, the anchor and the policy anchor.
- Each prover handles unbounded sessions. A ProVerif "true" holds for every number of runs, and ProVerif may report
  "cannot be proved" where no attack exists. A Tamarin "verified" is a complete proof.
