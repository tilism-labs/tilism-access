# testvectors

One corpus of signed inputs, with the verdict every implementation must reach on each and the verdict that
`ssh-keygen -Y verify` reached on each pinned OpenSSH version. The Go core, the Rust decoder and the Swift app test
against this copy.

The corpus so far is the `sshsig` family, which covers SSHSIG signatures, and the `bundle` and `policydoc` families,
which cover the signed documents, and `strings`, which holds the sentences that a client shows. User certificates, KRLs
and `authorized_keys` lines join with the first code that reads or renders them.

## Layout

- `keys/` holds the fixed key pairs, made once with `ssh-keygen` and never regenerated. They are test keys and trust
  nothing. `ed25519-other` is the key that a case does not trust.
- `sshsig/manifest.json` is canonical JSON with 1 entry per case, and the files it names sit beside it. An entry has
  `id`, `files` (a role such as `pub`, `msg` or `sig`, mapped to a path relative to the family directory), `namespace`,
  `want`, `reason`, `source` and `openssh`.
- `want` is tilism's verdict, `accept` or `refuse`, and `reason` names the sentinel error of `pkg/sshsig` that a refusal
  carries, without its `Err` prefix. `openssh` maps each version in the table below to the verdict of its
  `ssh-keygen -Y verify`. Where the two differ, tilism refuses on purpose what OpenSSH accepts.
- `source` is `ssh-keygen` when that version signed the case, and `authored` when the generator built the bytes: a
  tampered signature, or a FIDO signature made in software, since `ssh-keygen` needs a device for those.
- Case ids that start with `refusal-` are the byte-input rows of `pkg/sshsig`'s refusal table. The others are
  `<key>-<hash>-<version>`, and `sk-*-authored` for the FIDO keys.
- `vectest/` is the check that `pkg/bundle` and `pkg/policydoc` run on their family. It holds the family to an exact list
  of ids, and it requires that every exported `Err` sentinel of the package has a case or is named in that test's list of
  the sentinels that only a stateful check returns.
- `strings/manifest.json` is canonical JSON of `id` and `text` that is written by hand, not by the generator. Its only
  placeholders are `{until}` and `{host}`, and `Strings()` refuses any other brace and any id used twice.
- `vectors.go` is the Go loader, package `github.com/tilism-labs/tilism-access/testvectors`, which embeds the corpus.

## The document families

A case of `bundle` or `policydoc` is a document that the Go encoder wrote in canonical form, a key from `keys/` that is
trusted to sign it, and a signature that `ssh-keygen -Y sign` made in the document's namespace. The roles are `pub`
(a path into `keys/`), `msg` (the document) and `sig`. Only `OpenSSH_10.0p2` signs them, because a verdict on the
signature is the sshsig family's, and the case asks what the package makes of a document whose signature is good. There
is no `openssh` map. A case that holds a certificate holds one that `ssh-keygen -s` made, with the key `ed25519` as the
CA. Each certificate carries a random nonce, so it differs from run to run, and a case keeps the one it was made with.
A rerun writes nothing because the generator only adds.

`want` is what `Parse` of the package returns for the signed bytes, and `reason` is the sentinel it returns, without
`Err`. A case holds no decoded fields: the document is the evidence, and an implementation in another language decodes
it by its own rules. The accept cases between them write every field of the format at least once.

Every sentinel that `Parse` can return has at least 1 case. The checks that need an anchor, an applied document, a
clock or a store (`CheckFirst`, `CheckNext`, `Check`, `Admit`, `DelegateAllows` and the stored-record checks) are not
cases of the corpus, and their refusals stay with the package's own tests. Each package's `corpus_test.go` names the
sentinels that only those checks return, with the checks. A case joins for a stateful check when a second implementation
makes that check.

## OpenSSH versions

Each row is a container of `gen/compose.yaml`, built from the Dockerfile of the same name under `gen/images/`. The id is
what `ssh -V` prints in its first field, and the generator refuses to run when a container says another. The images are
pinned by digest. The Debian and Ubuntu packages are pinned by version and installed from a fixed snapshot timestamp,
and Rocky's and Alpine's by release. The last column says whether `ssh-keygen -Y sign` takes `-O hashalg`, which the
generator checks by signing with sha256 and reading the hash that the blob names.

| OpenSSH | Service | Image | Package | `-O hashalg` |
| --- | --- | --- | --- | --- |
| OpenSSH_8.2p1 | ubuntu-20.04 | ubuntu:20.04@sha256:8feb4d8ca5354def3d8fce243717141ce31e2c428701f6682bd2fafe15388214 | openssh-client 1:8.2p1-4ubuntu0.13 | no |
| OpenSSH_8.4p1 | debian-11 | debian:11@sha256:6f519a81440354a85eb592c5f32109ab80605f6b892455983a6f618bf87fabe9 | openssh-client 1:8.4p1-5+deb11u3 | no |
| OpenSSH_8.9p1 | ubuntu-22.04 | ubuntu:22.04@sha256:9abcaffc92a5279fff3a6a41635c0800ea33e528425fb389658806476e7defde | openssh-client 1:8.9p1-3ubuntu0.18 | yes |
| OpenSSH_9.2p1 | debian-12 | debian:12@sha256:268fb24c39bca92d326dd83ea3abebe4a3f7751c804ffef23bb6d857dd343ff8 | openssh-client 1:9.2p1-2+deb12u10 | yes |
| OpenSSH_9.6p1 | ubuntu-24.04 | ubuntu:24.04@sha256:73b999393d07f2bf65a40373778a44dc9a6d54ad7718d29247d8ff9413c4d6a8 | openssh-client 1:9.6p1-3ubuntu13.20 | yes |
| OpenSSH_9.9p1 | rocky-10 | rockylinux/rockylinux:10@sha256:827d37bc128288ccf160ee318bb3cb92d591164cb217e92f8bc61e3982ae1834 | openssh-clients 9.9p1-33.el10_3.rocky.0.1 | yes |
| OpenSSH_10.0p2 | debian-13 | debian:13@sha256:9c6e381421d0f48d1b8133e573f33c185ee16cbf505eda9c4a8a4791b25ea8a6 | openssh-client 1:10.0p1-7+deb13u4 | yes |
| OpenSSH_10.2p1 | ubuntu-26.04 | ubuntu:26.04@sha256:d66b366dac61b575bee2aef07e9c26e8070096fbe84a3d4d3eb0da069b5d76db | openssh-client 1:10.2p1-2ubuntu3.8 | yes |
| OpenSSH_10.3p1 | alpine-3.24 | alpine:3.24@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf | openssh-keygen 10.3_p1-r2 | yes |
| OpenSSH_10.6p2 | upstream | debian:13@sha256:9c6e381421d0f48d1b8133e573f33c185ee16cbf505eda9c4a8a4791b25ea8a6 | openssh-10.6p2.tar.gz, SHA-256 9ae44872090cf2f06b3cf9ff147e7f16f309671340763ed2f99248398ae29d5b | yes |

OpenSSH 8.2p1 is the floor of this corpus, because p0.1's install floor was 8.2, and its row still tests rendering and
verification. It is below what the host service supports, which is OpenSSH 8.4 or later: `tlmaccess-apply` refuses to apply a
grants document when its `ssh-keygen` cannot list a key revocation list (`-Q -l`), as 8.2's cannot, and it still lands revocation
records and reverts. That check measures the tool and not a version, so OpenSSH 8.3, which has `-Q -l`, passes it and is untested.
10.0p2 is the version of the build image
(`ci/install-tools.sh`), which the tests run `ssh-keygen` from, and a test fails when the corpus has no verdict for it.

The 2 versions marked `no`, 8.2p1 and 8.4p1, ignore `-O hashalg=sha256` without an error and sign with sha512, so they
have no sha256 cases. Every version signs RSA with `rsa-sha2-512` by default. Versions from 10.0p2 on sign with
`rsa-sha2-256` when asked for sha256, and the versions between them sign `rsa-sha2-512` with a sha256 hash. This package
accepts both.

Left out, with the reason:

- Rocky Linux 9 ships OpenSSH 9.9p1 too, and `ssh -V` prints the same id, so Rocky 10 stands for both.
- Debian 11's snapshot ends at `8.4p1-5+deb11u3`, because the LTS builds after it are not in the snapshot archive.
- Alpine keeps only the newest build of a package, so its pin stops building when the package is superseded. The fix is
  to move the pin and its row together.
- The upstream tarball is checked against the SHA-256 in the release announcement and against its detached signature
  from the release key `7168B983815A5EEF59A4ADFD2A3F414E736060BA`, which `openssh.com/portable.html` publishes. A new
  release is a new pin, checked the same way.

## Regenerating

`make vectors` runs `go run ./testvectors/gen` on the host. It needs Docker and Go, and it builds the images the first
time. For each case it calls the container's `ssh-keygen` with
`docker compose -f testvectors/gen/compose.yaml -p tlmaccess-testvectors run --rm --no-deps <service> ssh-keygen …`,
with a directory of that case's files mounted and no network. It checks each container against the table first, and it
writes nothing unless every container answered.

The generator only adds. It adds the cases a manifest lacks, and it fills a version missing from a case's `openssh` map,
so a rerun on a complete corpus changes nothing, even for ECDSA, whose signatures differ on every run. To regenerate a
case, delete it from the manifest and run `make vectors`, and the diff shows the change. To add a version, add its
Dockerfile, compose service and table row, and run it. CI never runs the generator: `make t0` runs the harnesses on the
checked-in corpus, which needs no container and no network.
