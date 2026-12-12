# Tilism Access

Short-lived SSH certificates for you and for the programs that log in on your behalf, granted only by keys on
your own Mac and iPhone.

Every change to who can reach what is signed by an admin key in the Secure Enclave of your Mac or iPhone, after
you approve it with Touch ID or Face ID. Your servers run stock OpenSSH and apply a change only after they verify
that signature themselves. The coordination service carries signed changes between your devices, servers and
agents, but holds no admin key, so it can't add a grant of its own.

This repository holds the command line tool, the server programs and the specification. The Mac and iPhone apps
and the coordination service are not in it.

## What's here

| Path | What it is |
|---|---|
| `cmd/tilism` | The owner and agent command line tool, also installed as `tlm` |
| `cmd/tlmaccess-apply` | Applies owner-signed SSH access to a server, as root and with no network |
| `cmd/tlmaccess-syncd` | Fetches signed updates and sends status reports, with no root |
| `cmd/tlmaccess-ca` | The routine CA, which signs agents' everyday certificates inside limits you signed |
| `cmd/tlmaccess-approver` | The delegated approver |
| `spec/` | The signed document formats, precise enough to write an independent reader |
| `testvectors/` | The conformance corpus that every reader is checked against |
| `models/` | Formal models of the protocols |

## Build

With the Go version that `go.mod` names:

    go build ./cmd/...

`make test` runs the tests.

## Documentation

How it works, setup guides and the CLI reference are in
[tilism-access-docs](https://github.com/tilism-labs/tilism-access-docs).

## Security

To report a vulnerability, follow [SECURITY.md](SECURITY.md).

## Licence

Apache 2.0. See `LICENSE`.
