# The recovery key file

A recovery key is an admin key of kind `recovery` (`policydoc.md`, "Recovery keys"). The owner keeps it off every device, and a device that recovers signs with it. It is held in 1 of 2 ways. A FIDO recovery key lives in a security key and its key handle document (`policydoc.md`, "The key handle document"). A software recovery key lives in the file that this document specifies, an encrypted private key file and its public file, which the owner keeps offline. The owner's tool writes it, and so does the owner's app on a phone, and the owner's tool reads it in a recovery. 2 implementations write the file, so its form is fixed here.

The requirement words and the references to the corpus are used as `README.md` says.

## The private key file

The file is an OpenSSH private key in the `openssh-key-v1` format that OpenSSH's `PROTOCOL.key` describes, as `ssh-keygen` writes it, in its PEM armour with the label `OPENSSH PRIVATE KEY`. A reader MUST refuse a file unless every rule below holds. [vector: recoverykey/recoverykey-accept-p384] [vector: recoverykey/recoverykey-accept-p256]

1. It holds exactly 1 key.
2. The key is `ecdsa-sha2-nistp384` or `ecdsa-sha2-nistp256`. The owner's tool writes `ecdsa-sha2-nistp384`, and a phone writes `ecdsa-sha2-nistp256`, the only type that its signer protocol carries (`signer.md`). A software recovery key is never a FIDO key, an Ed25519 key or an RSA key. [vector: recoverykey/recoverykey-accept-p384] [vector: recoverykey/recoverykey-accept-p256] [vector: recoverykey/recoverykey-refuse-ed25519]
3. It is encrypted. [vector: recoverykey/recoverykey-refuse-unencrypted] The cipher is `aes256-ctr` and the KDF is `bcrypt`, with a salt of 16 bytes and from 16 to 1,000 rounds. The cap on rounds bounds the work that a file can make a reader do before it asks for anything. A writer MUST use at least 16 rounds, which is OpenSSH's default, and the owner's tool writes 100, as `ssh-keygen -a 100` does, both when it runs `ssh-keygen` on a terminal and when it seals the phone's key itself. (no vector: a rule of the writer, which `internal/client/recoverykey`'s tests cover)
4. Its 2 check integers are equal once the private section is decrypted, which is how a reader tells a wrong passphrase from a good one, and the private section's padding is the bytes 1, 2, 3 and so on, as `PROTOCOL.key` says.
5. The public key in the file's header is the public key of the private section.

A reader asks the owner for the passphrase only after rules 1 to 3 hold, and it holds the decrypted key only in memory. A wrong passphrase is a refusal of its own, and the reader may ask again. (no vector: a property of the reader, which no corpus case holds)

## The public file

The public file is named as the private key file with `.pub` added. It holds 1 key line of `bundle.md`'s "Key lines", with a comment that is the key's label, and a line ending. Its key MUST be, by wire form, the public key of the private key file. [vector: recoverykey/recoverykey-accept-p384] A reader MUST refuse the pair otherwise, before it uses either. (no vector: ssh-keygen never writes a mismatched pair, and the reader's tests are to cover it)

## What the owner's tool hands the writer

On a phone, the app writes the file. A recovery needs 3 values that the policy can't give before the device holds a head: the tenant (`README.md`, "Terms"), the coordinator's service URL, and its pin, each spelled as `policydoc.md`'s services object spells it. On a managed coordinator the app makes the key and takes the file's passphrase before it starts the sign-up, sends the key among the anchor's admin keys and among its recovery keys (`signin.md`, "The anchor of a sign-up"), and takes the tenant from the answer of `SignUp` and the URL and the pin from the service that it called. Where the owner's tool runs `init owner` instead, `init owner --json` hands the app the 3 values beside the keys it made. The app keeps them beside the file, and the owner enters them to `init --recover`, which refuses a recovery whose policy names another tenant, URL or pin. (no vector: an output of the owner's tool, which its tests cover)

## Security considerations

The file is the owner's last way back into the tenant, and whoever holds it and its passphrase holds a recovery key. The passphrase and the KDF are its only protection off a device, so a writer MUST refuse an empty passphrase. 2 recovery keys, which the owner's tool designates when it creates the tenant where it can (`policydoc.md`, "Recovery keys"), let a lost file be replaced. (no vector: a rule of the writer, which its tests cover)
