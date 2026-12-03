//! The memory bound of each document kind: the ratio to the reference decoder that [`Limits::GRANTS`] rests on, block by
//! block, and the largest legal documents against each bound.
//!
//! The reference decoder's charges are worked by hand from `internal/canon/charge.go` and the Go types of `pkg/bundle`
//! and `pkg/policydoc`. The largest documents are written here and not checked in, because each grants and policy
//! document is over 1 MB. The first grants and policy documents are the ones that `maxGrants` in
//! `pkg/bundle/maxgrants_test.go` and `largeDoc` in `pkg/policydoc/parse_test.go` build, and their byte lengths are
//! pinned to those of the Go documents.
// The policy documents are long lists of members.
#![allow(clippy::too_many_lines)]

mod common;

use common::charged;
use tlmaccess_decode::canonical::{Field, Limits};
use tlmaccess_decode::grants::FIELDS as GRANTS;
use tlmaccess_decode::keylist::FIELDS as KEY_LIST;
use tlmaccess_decode::policy::FIELDS as POLICY;
use tlmaccess_decode::revocation::FIELDS as REVOCATION;
use tlmaccess_decode::signin_method::{FIELDS as SIGNIN_METHOD, LIMITS as SIGNIN_METHOD_LIMITS};
use tlmaccess_decode::signup::{FIELDS as SIGNUP, LIMITS as SIGNUP_LIMITS};

/// A document must be charged no more than 3/4 of its bound, so that a legal document of a shape that the Go builders
/// did not think of still fits.
const MARGIN_NUMERATOR: usize = 3;
const MARGIN_DENOMINATOR: usize = 4;

/// The reference decoder's bound for a grants or a policy document, canonical-form.md "Limits".
const REFERENCE_MAX_HELD: usize = 32 << 20;

/// The 16 shortest names that differ, in key order, which cost the least that a map's names can.
const SHORTEST_NAMES: [&str; 16] = [
    "", "a", "b", "c", "d", "e", "f", "g", "h", "i", "j", "k", "l", "m", "n", "o",
];

/// A largest legal document, its byte length, and the schema and caps that it is read under.
struct Row {
    name: &'static str,
    doc: Vec<u8>,
    bytes: usize,
    fields: &'static [Field],
    limits: Limits,
}

/// A building block of a policy document at its costliest, and what the reference decoder charges for it. The block
/// costs this reader what `doc` costs less what `base` costs, which is the same document without the block.
struct Block {
    name: &'static str,
    base: Option<Vec<u8>>,
    doc: Vec<u8>,
    reference: usize,
}

fn text(s: &str) -> String {
    format!("\"{s}\"")
}

fn list(items: impl IntoIterator<Item = String>) -> String {
    format!("[{}]", items.into_iter().collect::<Vec<_>>().join(","))
}

/// `n` copies of the string `s`, as an array.
fn texts(n: usize, s: &str) -> String {
    list((0..n).map(|_| text(s)))
}

/// An object from members given in key order.
fn object(members: &[(&str, String)]) -> String {
    let members: Vec<String> = members
        .iter()
        .map(|(key, value)| format!("\"{key}\":{value}"))
        .collect();
    format!("{{{}}}", members.join(","))
}

/// An object of `n` members named by `name`, in key order, each with the value `value` makes.
fn map(n: usize, name: impl Fn(usize) -> String, mut value: impl FnMut(usize) -> String) -> String {
    let members: Vec<String> = (0..n)
        .map(|i| format!("\"{}\":{}", name(i), value(i)))
        .collect();
    format!("{{{}}}", members.join(","))
}

/// The smallest policy document that the reader accepts, with `extra` members in place of or beside its own.
fn small_policy(extra: &[(&'static str, String)]) -> Vec<u8> {
    let mut members: Vec<(&str, String)> = vec![
        ("admin_keys", "[]".to_owned()),
        ("admin_threshold", "0".to_owned()),
        ("expires", "0".to_owned()),
        ("hosts", "{}".to_owned()),
        ("tenant", text("")),
        ("version", "0".to_owned()),
    ];
    for (key, value) in extra {
        members.retain(|(k, _)| k != key);
        members.push((key, value.clone()));
    }
    members.sort_unstable_by_key(|(key, _)| *key);
    object(&members).into_bytes()
}

/// Key lines that each differ, of the length of an ed25519 line, which is 80 bytes, or 86 with a comment.
struct KeyLines {
    next: usize,
    comment: bool,
}

impl KeyLines {
    fn key(&mut self) -> String {
        self.next += 1;
        let n = self.next;
        let comment = if self.comment {
            format!(" k{n}")
        } else {
            String::new()
        };
        format!("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI{n:043}{comment}")
    }

    fn keys(&mut self, n: usize) -> String {
        list((0..n).map(|_| text(&self.key())))
    }
}

/// The largest legal grants document of `maxGrants`.
fn grants() -> Vec<u8> {
    let mut k = KeyLines {
        next: 1000,
        comment: true,
    };
    let account = |i: usize| {
        let ca = if i < 128 { "routine" } else { "d00" };
        let line = object(&[("ca", text(ca)), ("principal", text("a@s"))]);
        let bounded = list((0..128).map(|_| line.clone()));
        let mut members = vec![("admin_principals", texts(32, "a@s")), ("bounded", bounded)];
        if i >= 128 {
            members.push((
                "delegated",
                map(64, |j| format!("d{j:02}"), |_| texts(4, "a@s")),
            ));
        }
        members.push(("routine_principals", texts(128, "a@s")));
        object(&members)
    };
    let accounts = map(256, |i| format!("a{i:03}"), account);
    let admin_keys = k.keys(16);
    let agents = map(
        256,
        |i| format!("a{i:03}"),
        |_| object(&[("keys", k.keys(4))]),
    );
    let break_glass = k.keys(16);
    let delegation_accounts = list(
        (128..256)
            .map(|i| text(&format!("a{i:03}")))
            .chain((0..128).map(|_| text("a"))),
    );
    let delegation_hosts = list(std::iter::once(text("s")).chain((1..256).map(|_| text("a"))));
    let delegations = map(
        64,
        |i| format!("d{i:02}"),
        |_| {
            let scope = object(&[
                ("accounts", delegation_accounts.clone()),
                ("hosts", delegation_hosts.clone()),
                ("kinds", list([text("cert"), text("policy")])),
            ]);
            object(&[
                ("expires", "4000000000".to_owned()),
                ("keys", k.keys(16)),
                ("quorum", "15".to_owned()),
                ("scope", scope),
            ])
        },
    );
    let narrowing_key = text(&k.key());
    let previous = text(&format!("sha256:{}", "0".repeat(64)));
    let read_keys = k.keys(16);
    let roles = map(
        128,
        |i| format!("r{i:03}"),
        |i| {
            object(&[
                ("account", text(&format!("a{i:03}"))),
                ("groups", texts(32, "a")),
                ("sudo", texts(128, "/a")),
                (
                    "sudo_as",
                    map(16, |j| format!("u{j:02}"), |_| texts(128, "/a")),
                ),
            ])
        },
    );
    let routine_ca = text(&k.key());
    let sync_keys = k.keys(4);
    object(&[
        ("accounts", accounts),
        ("admin_keys", admin_keys),
        ("admin_threshold", "15".to_owned()),
        ("agents", agents),
        ("break_glass", break_glass),
        ("delegations", delegations),
        ("expires", "2000000000".to_owned()),
        ("narrowing_key", narrowing_key),
        ("previous", previous),
        ("read_keys", read_keys),
        ("roles", roles),
        ("routine_ca", routine_ca),
        ("routine_ca_operator", text("customer")),
        ("routine_sync_hours", "1".to_owned()),
        ("server", text("s")),
        ("sync_keys", sync_keys),
        ("tenant", text("t")),
        ("version", "2".to_owned()),
    ])
    .into_bytes()
}

/// An address of `largeDoc`: `2001:db8::` with the low 16 bits of `n` after it, which is all that the hosts' numbers use.
fn address(n: usize) -> String {
    if n == 0 {
        "2001:db8::".to_owned()
    } else {
        format!("2001:db8::{n:x}")
    }
}

/// The largest legal policy document of `largeDoc`.
fn policy() -> Vec<u8> {
    let mut k = KeyLines {
        next: 1000,
        comment: false,
    };
    let admin_keys = list((0..16).map(|i| {
        object(&[
            ("key", text(&k.key())),
            ("kind", text("se")),
            ("label", text(&format!("k{i:02}"))),
        ])
    }));
    let agents = map(
        256,
        |i| format!("a{i:03}"),
        |_| object(&[("from", text("192.0.2.0/24")), ("key", text(&k.key()))]),
    );
    let break_glass = k.keys(16);
    let ca_host = object(&[
        ("name", text("ca.example.test")),
        ("relay_key", text(&k.key())),
    ]);
    let delegations = map(
        64,
        |i| format!("d{i:02}"),
        |_| {
            let scope = object(&[
                (
                    "accounts",
                    list((0..256).map(|j| text(&format!("u{j:03}")))),
                ),
                ("agents", list((0..64).map(|j| text(&format!("a{j:03}"))))),
                ("commands", list((0..64).map(|j| text(&format!("/a{j}"))))),
                ("hosts", list((0..256).map(|j| text(&format!("h{j:04}"))))),
                ("kinds", list([text("cert"), text("policy")])),
                ("max_ttl_s", "60".to_owned()),
            ]);
            object(&[
                ("expires", "1900000000".to_owned()),
                ("keys", k.keys(16)),
                ("quorum", "15".to_owned()),
                ("scope", scope),
            ])
        },
    );
    let grants = list((0..4096).map(|i| {
        object(&[
            ("as", text(&format!("r{:03}", i % 128))),
            ("command", text("/a")),
            ("on", text("tag:t00")),
            ("ttl_s", "60".to_owned()),
            ("who", text(&format!("a{:03}", i % 256))),
        ])
    }));
    let hosts = map(
        4096,
        |i| format!("h{i:04}"),
        |i| {
            object(&[
                ("addrs", list((0..16).map(|j| text(&address(i * 16 + j))))),
                (
                    "names",
                    list((0..16).map(|j| text(&format!("h{i:04}-{j:02}")))),
                ),
                ("tags", list((0..32).map(|j| text(&format!("t{j:02}"))))),
            ])
        },
    );
    let narrowing_key = text(&k.key());
    let read_keys = list((0..16).map(|i| {
        object(&[
            ("device", text(&format!("k{i:02}"))),
            ("key", text(&k.key())),
        ])
    }));
    let roles = map(
        128,
        |i| format!("r{i:03}"),
        |i| {
            object(&[
                ("account", text(&format!("u{i:03}"))),
                ("groups", list((0..32).map(|j| text(&format!("g{j:02}"))))),
                ("sudo", list((0..16).map(|j| text(&format!("/a{j}"))))),
            ])
        },
    );
    let routine_ca = text(&k.key());
    let services = object(&[
        ("ca_pin", text(&format!("sha256:{}", "b".repeat(64)))),
        ("ca_url", text("https://ca.example.test:8443")),
        (
            "coordinator_pin",
            text(&format!("sha256:{}", "a".repeat(64))),
        ),
        ("coordinator_url", text("https://coordinator.example.test")),
    ]);
    let sync_keys = k.keys(4);
    object(&[
        ("admin_keys", admin_keys),
        ("admin_threshold", "15".to_owned()),
        ("agents", agents),
        ("break_glass", break_glass),
        ("ca_host", ca_host),
        ("delegations", delegations),
        ("expires", "2000000000".to_owned()),
        ("grants", grants),
        ("hosts", hosts),
        ("narrowing_key", narrowing_key),
        ("read_keys", read_keys),
        ("roles", roles),
        ("routine_ca", routine_ca),
        ("routine_ca_operator", text("customer")),
        ("routine_sync_hours", "24".to_owned()),
        ("services", services),
        ("sync_keys", sync_keys),
        ("tenant", text("0b1f4c9e-7a3d-4e52-9c86-3d2a1f0e5b74")),
        ("version", "1".to_owned()),
    ])
    .into_bytes()
}

/// A policy document of host roles that each run commands as 16 users, with 65 empty commands for each, which leave
/// arrays for 128. It holds 440 host roles, the most for which the reference decoder's charge stays within its 32 MiB:
/// 33,497,472 bytes, which is 75,840 for each host role (16 lists of 4,640, their map of 1,312 and 18 strings of 16)
/// and 127,872 for the rest of the document. This reader charges each such list 10,176, so the shape costs it about
/// 2.2 times what it costs the reference.
fn host_roles() -> Vec<u8> {
    let sudo_as = map(16, |j| format!("u{j:02}"), |_| texts(65, ""));
    let role = |i: usize| {
        object(&[
            ("account", text(&format!("u{i:03}"))),
            ("sudo_as", sudo_as.clone()),
        ])
    };
    let roles = |n: usize| map(n, |i| format!("r{i:03}"), role);
    let hosts = map(
        4,
        |i| format!("h{i:04}"),
        |i| object(&[("roles", roles(if i < 3 { 128 } else { 56 }))]),
    );
    // Unlike the lines of `KeyLines`, this one encodes a 32-byte key, so that pkg/policydoc parses the document.
    let key = format!("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIA{:042}", 1001);
    let admin_key = object(&[
        ("key", text(&key)),
        ("kind", text("se")),
        ("label", text("k00")),
    ]);
    let global_roles = map(
        128,
        |i| format!("r{i:03}"),
        |i| object(&[("account", text(&format!("u{i:03}")))]),
    );
    object(&[
        ("admin_keys", list([admin_key])),
        ("admin_threshold", "1".to_owned()),
        ("expires", "2000000000".to_owned()),
        ("hosts", hosts),
        ("roles", global_roles),
        ("tenant", text("0b1f4c9e-7a3d-4e52-9c86-3d2a1f0e5b74")),
        ("version", "1".to_owned()),
    ])
    .into_bytes()
}

/// A revocation record at the cap of 1,000 on each list, whose targets are empty objects, the shortest an entry is
/// written.
fn revocation() -> Vec<u8> {
    object(&[
        ("add", list((0..1000).map(|_| object(&[])))),
        ("retire", texts(1000, "a")),
        ("role", text("owner")),
        ("scope", text("s")),
        ("tenant", text("t")),
        ("ts", "1".to_owned()),
    ])
    .into_bytes()
}

/// The longest key line as JSON writes it, the `n`th of its kind: 80 bytes of key, 1 space and a comment of 943
/// backslashes, each of which is written as 2 characters, so 1,024 bytes that are 1,969 with their quotes.
fn longest_key_line(n: usize) -> String {
    text(&format!(
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI{n:043} {}",
        r"\\".repeat(943)
    ))
}

/// The largest legal key list of policydoc.md: 16 admin keys and 16 read keys, each key line written at 1,024 bytes with
/// a comment of backslashes, each read key with a seal key, each label at 32 bytes, and a tenant and a version at their
/// caps. The reader checks no grammar, so the tenant and the seal keys only have their lengths.
fn key_list() -> Vec<u8> {
    let key = longest_key_line;
    let label = |i: usize| format!("a{i:031}");
    let admin_keys = list((0..16).map(|i| {
        object(&[
            ("key", key(i)),
            ("kind", text("software")),
            ("label", text(&label(i))),
        ])
    }));
    let read_keys = list((0..16).map(|i| {
        object(&[
            ("device", text(&label(i))),
            ("key", key(16 + i)),
            ("seal_key", text(&format!("B{i:087}"))),
        ])
    }));
    object(&[
        ("admin_keys", admin_keys),
        ("policy", text(&format!("sha256:{}", "0".repeat(64)))),
        ("read_keys", read_keys),
        ("tenant", text(&"a".repeat(64))),
        ("version", "9007199254740991".to_owned()),
    ])
    .into_bytes()
}

/// signin.md's largest legal sign-in method change, a passkey's removal: an audience of 224 bytes, a credential ID of
/// 1,364 characters, which spells 1,023 bytes, and both times at 17 bytes, a minus sign and 16 digits.
fn signin_method() -> Vec<u8> {
    // 8 + 63 + 1 + 38 + 5 = 115 bytes of service URL, which with the tenant, the pin and 2 spaces is 224.
    let service = format!("https://{}.{}.test", "a".repeat(63), "b".repeat(38));
    let iat: i64 = -9_007_199_254_740_991;
    object(&[
        (
            "aud",
            text(&format!(
                "0b9c7a0e-5d41-4c1e-9a3b-2f6d8e1c4a77 {service} sha256:{}",
                "ab".repeat(32)
            )),
        ),
        ("change", text(&"c".repeat(32))),
        ("credential", text(&"A".repeat(1364))),
        ("exp", (iat + 300).to_string()),
        ("iat", iat.to_string()),
        ("key_hash", text(&format!("sha256:{}", "d".repeat(64)))),
        ("op", text("remove")),
        ("provider", text("passkey")),
    ])
    .into_bytes()
}

/// signin.md's largest legal sign-up claims: 24 of the longest key lines, 16 admin keys, 4 read keys and 4 recovery
/// keys, an audience of 187 bytes, the code's hash and a threshold of 15.
fn signup() -> Vec<u8> {
    // 8 + 63 + 1 + 38 + 5 = 115 bytes of service URL, which with the pin and a space is 187.
    let service = format!("https://{}.{}.test", "a".repeat(63), "b".repeat(38));
    object(&[
        ("admin_keys", list((0..16).map(longest_key_line))),
        (
            "aud",
            text(&format!("{service} sha256:{}", "ab".repeat(32))),
        ),
        ("code_hash", text(&format!("sha256:{}", "2d".repeat(32)))),
        ("read_keys", list((16..20).map(longest_key_line))),
        ("recovery_keys", list((20..24).map(longest_key_line))),
        ("threshold", "15".to_owned()),
    ])
    .into_bytes()
}

/// The costliest instance of each kind of block, with the reference decoder's charge for it. An empty list in a
/// document is a block of its own, which costs the reference 32 and this reader nothing, so it is left out of the
/// charge of the block that holds it.
fn blocks() -> Vec<Block> {
    let grant = object(&[("as", text("")), ("on", text("")), ("who", text(""))]);
    let agent = object(&[("key", text(""))]);
    let role = |extra: Option<String>| {
        let mut members = vec![("account", text(""))];
        members.extend(extra.map(|sudo_as| ("sudo_as", sudo_as)));
        let roles = map(1, |_| "r".to_owned(), |_| object(&members));
        small_policy(&[("roles", roles)])
    };
    let shortest = |i: usize| SHORTEST_NAMES[i].to_owned();
    vec![
        Block {
            // A struct of 456 bytes in the size class of 480, and 2 strings of 1 byte at 16 each.
            name: "the document itself, with both of its nested objects",
            base: None,
            doc: small_policy(&[
                (
                    "ca_host",
                    object(&[("name", text("a")), ("relay_key", text(""))]),
                ),
                ("services", object(&[("ca_pin", text("a"))])),
            ]),
            reference: 480 + 2 * 16,
        },
        Block {
            // The reference charges a string at its length once unescaped, which is a size class. Here the 15 plain
            // bytes are copied at capacity 15, and the escape doubles it to 30, which is the costliest string.
            name: "a string of 15 plain bytes and then 1 escape",
            base: Some(small_policy(&[])),
            doc: small_policy(&[("tenant", format!("\"{}\\n\"", "a".repeat(15)))]),
            reference: 16,
        },
        Block {
            // A slice header of 32, and arrays of 4, 8, 16 and 32 string headers of 16 bytes, with 32 for each.
            name: "a list of 32 empty strings",
            base: Some(small_policy(&[("hosts", r#"{"h":{}}"#.to_owned())])),
            doc: small_policy(&[("hosts", format!(r#"{{"h":{{"tags":{}}}}}"#, texts(32, "")))]),
            reference: 32 + (64 + 32) + (128 + 32) + (256 + 32) + (512 + 32),
        },
        Block {
            // A slice header of 32, and 1 array of 4 structs of 128 bytes with 32 more.
            name: "a list of 4 grants that write only their required fields",
            base: Some(small_policy(&[])),
            doc: small_policy(&[("grants", list((0..4).map(|_| grant.clone())))]),
            reference: 32 + 512 + 32,
        },
        Block {
            // A slice header of 32, 1 array of 4 entries of 48 bytes with 32 more, and 3 names of 1 byte at 16 each.
            name: "a map of 4 agents with the shortest names",
            base: Some(small_policy(&[])),
            doc: small_policy(&[("agents", map(4, shortest, |_| agent.clone()))]),
            reference: 32 + (192 + 32) + 3 * 16,
        },
        Block {
            // A slice header of 32, arrays of 4, 8 and 16 entries of 40 bytes in the size classes of 160, 320 and 704
            // with 32 for each, and 15 names of 1 byte at 16 each.
            name: "a map of 16 empty lists with the shortest names",
            base: Some(role(None)),
            doc: role(Some(map(16, shortest, |_| "[]".to_owned()))),
            reference: 32 + (160 + 32) + (320 + 32) + (704 + 32) + 15 * 16,
        },
    ]
}

#[test]
fn no_block_of_a_document_costs_more_than_the_ratio_of_the_bound_to_the_references() {
    let limits = Limits::GRANTS;
    for Block {
        name,
        base,
        doc,
        reference,
    } in blocks()
    {
        let here = charged(&doc, &POLICY, &limits)
            - base.map_or(0, |base| charged(&base, &POLICY, &limits));
        eprintln!(
            "{name}: charged {here}, by the reference {reference}, {} per thousand",
            here * 1000 / reference
        );
        assert!(
            here * REFERENCE_MAX_HELD <= reference * limits.max_held,
            "{name}: charged {here}, which is more than {} times the reference's {reference}",
            limits.max_held / REFERENCE_MAX_HELD
        );
    }
}

#[test]
fn the_largest_legal_documents_pass_their_memory_bound_with_room_to_spare() {
    let rows = [
        Row {
            name: "grants",
            doc: grants(),
            bytes: 3_395_182,
            fields: &GRANTS,
            limits: Limits::GRANTS,
        },
        Row {
            name: "policy",
            doc: policy(),
            bytes: 3_532_624,
            fields: &POLICY,
            limits: Limits::GRANTS,
        },
        Row {
            name: "policy of host roles at the reference's bound",
            doc: host_roles(),
            bytes: 1_449_502,
            fields: &POLICY,
            limits: Limits::GRANTS,
        },
        Row {
            name: "revocation",
            doc: revocation(),
            bytes: 7_067,
            fields: &REVOCATION,
            limits: Limits::REVOCATION,
        },
        Row {
            name: "key list",
            doc: key_list(),
            bytes: 66_824,
            fields: &KEY_LIST,
            limits: Limits::KEY_LIST,
        },
        Row {
            name: "sign-in method change",
            doc: signin_method(),
            bytes: 1_826,
            fields: &SIGNIN_METHOD,
            limits: SIGNIN_METHOD_LIMITS,
        },
        Row {
            name: "sign-up",
            doc: signup(),
            bytes: 47_625,
            fields: &SIGNUP,
            limits: SIGNUP_LIMITS,
        },
    ];
    for Row {
        name,
        doc,
        bytes,
        fields,
        limits,
    } in rows
    {
        assert_eq!(doc.len(), bytes, "{name}: its length");
        let held = charged(&doc, fields, &limits);
        eprintln!(
            "{name}: {} bytes, charged {held} of {}",
            doc.len(),
            limits.max_held
        );
        assert!(
            held <= limits.max_held / MARGIN_DENOMINATOR * MARGIN_NUMERATOR,
            "{name}: charged {held} of the bound {}",
            limits.max_held
        );
    }
}
