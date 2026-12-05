//! The account closure document (signin.md, "The account closure document"): the owner's admin keys sign it in the
//! namespace `tlmaccess-closure`, often on different devices, and the coordinator then deletes everything that it holds
//! for the tenant at once.
//!
//! The decoder signs only a closure of the head form that names this device's stored policy head, for this device's
//! tenant, inside its window of 1 to 300 seconds, of a head that can close. Every other closure is refused before any
//! prompt. The anchor form is always refused, because the coordinator refuses it at step 5 of "Checking a closure", and
//! because a device shows what a closure deletes from its own verified head, which a tenant with no head lacks.

use crate::canonical::{Field, Limits, Schema};
use crate::decoded::Decoded;
use crate::description::{Description, Detail};
use crate::document::{Document, decoded};
use crate::head::PolicyHead;
use crate::headline::{Line, reason_from};
use crate::names::{Audience, check_audience, check_hash, hash_text};
use crate::policy::describe::need::{Need, closure_need};
use crate::policy::describe::owner_devices;
use crate::policy::{Doc, Stored};
use crate::readauth::{TimeWords, Window, audience_details};
use crate::readauth_audience::hold_to;
use crate::refusal::Refusal;
use crate::request::Context;
use crate::show::{number, tenant_sentence};
use crate::sshsig::Request;
use crate::text::{Text, escape};

pub(crate) const NAMESPACE: &str = "tlmaccess-closure";

/// The most key fingerprints that the anchor form holds.
const MAX_ANCHOR_KEYS: usize = 16;

// The fields of each form of the closure object, in the ascending key order that canonical-form.md requires. Each
// form's reader refuses the other's fields, so a document that holds both forms or neither reads as neither.
static HEAD_FIELDS: [Field; 5] = [
    Field::required("aud", Schema::Str),
    Field::required("exp", Schema::Int),
    Field::required("head", Schema::Str),
    Field::required("iat", Schema::Int),
    Field::required("version", Schema::Uint),
];
static ANCHOR_FIELDS: [Field; 4] = [
    Field::required(
        "anchor",
        Schema::list_at_most(&Schema::Str, MAX_ANCHOR_KEYS),
    ),
    Field::required("aud", Schema::Str),
    Field::required("exp", Schema::Int),
    Field::required("iat", Schema::Int),
];

/// At most 2,048 bytes, and the caps of a revocation record for the rest (signin.md, "The closure object").
const LIMITS: Limits = Limits {
    max_bytes: 2 << 10,
    ..Limits::REVOCATION
};

/// The closure's fixed form in signer.md "Approval headlines", which names what the touch does to the account rather
/// than the namespace, because it is the 1 approval that deletes everything the account holds.
const HEADLINE: &str = "Close your account and delete everything in it";
const KIND: &str = "Account closure";

const AUDIENCE_WHY: &str = "the audience is not a tenant, a service URL and a pin";
const HEAD_WHY: &str = "the head is not sha256: and 64 lower-case hexadecimal digits";
const ANCHOR_WHY: &str = "the closure names the account's anchor and no policy head, so publish your first policy on this device, then close the account";
const NO_POLICY_WHY: &str =
    "this device holds no policy, so it can't show what the closure deletes";
const STALE_WHY: &str =
    "the closure names another policy head than the stored one, so it no longer applies";
const CANNOT_CLOSE_WHY: &str = "no closure of the stored policy can pass, because it has fewer admin keys that are neither recovery keys nor key files than its threshold, so add a device first";

/// The clock's refusals in the words of a closure.
static CLOSURE_WORDS: TimeWords = TimeWords {
    ahead: "the closure starts more than 30 seconds from now",
    ended: "the closure has already ended",
};

/// The words before each count of what the stored head holds.
const HOLDS: &str = "Your policy holds ";

/// What every closure deletes, and what it leaves behind, which signin.md has the owner see before the touch ("Signing
/// a closure").
const WARNINGS: [&str; 3] = [
    "Everything that the coordination service holds for the account is deleted at once, and it can't be undone",
    "Each sign-in identity becomes free for a new sign-up",
    "Servers keep the access that they hold, because nothing tells them, so remove each server first",
];

/// Reads `message` as the head form. A document that the head form's reader refuses and the anchor form's reads is
/// refused with the sentence that tells the owner what to do, and any other is refused as the head form's reader
/// refuses it.
fn read(message: &[u8]) -> Result<Document, Refusal> {
    Document::read(NAMESPACE, message, &LIMITS, &HEAD_FIELDS).map_err(
        |refusal| match Document::read(NAMESPACE, message, &LIMITS, &ANCHOR_FIELDS) {
            Ok(anchor) => anchor.refuse(ANCHOR_WHY),
            Err(_) => refusal,
        },
    )
}

/// The claims of a head-form document that has been read under its schema.
struct Claims<'a> {
    aud: &'a str,
    exp: i64,
    head: &'a str,
    iat: i64,
    version: u64,
}

impl<'a> Claims<'a> {
    fn of(document: &'a Document) -> Result<Self, Refusal> {
        Ok(Self {
            aud: document.string("aud")?,
            exp: document.int("exp")?,
            head: document.string("head")?,
            iat: document.int("iat")?,
            version: document.uint("version")?,
        })
    }

    /// Holds the claims to their grammars and to the [`Window`]. The refusal is the sentence of the first claim that
    /// fails, and it never holds a claim.
    fn check(&self, context: &Context) -> Result<(Audience<'a>, Window), &'static str> {
        let audience = check_audience(self.aud).map_err(|_| AUDIENCE_WHY)?;
        check_hash(self.head).map_err(|_| HEAD_WHY)?;
        let window = Window::times(context, self.iat, self.exp, &CLOSURE_WORDS)?;
        Ok((audience, window))
    }

    /// Whether the closure names `head`, by its version and its Hash, which is step 5 of "Checking a closure".
    fn names(&self, head: &PolicyHead) -> bool {
        head.version() == self.version && head.is_named_by(Some(self.head))
    }
}

/// Describes a closure of this device's stored policy head, and signs the preimage of exactly that document.
///
/// The headlines are the fixed form, then what the head holds and what every closure deletes and leaves. The tenant and
/// the head that the closure closes are open under them, and the details hold what the closure needs, the audience
/// split into its parts and the times.
///
/// A closure is the 1 exception to #1700's placement, which puts counts in the details: signin.md "Signing a closure"
/// says that a device MUST show the counts and the warnings before the touch, and a helper may keep the details closed,
/// so they are headlines (access PR 1761). The same section has the device show the
/// account's creation time and its sign-in methods too, which neither the signed bytes nor the head hold, and the
/// decoder holds no state. Principal accepted the split: the decoder shows only what its own head and the signed bytes
/// hold, and the app and `tilism account close` show the creation time and the sign-in methods before the prompt,
/// marked as the coordination service's word (AC-1e).
///
/// # Errors
///
/// [`Refusal::Malformed`] with a fixed sentence for a document or a claim that breaks a rule of signin.md, for the
/// anchor form, for a device with no stored policy, for an audience of another tenant than this device's, for a head
/// other than the stored one, and for a stored head that can't close. [`Refusal::StoredPolicy`] for a stored policy
/// that is not what its head says.
pub(crate) fn describe(context: &Context, request: &Request<'_>) -> Result<Decoded, Refusal> {
    let document = read(request.message)?;
    let claims = Claims::of(&document)?;
    let (audience, window) = claims.check(context).map_err(|why| document.refuse(why))?;
    let stored = context
        .policy
        .as_ref()
        .ok_or_else(|| document.refuse(NO_POLICY_WHY))
        .and_then(Stored::open)?;
    // A closure shows the tenant open whether or not it is held, because it deletes the whole account.
    let _held = hold_to(context, Some(&stored), &document, audience.tenant)?;
    if !claims.names(stored.head()) {
        return Err(document.refuse(STALE_WHY));
    }
    let need = closure_need(stored.doc()).ok_or_else(|| document.refuse(CANNOT_CLOSE_WHY))?;

    let headlines = headlines(stored.doc());
    let description = Description::new(
        reason_from(&headlines),
        Text::fixed(KIND),
        headlines,
        Some(open_values(audience.tenant, stored.head())),
        details(need, audience, window),
    )?;
    Ok(decoded(NAMESPACE, request, description))
}

/// The fixed form first, so that it gives the OS prompt's reason, then how many servers, agents and owner devices the
/// head holds, then the warnings.
fn headlines(doc: &Doc) -> Vec<Line> {
    let counts = [
        Line::counted(doc.hosts.len(), "server", "servers"),
        Line::counted(doc.agents.len(), "agent", "agents"),
        Line::counted(owner_devices(doc), "owner device", "owner devices"),
    ];
    let mut lines = vec![Line::fixed(HEADLINE)];
    lines.extend(
        counts
            .into_iter()
            .map(|count| Line::join([Line::fixed(HOLDS), count])),
    );
    lines.extend(WARNINGS.map(Line::fixed));
    lines
}

/// The values that the owner compares: the tenant, which tells the owner's account from an attacker's that lists the
/// owner's keys (signer.md, "Approval headlines", item 5 of the open values), and the version and the Hash of the head
/// that the closure closes, which the owner's other devices show for the same head.
fn open_values(tenant: &str, head: &PolicyHead) -> Text {
    Text::join([
        tenant_sentence(tenant),
        Text::fixed(" This closes policy version "),
        number(head.version()),
        Text::fixed(" ("),
        escape(&hash_text(head.hash())),
        Text::fixed(")."),
    ])
}

/// What the closure needs first, then the audience split into its parts and the times.
fn details(need: Need, audience: Audience<'_>, window: Window) -> Vec<Detail> {
    let mut rows = vec![Detail::labelled(
        "signatures needed",
        Text::join([
            need.text(),
            Text::fixed(" that are neither recovery keys nor key files"),
        ]),
    )];
    rows.extend(audience_details(audience));
    rows.extend(window.details());
    rows
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::{Path, PathBuf};

    use sha2::{Digest, Sha256};

    use super::*;
    use crate::canonical::{Object, read as read_canonical};
    use crate::follow::Anchor;
    use crate::key_line::KeyLine;
    use crate::request::KeyRole;

    /// The coordinator's clock of the closure family (testvectors/README.md, "The closure family").
    const CLOCK: i64 = 1_800_000_000;
    /// The family's tenant, which is the tenant of the signer family's chain too.
    const TENANT: &str = "0b9c7a0e-5d41-4c1e-9a3b-2f6d8e1c4a77";
    /// The signer family's case whose baseline and policy are versions 1 and 2 of 1 chain of `TENANT`.
    const CHAIN_CASE: &str = "sign-message-accept-policy-next";
    /// The head that the case `closure-refuse-previous-head` names, the version before the family's stored head.
    const CORPUS_PREVIOUS_VERSION: u64 = 6;

    /// The open values of a closure of the chain's version 2, as [`closable`] records its laptop key.
    const CLOSES_VERSION_2: &str = "Your account's tenant is 0b9c7a0e. This closes policy version 2 (sha256:0b421b3a270137f372b2d2a25073c6fc37b16eb9b240dc8a968f7b431820b110).";
    /// The headlines of a closure of the chain's version 2: the fixed form, what that head holds and the warnings.
    const VERSION_2_HEADLINES: [&str; 7] = [
        "Close your account and delete everything in it",
        "Your policy holds 1 server",
        "Your policy holds 0 agents",
        "Your policy holds 1 owner device",
        "Everything that the coordination service holds for the account is deleted at once, and it can't be undone",
        "Each sign-in identity becomes free for a new sign-up",
        "Servers keep the access that they hold, because nothing tells them, so remove each server first",
    ];
    /// The first row of the details of a closure of the chain's version 2, before the audience and the times: the laptop's
    /// key is its 1 closing key, because the tablet's is a key file.
    const VERSION_2_NEED: (&str, &str) = (
        "signatures needed",
        "1 of 1 admin keys that are neither recovery keys nor key files",
    );
    const AUDIENCE_AND_TIMES: [&str; 7] = [
        "service",
        "tenant",
        "pin",
        "signed by",
        "issued",
        "expires",
        "lifetime",
    ];

    #[derive(Clone, Copy)]
    enum Want {
        /// Signed, with these open values.
        Described(&'static str),
        /// Refused before any prompt with exactly this sentence.
        Refused(&'static str),
        /// Refused by the reader of the closure object, in the reader's words.
        Unreadable,
    }

    /// What the decoder makes of each case of the closure family.
    const CORPUS: [(&str, Want); 7] = [
        ("closure-accept-head", Want::Described(CLOSES_VERSION_2)),
        ("closure-refuse-anchor", Want::Refused(ANCHOR_WHY)),
        ("closure-refuse-both-forms", Want::Unreadable),
        (
            "closure-refuse-life-301",
            Want::Refused("the lifetime is not 1 to 300 seconds"),
        ),
        (
            "closure-refuse-other-tenant",
            Want::Refused("the audience is for another tenant than this device's"),
        ),
        ("closure-refuse-previous-head", Want::Refused(STALE_WHY)),
        ("closure-refuse-unknown-field", Want::Unreadable),
    ];

    struct Row {
        name: String,
        context: Context,
        message: String,
        want: Want,
    }

    fn corpus(path: &str) -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../../testvectors")
            .join(path)
    }

    fn bytes(path: &str) -> Vec<u8> {
        fs::read(corpus(path)).unwrap_or_else(|err| panic!("{path}: {err}"))
    }

    fn text(path: &str) -> String {
        String::from_utf8(bytes(path)).unwrap_or_else(|err| panic!("{path}: {err}"))
    }

    fn head(version: u64, document: Vec<u8>) -> PolicyHead {
        PolicyHead::new(version, &Sha256::digest(&document), document).expect("a 32-byte hash")
    }

    /// The real chain that plays the family's heads: the baseline of `CHAIN_CASE` is version 1, and the policy that its
    /// stdin signs, after the 4-byte length and the preimage, is version 2, whose `previous` is version 1's Hash.
    fn chain() -> (PolicyHead, PolicyHead) {
        let stdin = bytes(&format!("signer/stdin/{CHAIN_CASE}.bin"));
        let length = u32::from_be_bytes(stdin[..4].try_into().expect("4 bytes"));
        let preimage = usize::try_from(length).expect("a length that fits");
        let previous = head(1, bytes(&format!("signer/baseline/{CHAIN_CASE}.bin")));
        (previous, head(2, stdin[4 + preimage..].to_vec()))
    }

    /// `stored` with its laptop's admin key recorded as `se`. The chain's policy holds 2 key files, which no closure
    /// counts (signin.md, "What a closure needs"), so the family's cases close a head whose laptop key is the 1 closing
    /// key at its threshold of 1, and the tablet stays a key file.
    fn closable(stored: &PolicyHead) -> PolicyHead {
        let document = String::from_utf8(stored.document().to_vec())
            .expect("a policy is text")
            .replacen(
                r#""kind":"software","label":"laptop""#,
                r#""kind":"se","label":"laptop""#,
                1,
            );
        head(stored.version(), document.into_bytes())
    }

    /// The family's stored head, as `stored/head.json` gives it.
    fn corpus_stored() -> (String, u64) {
        static FIELDS: [Field; 2] = [
            Field::required("head", Schema::Str),
            Field::required("version", Schema::Uint),
        ];
        let stored = read_canonical(
            text("closure/stored/head.json").as_bytes(),
            &LIMITS,
            &FIELDS,
        )
        .expect("the stored head");
        (
            stored.string("head").expect("head").to_owned(),
            stored.uint("version").expect("version"),
        )
    }

    /// The string that the field `name` of the 1-line JSON `message` holds, when it has the field.
    fn field<'m>(message: &'m str, name: &str) -> Option<&'m str> {
        let (_, rest) = message.split_once(&format!(r#""{name}":""#))?;
        rest.split_once('"').map(|(value, _)| value)
    }

    /// `message` with the head that it names moved onto the real chain: the family's stored head onto `stored`, and
    /// any other head, which is the version before it, onto `previous`. A message that names no head is unchanged.
    fn onto(message: &str, stored: &PolicyHead, previous: &PolicyHead) -> String {
        let Some(named) = field(message, "head") else {
            return message.to_owned();
        };
        let (corpus_head, corpus_version) = corpus_stored();
        let (version, to) = if named == corpus_head {
            (corpus_version, stored)
        } else {
            (CORPUS_PREVIOUS_VERSION, previous)
        };
        let moved = message.replacen(named, &hash_text(to.hash()), 1).replacen(
            &format!(r#""version":{version}}}"#),
            &format!(r#""version":{}}}"#, to.version()),
            1,
        );
        assert!(
            moved.ends_with(&format!(r#""version":{}}}"#, to.version())),
            "{message} names no version {version}"
        );
        moved
    }

    fn context(now: i64) -> Context {
        let key = KeyLine::parse(text("keys/ecdsa-p256.pub").trim()).expect("the helper's key");
        Context::new(KeyRole::Admin, &key, now)
    }

    /// The path of the file of `role` of a case of the closure family.
    fn file<'c>(case: &'c Object, role: &str) -> &'c str {
        case.map("files")
            .expect("files")
            .iter()
            .find(|(name, _)| name == role)
            .and_then(|(_, path)| path.as_str().ok())
            .unwrap_or_else(|| panic!("a case has no {role}"))
    }

    /// The cases of the closure family, each on a device that holds what its `stored` file says: the stored head, or
    /// only an anchor of the tenant for a tenant with no head.
    fn corpus_rows(stored: &PolicyHead, previous: &PolicyHead) -> Vec<Row> {
        static CASE: [Field; 5] = [
            Field::required("files", Schema::map(&Schema::Str)),
            Field::required("id", Schema::Str),
            Field::optional("reason", Schema::Str),
            Field::required("source", Schema::Str),
            Field::required("want", Schema::Str),
        ];
        static CASES: [Field; 1] = [Field::required(
            "cases",
            Schema::list(&Schema::Object(&CASE)),
        )];
        let limits = Limits {
            max_bytes: 1 << 16,
            ..Limits::REVOCATION
        };
        let manifest = read_canonical(text("closure/manifest.json").as_bytes(), &limits, &CASES)
            .expect("the manifest");
        let cases = manifest.list("cases").expect("cases");
        let ids: Vec<&str> = cases
            .iter()
            .map(|case| {
                case.as_object()
                    .and_then(|case| case.string("id"))
                    .expect("an id")
            })
            .collect();
        let named: Vec<&str> = CORPUS.iter().map(|(id, _)| *id).collect();
        assert_eq!(
            ids, named,
            "the table names every case of the family, in order"
        );
        cases
            .iter()
            .zip(CORPUS)
            .map(|(case, (id, want))| {
                let case = case.as_object().expect("a case");
                let message = text(&format!("closure/{}", file(case, "msg")));
                let context = if file(case, "stored") == "stored/anchor.json" {
                    let anchor =
                        Anchor::new(TENANT, stored.version(), stored.hash()).expect("an anchor");
                    context(CLOCK).with_anchor(anchor)
                } else {
                    context(CLOCK).with_policy(stored.clone())
                };
                Row {
                    name: id.to_owned(),
                    context,
                    message: onto(&message, stored, previous),
                    want,
                }
            })
            .collect()
    }

    /// The rows of the guards that no case of the family holds, each on the family's accept case.
    fn guard_rows(stored: &PolicyHead, previous: &PolicyHead) -> Vec<Row> {
        let accept = text("closure/msg/closure-accept-head.json");
        // Version 2 at a threshold of 2 with the tablet's key a recovery key, so 1 admin key can close it.
        let short = String::from_utf8(stored.document().to_vec())
            .expect("a policy is text")
            .replacen(r#""admin_threshold":1"#, r#""admin_threshold":2"#, 1)
            .replacen(
                r#""kind":"software","label":"tablet""#,
                r#""kind":"recovery","label":"tablet""#,
                1,
            );
        let short = head(2, short.into_bytes());
        // Version 2 at a threshold of 2, whose tablet key is a key file, so only the laptop's key can close it.
        let key_file = String::from_utf8(stored.document().to_vec())
            .expect("a policy is text")
            .replacen(r#""admin_threshold":1"#, r#""admin_threshold":2"#, 1);
        let key_file = head(2, key_file.into_bytes());
        let moved = onto(&accept, stored, previous);
        let named = field(&moved, "head").expect("the accept case names a head");
        let on_stored = |message: String, want: Want, name: &str| Row {
            name: name.to_owned(),
            context: context(CLOCK).with_policy(stored.clone()),
            message,
            want,
        };
        vec![
            Row {
                name: "a closure whose exp is the clock".to_owned(),
                context: context(CLOCK + 300).with_policy(stored.clone()),
                message: moved.clone(),
                want: Want::Refused("the closure has already ended"),
            },
            Row {
                name: "a closure whose iat is 31 seconds after the clock".to_owned(),
                context: context(CLOCK - 31).with_policy(stored.clone()),
                message: moved.clone(),
                want: Want::Refused("the closure starts more than 30 seconds from now"),
            },
            on_stored(
                moved.replacen(" https://coordinator.example.com:8443", "", 1),
                Want::Refused(AUDIENCE_WHY),
                "an audience with no service URL",
            ),
            on_stored(
                moved.replacen(named, &named.to_uppercase(), 1),
                Want::Refused(HEAD_WHY),
                "a head in upper case",
            ),
            on_stored(
                moved.replacen(r#""version":2}"#, r#""version":3}"#, 1),
                Want::Refused(STALE_WHY),
                "the stored head's hash at another version",
            ),
            Row {
                name: "a head that has 1 admin key besides its recovery key at a threshold of 2"
                    .to_owned(),
                context: context(CLOCK).with_policy(short.clone()),
                message: onto(&accept, &short, previous),
                want: Want::Refused(CANNOT_CLOSE_WHY),
            },
            Row {
                name: "a head that has 1 admin key besides a key file at a threshold of 2"
                    .to_owned(),
                context: context(CLOCK).with_policy(key_file.clone()),
                message: onto(&accept, &key_file, previous),
                want: Want::Refused(CANNOT_CLOSE_WHY),
            },
            Row {
                name: "a device with no stored policy and no anchor".to_owned(),
                context: context(CLOCK),
                message: onto(&accept, stored, previous),
                want: Want::Refused(NO_POLICY_WHY),
            },
        ]
    }

    /// Why `got` is not `want`, or `None` when it is. A description must hold exactly the headlines of the chain's
    /// version 2, so that no count or warning leaves them, and exactly its need, audience and time rows in the details,
    /// so that none moves there. It must hold the open values, and show the audience's service only in its row, since a
    /// requester writes the service.
    fn mismatch(message: &str, got: Result<Decoded, Refusal>, want: Want) -> Option<String> {
        match (got, want) {
            (Ok(decoded), Want::Described(change)) => {
                let description = decoded.description();
                let service = field(message, "aud")
                    .and_then(|aud| check_audience(aud).ok())
                    .map_or("", |audience| audience.service);
                let details: Vec<(&str, &str)> = description
                    .details()
                    .iter()
                    .map(|detail| (detail.label(), detail.value()))
                    .collect();
                let (own, rest) = details.split_at(1.min(details.len()));
                let labels: Vec<&str> = rest.iter().map(|(label, _)| *label).collect();
                let checks = [
                    description.headlines() == VERSION_2_HEADLINES,
                    description.reason() == "close your account and delete everything in it",
                    description.kind() == KIND,
                    description.change() == Some(change),
                    own == [VERSION_2_NEED],
                    labels == AUDIENCE_AND_TIMES,
                    details.contains(&("service", service)),
                    !service.is_empty()
                        && ![description.reason(), description.kind()]
                            .into_iter()
                            .chain(description.headlines())
                            .chain(description.change())
                            .any(|shown| shown.contains(service)),
                    decoded.to_sign().len() == 1,
                ];
                checks
                    .iter()
                    .any(|held| !held)
                    .then(|| format!("{checks:?} of {description:?}"))
            }
            (Err(Refusal::Malformed { namespace, why }), Want::Refused(sentence))
                if namespace == NAMESPACE && why == sentence =>
            {
                None
            }
            (Err(Refusal::Malformed { namespace, .. }), Want::Unreadable)
                if namespace == NAMESPACE =>
            {
                None
            }
            (got, _) => Some(format!("{got:?}")),
        }
    }

    #[test]
    fn a_closure_is_signed_only_for_the_stored_head_of_this_tenant_inside_its_window_and_every_other_is_refused()
     {
        let (previous, stored) = chain();
        let stored = closable(&stored);
        let rows = corpus_rows(&stored, &previous)
            .into_iter()
            .chain(guard_rows(&stored, &previous));
        let failures: Vec<String> = rows
            .filter_map(|row| {
                let request = Request {
                    namespace: NAMESPACE,
                    preimage: b"preimage",
                    message: row.message.as_bytes(),
                };
                mismatch(&row.message, describe(&row.context, &request), row.want)
                    .map(|why| format!("{}: {why}", row.name))
            })
            .collect();
        assert!(failures.is_empty(), "{}", failures.join("\n"));
    }
}
