//! The sign-up claims (signin.md, "The sign-up claims object"): every admin key of a new account's anchor signs them in
//! the namespace `tlmaccess-signup`, so that the coordination service makes the account only with keys whose holder
//! signed for that service, that sign-up code and that whole anchor.
//!
//! The decoder checks every rule of the object and of the anchor (signin.md, "The sign-up claims object", and rule 3 of
//! "A tenant's first document" in policydoc.md with that section's rule for an anchor's read keys), and that the key of
//! this call is 1 of `admin_keys`. The claims name no tenant and hold no time, so there is no tenant to hold and no
//! clock to check: the code's 60 seconds and its single spend are the coordinator's (signin.md, "The sign-up code").

use crate::canonical::{Field, Limits, Schema};
use crate::decoded::Decoded;
use crate::description::{Description, Detail};
use crate::document::{
    Claimed, Document, MAX_KEYS, MAX_RECOVERY_KEYS, READ_KEY_TYPES, decoded, require_type,
    threshold_fits,
};
use crate::headline::{Class, Headline, Line, order};
use crate::key_line::KeyLine;
use crate::names::{SignupAudience, check_hash, check_signup_audience};
use crate::refusal::Refusal;
use crate::request::Context;
use crate::show::{by_count, joined};
use crate::sshsig::Request;
use crate::text::{Text, escape};

pub(crate) const NAMESPACE: &str = "tlmaccess-signup";

/// The most read keys of an anchor (policydoc.md, "A tenant's first document"), which no other document caps at 4.
const MAX_ANCHOR_READ_KEYS: usize = 4;

/// The fields of the sign-up claims, in the ascending key order that canonical-form.md requires, every one required.
pub static FIELDS: [Field; 6] = [
    Field::required("admin_keys", Schema::list_at_most(&Schema::Str, MAX_KEYS)),
    Field::required("aud", Schema::Str),
    Field::required("code_hash", Schema::Str),
    Field::required(
        "read_keys",
        Schema::list_at_most(&Schema::Str, MAX_ANCHOR_READ_KEYS),
    ),
    Field::required(
        "recovery_keys",
        Schema::list_at_most(&Schema::Str, MAX_RECOVERY_KEYS),
    ),
    Field::required("threshold", Schema::Uint),
];

/// signin.md's caps: 49,152 bytes, a depth of 2, 6 entries and at most 16 in an array, 31 values, and strings of 2,048
/// bytes, which hold a key line of 1,024 bytes whose every byte JSON escapes, as [`Limits::KEY_LIST`]'s do. The memory
/// bound is the smallest multiple of 16 KiB that holds the largest legal object within 3/4 of it, the key list's margin,
/// and `tests/largest.rs` fails when that object costs more.
pub const LIMITS: Limits = Limits {
    max_bytes: 48 << 10,
    max_depth: 2,
    max_key: 13,
    max_string: 2048,
    max_entries: 16,
    max_values: 31,
    max_held: 48 << 10,
};

const ADMIN_KEYS_WHY: &str = "an admin key is not exactly 1 public key in its 1 spelling";
const READ_KEYS_WHY: &str = "a read key is not exactly 1 public key in its 1 spelling";
const RECOVERY_KEYS_WHY: &str = "a recovery key is not exactly 1 public key in its 1 spelling";
const AUDIENCE_WHY: &str = "the audience is not a service URL and a pin";
const CODE_HASH_WHY: &str = "the code_hash is not sha256: and 64 lower-case hexadecimal digits";
const NO_READ_KEY_WHY: &str = "the anchor has no read key, and it needs 1 to 4";
const NO_RECOVERY_KEY_WHY: &str = "the anchor has no recovery key, and it needs 1 to 4";
const THRESHOLD_WHY: &str =
    "the threshold is not from 1 to the number of admin keys, and at most 15";
const READ_TYPE_WHY: &str = "a read key is not an ssh-ed25519 or ecdsa-sha2-nistp256 key";
const ONE_SECRET_WHY: &str = "2 of the admin keys and read keys are 1 key, and a key has 1 role";
const RECOVERY_TWICE_WHY: &str = "2 of the recovery keys are 1 key";
const RECOVERY_TWIN_WHY: &str =
    "a recovery key shares an admin key's identity and is not that admin key";
const RECOVERY_READ_WHY: &str = "a recovery key shares a read key's identity, and a key has 1 role";
const NOT_ADMIN_WHY: &str = "this key is not an admin key of the account that the sign-up makes";

/// The role that an array of the claims gives its keys, as a sentence starts it and as a row of the details names it.
struct Role {
    sentence: &'static str,
    label: &'static str,
}

static ADMIN: Role = Role {
    sentence: "Admin key ",
    label: "admin key",
};
static READ: Role = Role {
    sentence: "Read key ",
    label: "read key",
};
static RECOVERY: Role = Role {
    sentence: "Recovery key ",
    label: "recovery key",
};

/// The claims, once every rule of the object and of the anchor holds.
struct Claims<'a> {
    admin_keys: Vec<KeyLine>,
    audience: SignupAudience<'a>,
    code_hash: &'a str,
    read_keys: Vec<KeyLine>,
    recovery_keys: Vec<KeyLine>,
    threshold: u64,
}

impl<'a> Claims<'a> {
    /// Reads the claims of `document` and holds them to signin.md's rules and the anchor's.
    fn read(document: &'a Document) -> Result<Self, Refusal> {
        let admin_keys = document.key_lines("admin_keys", ADMIN_KEYS_WHY)?;
        let audience = check_signup_audience(document.string("aud")?)
            .map_err(|_| document.refuse(AUDIENCE_WHY))?;
        let code_hash = document.name("code_hash", check_hash, CODE_HASH_WHY)?;
        let read_keys = document.key_lines("read_keys", READ_KEYS_WHY)?;
        let recovery_keys = document.key_lines("recovery_keys", RECOVERY_KEYS_WHY)?;
        // The reader takes a required `[]`, and the caps are only upper bounds, so the lower bounds of signin.md's table
        // are held here. An empty `admin_keys` fails the threshold, whose range is then empty.
        if read_keys.is_empty() {
            return Err(document.refuse(NO_READ_KEY_WHY));
        }
        if recovery_keys.is_empty() {
            return Err(document.refuse(NO_RECOVERY_KEY_WHY));
        }
        let threshold = document.uint("threshold")?;
        if !threshold_fits(threshold, admin_keys.len()) {
            return Err(document.refuse(THRESHOLD_WHY));
        }
        let claims = Self {
            admin_keys,
            audience,
            code_hash,
            read_keys,
            recovery_keys,
            threshold,
        };
        claims.check_keys().map_err(|why| document.refuse(why))?;
        Ok(claims)
    }

    /// The anchor's rules of its keys, each by its owner as the policy reader calls it: no 2 admin or read keys of 1
    /// identity and read keys of the read key types (policydoc.md rules 2 and 3), and no 2 recovery keys of 1 identity,
    /// none outside `admin_keys` sharing an admin key's or a read key's identity (signin.md, "The sign-up claims
    /// object").
    fn check_keys(&self) -> Result<(), &'static str> {
        let mut claimed = Claimed::default();
        for key in &self.admin_keys {
            claimed
                .claim("an admin key", key)
                .map_err(|_| ONE_SECRET_WHY)?;
        }
        for key in &self.read_keys {
            require_type("a read key", key, &READ_KEY_TYPES).map_err(|_| READ_TYPE_WHY)?;
            claimed
                .claim("a read key", key)
                .map_err(|_| ONE_SECRET_WHY)?;
        }
        let mut recovery = Claimed::default();
        for key in &self.recovery_keys {
            recovery
                .claim("a recovery key", key)
                .map_err(|_| RECOVERY_TWICE_WHY)?;
            // A recovery key that is an admin key's identity is that admin key, byte for byte, or it is a FIDO twin
            // outside `admin_keys`, which the first document would hold beside the admin key as 2 keys of 1 identity.
            let twin = self
                .admin_keys
                .iter()
                .any(|admin| admin.identity() == key.identity() && admin.wire() != key.wire());
            if twin {
                return Err(RECOVERY_TWIN_WHY);
            }
            // A read key is no admin key, so this recovery key stands outside `admin_keys`, and the first document would
            // hold 1 key in 2 places, which its key list refuses (policydoc.md, "The rules of the key list").
            if self
                .read_keys
                .iter()
                .any(|read| read.identity() == key.identity())
            {
                return Err(RECOVERY_READ_WHY);
            }
        }
        Ok(())
    }

    /// Every key of the claims, in the order of the 3 arrays, each with the role that its array gives it. A key in both
    /// `admin_keys` and `recovery_keys` holds both roles, so it is listed in both.
    fn keys(&self) -> impl Iterator<Item = (&'static Role, &KeyLine)> {
        fn of<'k>(
            role: &'static Role,
            keys: &'k [KeyLine],
        ) -> impl Iterator<Item = (&'static Role, &'k KeyLine)> {
            keys.iter().map(move |key| (role, key))
        }
        of(&ADMIN, &self.admin_keys)
            .chain(of(&READ, &self.read_keys))
            .chain(of(&RECOVERY, &self.recovery_keys))
    }
}

/// Describes the sign-up claims by signer.md's fixed form, "Make a new account with <N> admin keys", with every key's
/// fingerprint open beside it (signer.md, "Approval headlines", item 2 of the open values), and signs the preimage of
/// exactly those claims. The threshold and the counts are in the details, because no rule asks the owner to compare
/// them, and so are each key's type and comment, which no headline holds.
///
/// # Errors
///
/// [`Refusal::Malformed`] for claims that break a rule of signin.md or of the anchor, and for claims whose
/// `admin_keys` don't hold the key of this call, which only an admin key of the anchor may sign with (signin.md, "The
/// sign-up claims object").
pub(crate) fn describe(context: &Context, request: &Request<'_>) -> Result<Decoded, Refusal> {
    let document = Document::read(NAMESPACE, request.message, &LIMITS, &FIELDS)?;
    let claims = Claims::read(&document)?;
    // A device that signs claims naming keys other than its own would anchor a tenant with keys that it doesn't hold.
    if !claims
        .admin_keys
        .iter()
        .any(|key| key.wire() == context.key.wire())
    {
        return Err(document.refuse(NOT_ADMIN_WHY));
    }

    let admins = claims.admin_keys.len();
    let line = Line::join([
        Line::fixed("Make a new account with "),
        Line::counted(admins, "admin key", "admin keys"),
    ]);
    let headline = Headline::new(
        "admin_keys",
        Line::fixed("account"),
        0,
        Some(Class::Widens),
        line,
    );
    let headlines = order(Vec::new(), vec![vec![headline]], Vec::new());
    let open = joined(
        " ",
        claims.keys().map(|(role, key)| {
            Text::join([
                Text::fixed(role.sentence),
                escape(&key.fingerprint()),
                Text::fixed("."),
            ])
        }),
    );
    let description = Description::new(
        headlines.reason(),
        Text::fixed("Sign-up"),
        headlines.into_lines(),
        Some(open),
        details(&claims, admins),
    )?;
    Ok(decoded(NAMESPACE, request, description))
}

/// The coordination service and its pin, the code's hash, the threshold, and each key with its type and comment.
fn details(claims: &Claims<'_>, admins: usize) -> Vec<Detail> {
    let mut rows = vec![
        Detail::labelled("service", escape(claims.audience.service)),
        Detail::labelled("pin", escape(claims.audience.pin)),
        Detail::labelled("code hash", escape(claims.code_hash)),
        Detail::labelled(
            "threshold",
            Text::join([
                escape(&claims.threshold.to_string()),
                Text::fixed(" of "),
                escape(&admins.to_string()),
                Text::fixed(" "),
                Text::fixed(by_count(&admins, "admin key", "admin keys")),
            ]),
        ),
    ];
    rows.extend(claims.keys().map(|(role, key)| {
        Detail::labelled(
            role.label,
            Text::join([
                escape(&key.fingerprint()),
                Text::fixed(", "),
                Text::fixed(key.key_type().name()),
                Text::fixed(", "),
                key.comment()
                    .map_or_else(|| Text::fixed("no comment"), escape),
            ]),
        )
    }));
    rows
}
