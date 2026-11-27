//! The read and call tokens (readauth.md): the owner's tool signs the document `D` of a token in the namespace
//! `tlmaccess-read` or `tlmaccess-call`, and the coordination service reads the token for 5 minutes at most.
//!
//! The decoder checks every claim that the bytes settle: the document's own rules, the grammars of the audience, the
//! procedure and the body hash, the lifetime of 1 to 300 seconds, that the `key` claim names this call's own key, and
//! that the token is neither over nor more than 30 seconds from starting by the helper's clock. The read key signs
//! with no prompt, so the owner reads no time for it, and the clock is the only bound on how far ahead it signs. The
//! audience is held to this device's tenant by `readauth_audience`.

use crate::canonical::{Field, Limits, Schema};
use crate::decoded::Decoded;
use crate::description::{Description, Detail};
use crate::document::{Document, decoded};
use crate::names::{Audience, check_audience, check_hash, check_procedure};
use crate::readauth_audience::hold;
use crate::refusal::Refusal;
use crate::request::Context;
use crate::sshsig::Request;
use crate::text::{Text, escape};
use crate::utc::{self, signed_moment};

pub(crate) const READ_NAMESPACE: &str = "tlmaccess-read";
pub(crate) const CALL_NAMESPACE: &str = "tlmaccess-call";

/// The longest lifetime of a token, `exp` less `iat`, in seconds.
const MAX_LIFETIME: i64 = 300;

/// How many seconds ahead of the clock a token may start, which is the verifier's own bound.
const MAX_AHEAD: i64 = 30;

// The fields of each document, in the ascending key order that canonical-form.md requires. A call token has the
// fields of a read token and `body`, so each kind is refused by the other's reader.
static READ_FIELDS: [Field; 5] = [
    Field::required("aud", Schema::Str),
    Field::required("exp", Schema::Int),
    Field::required("iat", Schema::Int),
    Field::required("key", Schema::Str),
    Field::required("proc", Schema::Str),
];
static CALL_FIELDS: [Field; 6] = [
    Field::required("aud", Schema::Str),
    Field::required("body", Schema::Str),
    Field::required("exp", Schema::Int),
    Field::required("iat", Schema::Int),
    Field::required("key", Schema::Str),
    Field::required("proc", Schema::Str),
];

/// The caps of a document of `fields` entries and at most `max_bytes` bytes, which are small because the signer of a token
/// is a key that the verifier has not found yet (readauth.md, "Limits of the document"). The call token has 1 more entry
/// and value than the read token, and 128 more bytes, and the console sign-in token of signin.md takes these caps with
/// its own size and counts.
pub(crate) const fn limits(max_bytes: usize, fields: usize) -> Limits {
    Limits {
        max_bytes,
        max_depth: 1,
        max_key: 8,
        max_string: 224,
        max_entries: fields,
        // The object is a value too.
        max_values: fields + 1,
        max_held: 4 << 10,
    }
}

/// What differs between the 2 kinds of token: the document, and what the owner is told about it.
struct Kind {
    namespace: &'static str,
    fields: &'static [Field],
    limits: Limits,
    /// Whether the document has the `body` field, which is the one field that a call token adds.
    has_body: bool,
    reason: &'static str,
    label: &'static str,
    /// The headline from the procedure to the time that the token ends.
    scope: &'static str,
}

static READ: Kind = Kind {
    namespace: READ_NAMESPACE,
    fields: &READ_FIELDS,
    limits: limits(512, 5),
    has_body: false,
    reason: "read from your coordination service",
    label: "Read token",
    scope: " at the coordination service below, as a read, until ",
};

static CALL: Kind = Kind {
    namespace: CALL_NAMESPACE,
    fields: &CALL_FIELDS,
    limits: limits(640, 6),
    has_body: true,
    reason: "make a call to your coordination service",
    label: "Call token",
    scope: " at the coordination service below, with 1 request body only, until ",
};

/// The claims of a document that has been read under its schema.
struct Claims<'a> {
    aud: &'a str,
    /// The body hash of a call token, and `None` for a read token.
    body: Option<&'a str>,
    exp: i64,
    iat: i64,
    key: &'a str,
    procedure: &'a str,
}

impl<'a> Claims<'a> {
    fn of(document: &'a Document, has_body: bool) -> Result<Self, Refusal> {
        Ok(Self {
            aud: document.string("aud")?,
            body: has_body.then(|| document.string("body")).transpose()?,
            exp: document.int("exp")?,
            iat: document.int("iat")?,
            key: document.string("key")?,
            procedure: document.string("proc")?,
        })
    }

    /// Holds the claims to their grammars and to the [`Window`]. The refusal is the sentence of the first claim that
    /// fails, and it never holds a time.
    fn check(&self, context: &Context) -> Result<Checked<'a>, &'static str> {
        let audience = check_audience(self.aud)
            .map_err(|_| "the audience is not a tenant, a service URL and a pin")?;
        check_procedure(self.procedure)
            .map_err(|_| "the procedure is not a Connect procedure name")?;
        if let Some(body) = self.body {
            check_hash(body).map_err(|_| "the body is not a SHA-256 hash")?;
        }
        let window = Window::check(context, self.iat, self.exp, self.key)?;
        Ok(Checked { audience, window })
    }
}

/// What the claims settle once they pass, in the form that the owner reads.
struct Checked<'a> {
    audience: Audience<'a>,
    window: Window,
}

/// The times of a token and the key that it names, once they pass, in the form that the owner reads. A read token, a
/// call token and a console sign-in token (signin.md, step 4 of "Checking a token") are held to them alike.
pub(crate) struct Window {
    /// In seconds.
    lifetime: u64,
    /// The fingerprint of the key of this call, which [`Window::check`] held the token's `key` to, so that a row of
    /// `signed by` shows only a key that was checked.
    signer: Text,
    issued: Text,
    expires: Text,
}

impl Window {
    /// Holds `iat` and `exp` to a lifetime of 1 to 300 seconds and to the helper's clock, and `key` to the fingerprint
    /// of the key of this call. The refusal is the sentence of the first that fails, and it never holds a time.
    ///
    /// Only the lifetime and the clock bound the times, because readauth.md lets `exp` and `iat` be negative, so a time
    /// that no calendar date holds is shown as its seconds.
    pub(crate) fn check(
        context: &Context,
        iat: i64,
        exp: i64,
        key: &str,
    ) -> Result<Self, &'static str> {
        let lifetime = exp
            .checked_sub(iat)
            .filter(|lifetime| (1..=MAX_LIFETIME).contains(lifetime))
            .and_then(|lifetime| u64::try_from(lifetime).ok())
            .ok_or("the lifetime is not 1 to 300 seconds")?;
        // The verifier refuses a token whose `iat` is more than 30 seconds past its clock, and one whose `exp` is not
        // past it (readauth.md:160), and a signer writes `iat` as its own clock (readauth.md:126), so an honest token
        // passes. `saturating_add` keeps a clock at the top of `i64` from wrapping.
        if iat > context.now.saturating_add(MAX_AHEAD) {
            return Err("the token starts more than 30 seconds from now");
        }
        if exp <= context.now {
            return Err("the token has already ended");
        }
        // The claim selects the verifier's key, so a token that names another key than the one that signs it is one that
        // no verifier would accept as this call's.
        if key != context.key.fingerprint() {
            return Err("the key is not the fingerprint of the key of this call");
        }
        Ok(Self {
            lifetime,
            signer: escape(key),
            issued: signed_moment(iat),
            expires: signed_moment(exp),
        })
    }

    /// When the token stops being valid, as the owner reads it.
    pub(crate) fn expires(&self) -> Text {
        self.expires.clone()
    }

    /// The rows of the key that signs and of the times, which every token's details end with.
    pub(crate) fn details(self) -> [Detail; 4] {
        [
            Detail::labelled("signed by", self.signer),
            Detail::labelled("issued", self.issued),
            Detail::labelled("expires", self.expires),
            Detail::labelled("lifetime", escape(&utc::duration(self.lifetime))),
        ]
    }
}

pub(crate) fn describe_read(context: &Context, request: &Request<'_>) -> Result<Decoded, Refusal> {
    describe(&READ, context, request)
}

pub(crate) fn describe_call(context: &Context, request: &Request<'_>) -> Result<Decoded, Refusal> {
    describe(&CALL, context, request)
}

/// Describes the document of a token, and signs the preimage of exactly that document. The reason holds fixed text only,
/// because a procedure of 128 bytes would not fit it. The procedure, the hash and the times have closed grammars, so the
/// headline may hold them, and the details list every claim.
fn describe(kind: &Kind, context: &Context, request: &Request<'_>) -> Result<Decoded, Refusal> {
    let document = Document::read(kind.namespace, request.message, &kind.limits, kind.fields)?;
    let claims = Claims::of(&document, kind.has_body)?;
    let checked = claims.check(context).map_err(|why| document.refuse(why))?;
    hold(context, &document, checked.audience.tenant)?;

    let description = Description::new(
        Text::fixed(kind.reason),
        Text::fixed(kind.label),
        vec![Text::join([
            Text::fixed("This signs a token that lets whoever holds it call "),
            escape(claims.procedure),
            Text::fixed(kind.scope),
            checked.window.expires(),
            Text::fixed("."),
        ])],
        claims.body.map(|body| {
            Text::join([
                Text::fixed("Calls "),
                escape(claims.procedure),
                Text::fixed(" with the body whose hash is "),
                escape(body),
                Text::fixed("."),
            ])
        }),
        details(&claims, checked),
    )?;
    Ok(decoded(kind.namespace, request, description))
}

/// Every claim, with the procedure first and the audience split into its parts.
fn details(claims: &Claims<'_>, checked: Checked<'_>) -> Vec<Detail> {
    let mut rows = vec![Detail::labelled("procedure", escape(claims.procedure))];
    rows.extend(audience_details(checked.audience));
    rows.extend(
        claims
            .body
            .map(|body| Detail::labelled("body hash", escape(body))),
    );
    rows.extend(checked.window.details());
    rows
}

/// The rows of an audience, split into its parts: the coordination service, the tenant and the pin.
pub(crate) fn audience_details(audience: Audience<'_>) -> [Detail; 3] {
    let Audience {
        tenant,
        service,
        pin,
    } = audience;
    [
        Detail::labelled("service", escape(service)),
        Detail::labelled("tenant", escape(tenant)),
        Detail::labelled("pin", escape(pin)),
    ]
}
