//! The console sign-in token (signin.md, "The console sign-in token"): an admin key of the owner signs the document `D`
//! in the namespace `tlmaccess-console`, and the browser that asked for it presents it to the coordinator once, within
//! 300 seconds, to open a console session in that browser.
//!
//! The decoder checks every claim that the bytes and the stored policy settle: the document's own rules, the grammars of
//! the audience, the challenge and the return path, the times and the key as readauth.md holds them, the tenant of the
//! audience, and that `site` is the `console_url` of the stored policy, which is what the coordinator holds it to (step 3
//! of "Checking a token"). A device with no stored policy, or whose policy names no console, has no console to sign a
//! browser in to, so its tokens are refused.
//!
//! The sign-in code and the origin of the last console that the device signed a browser in to are the app's ("The
//! sign-in code" and "Getting a challenge"), because the decoder holds no state and reads no entry of the owner's.

use crate::base64::is_url_safe_unpadded;
use crate::canonical::{Field, Limits, Schema};
use crate::decoded::Decoded;
use crate::description::{Description, Detail};
use crate::document::{Document, decoded};
use crate::headline::{Line, reason_from};
use crate::names::{Audience, check_audience};
use crate::policy::Stored;
use crate::readauth::{Window, audience_details, limits};
use crate::readauth_audience::hold_to;
use crate::refusal::Refusal;
use crate::request::Context;
use crate::show::tenant_sentence;
use crate::sshsig::Request;
use crate::text::{Text, escape};

pub(crate) const NAMESPACE: &str = "tlmaccess-console";

// The fields of the console claims object, in the ascending key order that canonical-form.md requires.
static FIELDS: [Field; 7] = [
    Field::required("aud", Schema::Str),
    Field::required("chal", Schema::Str),
    Field::required("exp", Schema::Int),
    Field::required("iat", Schema::Int),
    Field::required("key", Schema::Str),
    Field::required("path", Schema::Str),
    Field::required("site", Schema::Str),
];

/// The caps of a call token with the console's own size and counts: 768 bytes, 7 entries and 8 values.
const LIMITS: Limits = limits(768, 7);

/// How many bytes a challenge spells.
const CHALLENGE_BYTES: usize = 32;

/// The longest return path, in bytes.
const MAX_PATH: usize = 128;

const AUDIENCE_WHY: &str = "the audience is not a tenant, a service URL and a pin";
const CHALLENGE_WHY: &str =
    "the challenge is not 32 bytes in unpadded URL-safe base64, in its 1 spelling";
const PATH_WHY: &str =
    "the return path is not a page of the console's own origin of 1 to 128 bytes";
const NO_POLICY_WHY: &str =
    "this device holds no policy, so it knows no console to sign a browser in to";
const NO_CONSOLE_WHY: &str =
    "the stored policy names no console, so no browser is signed in to one";
const OTHER_CONSOLE_WHY: &str = "the site is not the console of the stored policy";

/// The claims of a document that has been read under its schema.
struct Claims<'a> {
    aud: &'a str,
    chal: &'a str,
    exp: i64,
    iat: i64,
    key: &'a str,
    path: &'a str,
    site: &'a str,
}

impl<'a> Claims<'a> {
    fn of(document: &'a Document) -> Result<Self, Refusal> {
        Ok(Self {
            aud: document.string("aud")?,
            chal: document.string("chal")?,
            exp: document.int("exp")?,
            iat: document.int("iat")?,
            key: document.string("key")?,
            path: document.string("path")?,
            site: document.string("site")?,
        })
    }

    /// Holds the claims to their grammars and to the [`Window`]. `site` is held to the stored policy by [`describe`],
    /// whose `console_url` the policy reader holds to the grammar of a service URL of at most 224 bytes, so a site that
    /// equals it is one too. The refusal is the sentence of the first claim that fails, and it never holds a claim.
    fn check(&self, context: &Context) -> Result<(Audience<'a>, Window), &'static str> {
        let audience = check_audience(self.aud).map_err(|_| AUDIENCE_WHY)?;
        if !is_url_safe_unpadded(self.chal, CHALLENGE_BYTES) {
            return Err(CHALLENGE_WHY);
        }
        if !is_return_path(self.path) {
            return Err(PATH_WHY);
        }
        let window = Window::check(context, self.iat, self.exp, self.key)?;
        Ok((audience, window))
    }
}

/// Whether `path` is a return path: 1 to 128 bytes, starting with `/` and not with `//`, of printable ASCII other than
/// `"`, `#` and `\`. So it names a page of the console's own origin, and never another host as `//host` would.
fn is_return_path(path: &str) -> bool {
    (1..=MAX_PATH).contains(&path.len())
        && path.starts_with('/')
        && !path.starts_with("//")
        && path
            .bytes()
            .all(|byte| matches!(byte, 0x21..=0x7e) && !matches!(byte, b'"' | b'#' | b'\\'))
}

/// Describes the document of a console sign-in token, and signs the preimage of exactly that document.
///
/// The headline is signer.md's fixed form ("Approval headlines"), which names only how long the session lasts. The
/// tenant and the console's origin are open under it, and the details list every claim but the challenge, which the
/// sign-in code binds and the owner never reads.
///
/// # Errors
///
/// [`Refusal::Malformed`] for a document or a claim that breaks a rule of signin.md, for a device with no stored policy
/// or whose policy names no console, and for a site that is not the stored policy's console. [`Refusal::StoredPolicy`]
/// for a stored policy that is not what its head says.
pub(crate) fn describe(context: &Context, request: &Request<'_>) -> Result<Decoded, Refusal> {
    let document = Document::read(NAMESPACE, request.message, &LIMITS, &FIELDS)?;
    let claims = Claims::of(&document)?;
    let (audience, window) = claims.check(context).map_err(|why| document.refuse(why))?;
    let stored = context
        .policy
        .as_ref()
        .ok_or_else(|| document.refuse(NO_POLICY_WHY))
        .and_then(Stored::open)?;
    // A console sign-in shows the tenant open whether or not it is held (signer.md, item 5 of the open values).
    let _held = hold_to(context, Some(&stored), &document, audience.tenant)?;
    let console = stored
        .doc()
        .console_url()
        .ok_or_else(|| document.refuse(NO_CONSOLE_WHY))?;
    if claims.site != console {
        return Err(document.refuse(OTHER_CONSOLE_WHY));
    }

    let headlines = vec![Line::join([
        Line::fixed("Sign 1 browser in to your console for "),
        Line::duration(window.lifetime()),
    ])];
    let description = Description::new(
        reason_from(&headlines),
        Text::fixed("Console sign-in"),
        headlines,
        Some(open_values(audience.tenant, claims.site)),
        details(&claims, audience, window),
    )?;
    Ok(decoded(NAMESPACE, request, description))
}

/// The values that the owner compares (signer.md, "Approval headlines", items 5 and 6): the tenant, which tells the
/// owner's account from an attacker's that lists the owner's keys, and the console's origin. The warning that the
/// console moved is the app's, which holds the origin of the last sign-in.
fn open_values(tenant: &str, site: &str) -> Text {
    Text::join([
        tenant_sentence(tenant),
        Text::fixed(" The console is at "),
        escape(site),
        Text::fixed("."),
    ])
}

/// The console and the page first, then the audience split into its parts, the key and the times.
fn details(claims: &Claims<'_>, audience: Audience<'_>, window: Window) -> Vec<Detail> {
    let mut rows = vec![
        Detail::labelled("console", escape(claims.site)),
        Detail::labelled("return path", escape(claims.path)),
    ];
    rows.extend(audience_details(audience));
    rows.extend(window.details());
    rows
}
