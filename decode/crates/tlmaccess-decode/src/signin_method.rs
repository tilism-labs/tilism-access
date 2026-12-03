//! The sign-in method change document (signin.md, "The sign-in method change document"): an admin key of the owner
//! signs it in the namespace `tlmaccess-signin-method` to add or remove a sign-in method of the console, or to turn the
//! provider methods off or on.
//!
//! The decoder checks every rule that the bytes settle (signin.md, "The method change object"): the field set of the
//! `op` and the `provider`, each field's grammar, the size, and the audience and the lifetime of readauth.md. It holds
//! the audience's tenant to this device's and the times to its clock. Whether the method is the coordinator's verified
//! record, and whether a removal names a method that the tenant holds, are the coordinator's steps 6 and 7 of
//! "Checking the document", which no device can check, so the attributes are shown as the coordinator's word.

use crate::canonical::{Field, Limits, Schema};
use crate::decoded::Decoded;
use crate::description::{Description, Detail};
use crate::document::{Document, decoded};
use crate::headline::{Class, Headline, Line, order, reason_from};
use crate::names::{
    Audience, check_audience, check_credential_id, check_email, check_github_login, check_hash,
    check_hex16, check_subject,
};
use crate::readauth::{TimeWords, Window, audience_details};
use crate::readauth_audience::hold;
use crate::refusal::Refusal;
use crate::request::Context;
use crate::show::{joined, tenant_sentence};
use crate::sshsig::Request;
use crate::text::{Text, escape};

pub(crate) const NAMESPACE: &str = "tlmaccess-signin-method";

/// The fields of the method change object, in the ascending key order that canonical-form.md requires. Which of the
/// optional ones a document holds is [`fields_hold`]'s rule.
pub static FIELDS: [Field; 11] = [
    Field::required("aud", Schema::Str),
    Field::required("change", Schema::Str),
    Field::optional("credential", Schema::Str),
    Field::optional("email", Schema::Str),
    Field::required("exp", Schema::Int),
    Field::required("iat", Schema::Int),
    Field::optional("key_hash", Schema::Str),
    Field::optional("login", Schema::Str),
    Field::required("op", Schema::Str),
    Field::optional("provider", Schema::Str),
    Field::optional("subject", Schema::Str),
];

/// At most 2,048 bytes, and the caps of a revocation record for the rest (signin.md, "The method change object"). A
/// credential ID of 1,364 characters is the longest string, which the record's strings of 8 KiB hold.
pub const LIMITS: Limits = Limits {
    max_bytes: 2 << 10,
    ..Limits::REVOCATION
};

const FIELDS_WHY: &str =
    "the fields are not 1 of the sets that signin.md allows for its op and provider";
const AUDIENCE_WHY: &str = "the audience is not a tenant, a service URL and a pin";
const CHANGE_WHY: &str = "the change is not 32 lower-case hexadecimal digits";
const SUBJECT_WHY: &str = "the subject is not a subject of its provider";
const EMAIL_WHY: &str = "the email is not 3 to 254 printable ASCII bytes with exactly 1 @ inside";
const LOGIN_WHY: &str = "the login is not 1 to 39 ASCII letters, digits and hyphens";
const CREDENTIAL_WHY: &str =
    "the credential is not 1 to 1,023 bytes in unpadded URL-safe base64, in its 1 spelling";
const KEY_HASH_WHY: &str = "the key_hash is not sha256: and 64 lower-case hexadecimal digits";

/// The clock's refusals in the words of a change.
static CHANGE_WORDS: TimeWords = TimeWords {
    ahead: "the change starts more than 30 seconds from now",
    ended: "the change has already ended",
};

/// What a change does, by its `op`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Op {
    Add,
    Remove,
    DisableProviders,
    EnableProviders,
}

impl Op {
    const ALL: [Self; 4] = [
        Self::Add,
        Self::Remove,
        Self::DisableProviders,
        Self::EnableProviders,
    ];

    const fn word(self) -> &'static str {
        match self {
            Self::Add => "add",
            Self::Remove => "remove",
            Self::DisableProviders => "disable-providers",
            Self::EnableProviders => "enable-providers",
        }
    }

    /// The op that `word` spells, and `None` for a word that signin.md does not give, which a new release ships to the
    /// decoder before any device writes it ("Evolving the formats").
    fn parse(word: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|op| op.word() == word)
    }

    /// Whether the change names 1 method, which a toggle of the provider methods does not.
    const fn names_method(self) -> bool {
        matches!(self, Self::Add | Self::Remove)
    }
}

/// The kind of a sign-in method, by its `provider`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Provider {
    Apple,
    Github,
    Google,
    Passkey,
}

impl Provider {
    const ALL: [Self; 4] = [Self::Apple, Self::Github, Self::Google, Self::Passkey];

    const fn word(self) -> &'static str {
        match self {
            Self::Apple => "apple",
            Self::Github => "github",
            Self::Google => "google",
            Self::Passkey => "passkey",
        }
    }

    /// The provider that `word` spells, and `None` for a word that signin.md does not give, as [`Op::parse`].
    fn parse(word: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|provider| provider.word() == word)
    }

    /// How the owner reads the provider.
    const fn name(self) -> &'static str {
        match self {
            Self::Apple => "Apple",
            Self::Github => "GitHub",
            Self::Google => "Google",
            Self::Passkey => "passkey",
        }
    }
}

/// 1 field set of signin.md's list: the attributes that a document of `provider` holds, and the 1 that it may hold.
struct FieldSet {
    /// `None` for a toggle of the provider methods.
    provider: Option<Provider>,
    holds: &'static [&'static str],
    may_hold: Option<&'static str>,
}

/// The field sets of signin.md, "The method change object". A document whose attributes match no row is `Malformed`.
static FIELD_SETS: [FieldSet; 5] = [
    FieldSet {
        provider: None,
        holds: &[],
        may_hold: None,
    },
    FieldSet {
        provider: Some(Provider::Google),
        holds: &["subject"],
        may_hold: Some("email"),
    },
    FieldSet {
        provider: Some(Provider::Apple),
        holds: &["subject"],
        may_hold: Some("email"),
    },
    FieldSet {
        provider: Some(Provider::Github),
        holds: &["subject"],
        may_hold: Some("login"),
    },
    FieldSet {
        provider: Some(Provider::Passkey),
        holds: &["credential", "key_hash"],
        may_hold: None,
    },
];

/// Whether the attributes of `claims` are the field set of `op` and `provider`: an add or a removal names a provider and
/// a toggle names none, and each attribute is present exactly when its row holds it, or may be when its row allows it.
fn fields_hold(op: Op, provider: Option<Provider>, claims: &Claims<'_>) -> bool {
    op.names_method() == provider.is_some()
        && FIELD_SETS
            .iter()
            .find(|set| set.provider == provider)
            .is_some_and(|set| {
                claims.attributes().iter().all(|&(name, value)| {
                    set.may_hold == Some(name) || value.is_some() == set.holds.contains(&name)
                })
            })
}

/// A relay domain of a provider, with the line that tells the owner where to check an address at it.
struct Relay {
    provider: Provider,
    domain: &'static str,
    line: &'static str,
}

/// signin.md's 1 list of relay domains and its line ("Signing the document"), whose rows every reader holds. A domain
/// that the list gains is 1 row here and 1 in the Go twin, `signin.RelayAddress`.
static RELAY_DOMAINS: [Relay; 1] = [Relay {
    provider: Provider::Apple,
    domain: "privaterelay.appleid.com",
    line: "This is a relay address that hides the real one. Check it against the relay addresses in your Apple ID settings.",
}];

/// The relay line of `email` when its domain, the part after its `@` compared ASCII case-insensitively, is a relay
/// domain of `provider`.
fn relay_line(provider: Provider, email: &str) -> Option<&'static str> {
    let (_, domain) = email.rsplit_once('@')?;
    RELAY_DOMAINS
        .iter()
        .find(|relay| relay.provider == provider && relay.domain.eq_ignore_ascii_case(domain))
        .map(|relay| relay.line)
}

/// The claims of a document that has been read under its schema, with each optional field `None` when it is absent.
/// The reader refuses an optional field written as `""`, so the empty string is never a value.
struct Claims<'a> {
    aud: &'a str,
    change: &'a str,
    credential: Option<&'a str>,
    email: Option<&'a str>,
    exp: i64,
    iat: i64,
    key_hash: Option<&'a str>,
    login: Option<&'a str>,
    op: &'a str,
    provider: Option<&'a str>,
    subject: Option<&'a str>,
}

impl<'a> Claims<'a> {
    fn of(document: &'a Document) -> Result<Self, Refusal> {
        let optional = |name| {
            document
                .string(name)
                .map(|value| Some(value).filter(|value| !value.is_empty()))
        };
        Ok(Self {
            aud: document.string("aud")?,
            change: document.string("change")?,
            credential: optional("credential")?,
            email: optional("email")?,
            exp: document.int("exp")?,
            iat: document.int("iat")?,
            key_hash: optional("key_hash")?,
            login: optional("login")?,
            op: document.string("op")?,
            provider: optional("provider")?,
            subject: optional("subject")?,
        })
    }

    /// The attributes, whose presence the field set decides.
    const fn attributes(&self) -> [(&'static str, Option<&'a str>); 5] {
        [
            ("credential", self.credential),
            ("email", self.email),
            ("key_hash", self.key_hash),
            ("login", self.login),
            ("subject", self.subject),
        ]
    }

    /// Holds the claims to the field sets, the grammars and the [`Window`]. The refusal is the sentence of the first
    /// rule that fails, and it never holds a claim.
    fn check(&self, context: &Context) -> Result<Checked<'a>, &'static str> {
        let op = Op::parse(self.op).ok_or(FIELDS_WHY)?;
        let provider = self
            .provider
            .map(|word| Provider::parse(word).ok_or(FIELDS_WHY))
            .transpose()?;
        if !fields_hold(op, provider, self) {
            return Err(FIELDS_WHY);
        }
        let audience = check_audience(self.aud).map_err(|_| AUDIENCE_WHY)?;
        check_hex16(self.change).map_err(|_| CHANGE_WHY)?;
        let change = match (op, provider) {
            (Op::DisableProviders, _) => Change::Providers { on: false },
            (Op::EnableProviders, _) => Change::Providers { on: true },
            (Op::Add, Some(provider)) => Change::Add(self.method(provider)?),
            (Op::Remove, Some(provider)) => Change::Remove(self.method(provider)?),
            (Op::Add | Op::Remove, None) => return Err(FIELDS_WHY),
        };
        let window = Window::times(context, self.iat, self.exp, &CHANGE_WORDS)?;
        Ok(Checked {
            audience,
            change,
            window,
        })
    }

    /// The method of `provider` that the claims name, with each attribute held to its grammar. [`fields_hold`] has
    /// settled which attributes are present, so an absent one that the method needs is that rule's refusal.
    fn method(&self, provider: Provider) -> Result<Method<'a>, &'static str> {
        if provider == Provider::Passkey {
            let credential = self.credential.ok_or(FIELDS_WHY)?;
            check_credential_id(credential).map_err(|_| CREDENTIAL_WHY)?;
            let key_hash = self.key_hash.ok_or(FIELDS_WHY)?;
            check_hash(key_hash).map_err(|_| KEY_HASH_WHY)?;
            return Ok(Method::Passkey {
                credential,
                key_hash,
            });
        }
        let subject = self.subject.ok_or(FIELDS_WHY)?;
        check_subject(provider.word(), subject).map_err(|_| SUBJECT_WHY)?;
        if let Some(email) = self.email {
            check_email(email).map_err(|_| EMAIL_WHY)?;
        }
        if let Some(login) = self.login {
            check_github_login(login).map_err(|_| LOGIN_WHY)?;
        }
        Ok(Method::Identity {
            provider,
            subject,
            email: self.email,
            login: self.login,
        })
    }
}

/// A sign-in method that a change adds or removes.
enum Method<'a> {
    /// A provider identity, with the email or the GitHub login that the coordinator reports for it, when it has one.
    Identity {
        provider: Provider,
        subject: &'a str,
        email: Option<&'a str>,
        login: Option<&'a str>,
    },
    Passkey {
        credential: &'a str,
        key_hash: &'a str,
    },
}

impl Method<'_> {
    const fn provider(&self) -> Provider {
        match self {
            Self::Identity { provider, .. } => *provider,
            Self::Passkey { .. } => Provider::Passkey,
        }
    }

    /// The account and how the owner learns of it (signer.md, "Approval headlines", item 9 of the open values, and
    /// signin.md, "Signing the document"): the email or login beside its provider, or that it has neither, then the
    /// relay line of a relay address, then that the provider verified it, as the coordination service's word.
    fn open_values(&self) -> Vec<Text> {
        match self {
            Self::Identity {
                provider,
                email,
                login,
                ..
            } => {
                let at = Text::join([
                    Text::fixed(" at "),
                    Text::fixed(provider.name()),
                    Text::fixed("."),
                ]);
                let account = match (email, login) {
                    (Some(email), _) => {
                        Text::join([Text::fixed("The account is "), escape(email), at])
                    }
                    (None, Some(login)) => {
                        Text::join([Text::fixed("The account is @"), escape(login), at])
                    }
                    (None, None) => Text::join([
                        Text::fixed("The account at "),
                        Text::fixed(provider.name()),
                        Text::fixed(" has no email or login."),
                    ]),
                };
                let mut values = vec![account];
                values.extend(
                    email
                        .and_then(|email| relay_line(*provider, email))
                        .map(Text::fixed),
                );
                values.push(Text::join([
                    Text::fixed(provider.name()),
                    Text::fixed(" verified this account, as your coordination service reports it."),
                ]));
                values
            }
            Self::Passkey { .. } => vec![
                Text::fixed("The passkey has no email or login."),
                Text::fixed("Your coordination service registered this passkey and reports it."),
            ],
        }
    }

    /// The provider, and the subject or the credential ID and the key hash.
    fn details(&self) -> Vec<Detail> {
        let provider = Detail::labelled("provider", Text::fixed(self.provider().name()));
        match self {
            Self::Identity { subject, .. } => {
                vec![provider, Detail::labelled("subject", escape(subject))]
            }
            Self::Passkey {
                credential,
                key_hash,
            } => vec![
                provider,
                Detail::labelled("credential ID", escape(credential)),
                Detail::labelled("key hash", escape(key_hash)),
            ],
        }
    }
}

/// What a change does once its claims pass.
enum Change<'a> {
    Add(Method<'a>),
    Remove(Method<'a>),
    Providers { on: bool },
}

impl Change<'_> {
    /// The 1 headline: its class (signer.md, "Approval headlines": an added method widens power and a removed one
    /// narrows it), the name of its subject, and its words, which are the describer's own.
    const fn headline(&self) -> (Class, &'static str, &'static str) {
        match self {
            Self::Add(method) => {
                let provider = method.provider();
                let line = match provider {
                    Provider::Apple => "Let an Apple account sign in to your console",
                    Provider::Github => "Let a GitHub account sign in to your console",
                    Provider::Google => "Let a Google account sign in to your console",
                    Provider::Passkey => "Let a passkey sign in to your console",
                };
                (Class::Widens, provider.name(), line)
            }
            Self::Remove(method) => {
                let provider = method.provider();
                let line = match provider {
                    Provider::Apple => "Stop an Apple account signing in to your console",
                    Provider::Github => "Stop a GitHub account signing in to your console",
                    Provider::Google => "Stop a Google account signing in to your console",
                    Provider::Passkey => "Stop a passkey signing in to your console",
                };
                (Class::Narrows, provider.name(), line)
            }
            Self::Providers { on: false } => (
                Class::Narrows,
                "providers",
                "Turn off sign-in with Google, GitHub and Apple for your console",
            ),
            Self::Providers { on: true } => (
                Class::Widens,
                "providers",
                "Turn on sign-in with Google, GitHub and Apple for your console",
            ),
        }
    }

    const fn method(&self) -> Option<&Method<'_>> {
        match self {
            Self::Add(method) | Self::Remove(method) => Some(method),
            Self::Providers { .. } => None,
        }
    }
}

/// What the claims settle once they pass, in the form that the owner reads.
struct Checked<'a> {
    audience: Audience<'a>,
    change: Change<'a>,
    window: Window,
}

/// Describes a sign-in method change, and signs the preimage of exactly that document.
///
/// The 1 headline names what the change does and its provider. The account of a method is open beside it, with the
/// relay line of a relay address and the provider line. The tenant is open too when this device holds neither a stored
/// policy nor an enrolled tenant, because nothing has then held the audience to the owner's account (signer.md, item 5
/// of the open values). Details hold the method's subject or credential, the change ID, the audience and the times.
///
/// # Errors
///
/// [`Refusal::Malformed`] for a document or a claim that breaks a rule of signin.md, for an audience of another tenant
/// than this device's, and for times that the clock refuses. [`Refusal::StoredPolicy`] for a stored policy that is not
/// what its head says.
pub(crate) fn describe(context: &Context, request: &Request<'_>) -> Result<Decoded, Refusal> {
    let document = Document::read(NAMESPACE, request.message, &LIMITS, &FIELDS)?;
    let claims = Claims::of(&document)?;
    let checked = claims.check(context).map_err(|why| document.refuse(why))?;
    hold(context, &document, checked.audience.tenant)?;

    let (class, subject, line) = checked.change.headline();
    let headline = Headline::new(
        "op",
        Line::fixed(subject),
        0,
        Some(class),
        Line::fixed(line),
    );
    let headlines = order(Vec::new(), vec![vec![headline]], Vec::new());
    let mut values = Vec::new();
    if context.policy.is_none() && context.tenant().is_none() {
        values.push(tenant_sentence(checked.audience.tenant));
    }
    let method = checked.change.method();
    values.extend(method.map_or_default(Method::open_values));
    let mut rows = method.map_or_default(Method::details);
    rows.push(Detail::labelled("change ID", escape(claims.change)));
    rows.extend(audience_details(checked.audience));
    rows.extend(checked.window.details());
    let description = Description::new(
        reason_from(&headlines),
        Text::fixed("Sign-in method change"),
        headlines,
        (!values.is_empty()).then(|| joined(" ", values)),
        rows,
    )?;
    Ok(decoded(NAMESPACE, request, description))
}
