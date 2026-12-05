//! The text that the describers show. Every value of a document reaches it through here, and every value is escaped, so
//! that no part of a description is text that the document chose.

use std::fmt::Display;

use crate::key_line::KeyLine;
use crate::policy::targets::Target;
use crate::text::{Quoted, Text, escape};

/// How a server is named wherever the owner meets one: `host` and its name, so that a server named `none` or `nothing`
/// cannot read as an absence.
pub(crate) const HOST: &str = "host ";

/// How many leading digits of a tenant ID name its account on a screen, which is the form of the passkey user name.
const ACCOUNT_NAME_DIGITS: usize = 8;

/// How every describer names an account: the first 8 hex digits of its tenant ID (signer.md, "Approval headlines"). It
/// only shortens what is shown. Every describer has checked the whole ID against the tenant by the time it calls this,
/// so a tenant that is no UUID never reaches a screen, and a longer string could not either, because it stops at 8.
pub(crate) fn account_name(tenant: &str) -> Text {
    escape(&account_digits(tenant))
}

/// The same name for a refusal's reason, which carries [`Quoted`] text and never raw input.
pub(crate) fn quoted_account(tenant: &str) -> Quoted {
    Quoted::new(&account_digits(tenant))
}

fn account_digits(tenant: &str) -> String {
    tenant.chars().take(ACCOUNT_NAME_DIGITS).collect()
}

/// The open value that tells an account of an attacker that lists the owner's keys from the owner's own (signer.md,
/// "Approval headlines", item 5 of the open values), as 1 sentence.
pub(crate) fn tenant_sentence(tenant: &str) -> Text {
    Text::join([
        Text::fixed("Your account's tenant is "),
        account_name(tenant),
        Text::fixed("."),
    ])
}

/// Whether an approval held the tenant of what it signs to this device's tenant, which is the stored policy's or the
/// enrolled tenant ID. signer.md has every approval either hold the tenant or show it open ("Approval headlines", the
/// paragraph on `tenant`, `version` and `previous`), so each hold says which it did, and a describer opens the tenant
/// through [`TenantHold::open`] alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use]
pub(crate) enum TenantHold {
    Held,
    Unheld,
    /// The tenant of an approval that sets or moves the helper's baseline, which is a first publish or a move publish,
    /// and which shows it open whether or not a hold held it. signer.md shows the policy's `tenant` in step 3 of
    /// "`sign-first-publish`" and step 4 of "`sign-move-publish`" with no condition, because the baseline that each
    /// approval stores rests on the owner's reading of it (signer.md:115), and a hold to the enrolled tenant is a check
    /// that the owner does not see.
    Baseline,
}

impl TenantHold {
    /// [`tenant_sentence`] of `tenant` when nothing held it or the approval sets the baseline, and `None` when the hold
    /// did. It comes first of the approval's open values, because the tenant is item 5 of signer.md's list and no
    /// approval that can show it holds an earlier item.
    pub(crate) fn open(self, tenant: &str) -> Option<Text> {
        match self {
            Self::Held => None,
            Self::Unheld | Self::Baseline => Some(tenant_sentence(tenant)),
        }
    }
}

/// `none`, which is how an empty list or an absent field reads.
pub(crate) fn none() -> Text {
    Text::fixed("none")
}

/// The pieces one after another, with `separator` between them.
pub(crate) fn joined(separator: &'static str, items: impl IntoIterator<Item = Text>) -> Text {
    let mut parts = Vec::new();
    for item in items {
        if !parts.is_empty() {
            parts.push(Text::fixed(separator));
        }
        parts.push(item);
    }
    Text::join(parts)
}

/// `label value` pairs, 1 after another. The labels are the describer's own phrases and the values are text that has
/// been escaped.
pub(crate) fn fields(items: impl IntoIterator<Item = (&'static str, Text)>) -> Text {
    joined(
        ", ",
        items
            .into_iter()
            .map(|(label, value)| Text::join([Text::fixed(label), Text::fixed(" "), value])),
    )
}

/// Names of the document, escaped, or `none` for no name. A name has a grammar with no comma and no quote, so a list of
/// them cannot be read as another list.
pub(crate) fn names(items: &[String]) -> Text {
    list(items.iter().map(String::as_str))
}

/// The same for names that are not in a list of strings.
pub(crate) fn list<'a>(items: impl IntoIterator<Item = &'a str>) -> Text {
    listed(items, escape)
}

/// A target as the owner reads it, for the `on` of a grant and the hosts of a delegation's scope: a server as [`HOST`]
/// and its name, a tag as `tag:` and its name, and `*` as every server.
pub(crate) fn target(on: &str) -> Text {
    match Target::of(on) {
        Target::Any => Text::fixed("every server"),
        Target::Tag(_) => escape(on),
        Target::Host(host) => Text::join([Text::fixed(HOST), escape(host)]),
    }
}

/// The targets of a list, each as [`target`], or `none` when there are none.
pub(crate) fn targets(items: &[String]) -> Text {
    listed(items.iter().map(String::as_str), target)
}

/// Each item shown by `show`, comma-separated, or `none` for no item.
fn listed<'a>(items: impl IntoIterator<Item = &'a str>, show: impl Fn(&'a str) -> Text) -> Text {
    let items: Vec<Text> = items.into_iter().map(show).collect();
    if items.is_empty() {
        none()
    } else {
        joined(", ", items)
    }
}

/// The spelling of 1 space of a run of 2 or more, which [`escape`] never writes for a space and so cannot be imitated by
/// the text.
const SPACE_IN_RUN: &str = "\\u{0020}";

/// A text of the document that may hold anything, between quotes, with each quote inside it written `\"`. [`escape`]
/// never writes that pair, because it doubles every backslash and writes every other escape as `\u{...}`, so a quote
/// that the text holds cannot end the value early and make the rest read as something that the describer wrote. Each
/// space of a run of 2 or more is written [`SPACE_IN_RUN`], so padding cannot push what follows it out of sight.
pub(crate) fn quote(text: &str) -> Text {
    Text::join([
        Text::fixed("\""),
        joined("\\\"", text.split('"').map(spaced)),
        Text::fixed("\""),
    ])
}

/// `text` escaped, with every space that has another space beside it made visible.
fn spaced(text: &str) -> Text {
    let chars: Vec<char> = text.chars().collect();
    Text::join(
        chars
            .chunk_by(|a, b| (*a == ' ') == (*b == ' '))
            .map(|run| match run {
                [' ', _, ..] => Text::join(run.iter().map(|_| Text::fixed(SPACE_IN_RUN))),
                _ => escape(&run.iter().collect::<String>()),
            }),
    )
}

/// The commands of a sudo rule (a role's `sudo` and `sudo_as`), each quoted in full, or `none`. 1 with no space is
/// followed by "with no arguments", because that is what the rule allows: a host writes it so that nothing may follow
/// (bundle.md, "The role object"). No other command may be shown so, which is why [`forced_commands`] is another
/// function.
pub(crate) fn sudo_commands(items: &[String]) -> Text {
    command_list(items, |command| {
        if command.contains(' ') {
            quote(command)
        } else {
            Text::join([quote(command), Text::fixed(" with no arguments")])
        }
    })
}

/// A command that a certificate forces (a grant's `command`), quoted in full. sshd runs it through the login shell, so
/// `;`, `|` and `&` are shell syntax in it, and the text never says it takes no arguments.
pub(crate) fn forced_command(command: &str) -> Text {
    quote(command)
}

/// The commands that a certificate may force (an envelope grant's `commands` and a delegation's scope), each shown by
/// [`forced_command`], or `none`.
pub(crate) fn forced_commands(items: &[String]) -> Text {
    command_list(items, forced_command)
}

fn command_list(items: &[String], show: impl Fn(&str) -> Text) -> Text {
    if items.is_empty() {
        none()
    } else {
        joined(", ", items.iter().map(|item| show(item)))
    }
}

/// An optional name of the document, or `none`. It is only for a field whose absence means nothing is there: a field
/// whose absence means "unrestricted" is shown by [`or_absent`] or [`addresses`], so it never reads as `none`.
pub(crate) fn optional(value: Option<&str>) -> Text {
    value.map_or_else(none, escape)
}

/// `value` after `label`, or `absent` alone when the document leaves the field out. `absent` says what the absence
/// means, such as `any agent`, in words that a label in front would turn into a value.
pub(crate) fn or_absent(label: &'static str, value: Option<Text>, absent: &'static str) -> Text {
    value.map_or_else(|| Text::fixed(absent), |value| fields([(label, value)]))
}

/// The addresses of a `from`, or `any address` when it is absent, which is what an absent `from` means for an agent
/// (policydoc.md, "The agent object") and for a bounded line (bundle.md, "The bounded line object").
pub(crate) fn addresses(from: Option<&str>) -> Text {
    from.map_or_else(|| Text::fixed("any address"), escape)
}

pub(crate) fn number(value: impl Display) -> Text {
    escape(&value.to_string())
}

/// `value` in decimal with a comma between each 3 digits, as the refusals and sentences of this crate write a limit.
pub(crate) fn grouped(value: usize) -> String {
    let digits = value.to_string();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3);
    for (at, digit) in digits.chars().enumerate() {
        if at > 0 && (digits.len() - at).is_multiple_of(3) {
            out.push(',');
        }
        out.push(digit);
    }
    out
}

/// `count` and its noun in the form that `count` takes: `3 bundles`, or `1 bundle`. The nouns are without a leading
/// space.
pub(crate) fn counted<N: Display + PartialEq + From<u8>>(
    count: N,
    singular: &'static str,
    plural: &'static str,
) -> Text {
    let noun = by_count(&count, singular, plural);
    Text::join([number(count), Text::fixed(" "), Text::fixed(noun)])
}

/// `singular` when `count` is 1, and `plural` otherwise. It is the 1 place that decides the form, for a phrase whose
/// words before the count change with it, such as `the host key of 1 server` and `the host keys of 3 servers`.
pub(crate) fn by_count<N: PartialEq + From<u8>>(
    count: &N,
    singular: &'static str,
    plural: &'static str,
) -> &'static str {
    if *count == N::from(1) {
        singular
    } else {
        plural
    }
}

/// `yes` or `no`.
pub(crate) fn flag(value: bool) -> Text {
    Text::fixed(if value { "yes" } else { "no" })
}

/// A key with its fingerprint first, then its type, then its comment. The comment is the only text of a key that its
/// owner chose, and it may look like a fingerprint or be padded with spaces, so it is clipped and quoted and comes
/// after the fingerprint, never in its place.
pub(crate) fn key(key: &KeyLine) -> Text {
    let mut parts = vec![
        escape(&key.fingerprint()),
        Text::fixed(" ("),
        Text::fixed(key.key_type().name()),
    ];
    if let Some(comment) = key.comment() {
        parts.extend([
            Text::fixed(", comment \""),
            Quoted::new(comment).text(),
            Text::fixed("\""),
        ]);
    }
    parts.push(Text::fixed(")"));
    Text::join(parts)
}

/// The phrases as a sentence's list: `a`, `a and b`, `a, b and c`.
pub(crate) fn sentence_list(mut items: Vec<Text>) -> Text {
    match items.pop() {
        None => none(),
        Some(last) if items.is_empty() => last,
        Some(last) => Text::join([joined(", ", items), Text::fixed(" and "), last]),
    }
}
