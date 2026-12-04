//! What the 2 invites share (agentdoc.md, "The invite", and pairing.md, "The device invite object"): the tenant, the
//! `invite_id`, the name that the invite gives, the life from `ts` to `expires`, the invite key and the commitments. A
//! device invite is agentdoc.md's invite with `label` in place of `agent`, so each rule has its 1 owner here.

use crate::canonical::{Field, Limits, Schema};
use crate::description::Detail;
use crate::document::Document;
use crate::headline::{Class, Headline, Line, Name, order};
use crate::key_line::{KeyLine, KeyType};
use crate::names::{NameFault, check_account_name, check_hex16, check_tenant_uuid, is_digest};
use crate::refusal::Refusal;
use crate::show;
use crate::text::escape;
use crate::utc::moment;

/// The most seconds from `ts` to `expires`, which is the life of the server token.
const MAX_LIFE: u64 = 3600;

/// The most entries of `commits`, 1 for each device that the seal goes to.
const MAX_COMMITS: usize = 16;

const COMMIT: [Field; 2] = [
    Field::required("commit", Schema::Str),
    Field::required("device", Schema::Str),
];

/// The array of commit entry objects (agentdoc.md, "The commit entry object"). 17 entries or more are over its cap.
pub(super) const COMMITS: Schema = Schema::list_at_most(&Schema::Object(&COMMIT), MAX_COMMITS);

/// 4,096 bytes for either invite (agentdoc.md and pairing.md), whose fields differ only in `agent` and `label`, which
/// have 1 length and 1 cap. The depth holds the invite, `commits` and a commit entry, and the values are the invite, its
/// 6 other fields, `commits` and 16 entries of 2 strings each. A string is at most the 1,024 bytes of a key line as
/// written. The memory bound is about 2.6 times the 6,236 bytes that the largest legal invite costs, and
/// `tests/device_enrolment.rs` decodes that invite.
pub(super) const LIMITS: Limits = Limits {
    max_bytes: 4 << 10,
    max_depth: 3,
    max_key: 10,
    max_string: 1024,
    max_entries: 16,
    max_values: 56,
    max_held: 16 << 10,
};

/// The field that names what an invite brings in, with its grammar and the refusal of a name outside it.
pub(super) struct NameRule {
    pub(super) field: &'static str,
    pub(super) check: fn(&str) -> Result<(), NameFault>,
    pub(super) why: &'static str,
}

/// The fields of an invite that both kinds have, read and held to their rules.
pub(super) struct Invite<'a> {
    pub(super) tenant: &'a str,
    pub(super) id: &'a str,
    pub(super) name: &'a str,
    pub(super) signed_at: u64,
    pub(super) expires: u64,
    /// The seconds from `signed_at` to `expires`, 1 to 3,600.
    pub(super) life: u64,
    pub(super) key: KeyLine,
}

impl<'a> Invite<'a> {
    /// Reads the shared fields of `document`, with `name` as the rule of the field that names what it brings in.
    pub(super) fn read(document: &'a Document, name: &NameRule) -> Result<Self, Refusal> {
        let tenant = document.name(
            "tenant",
            check_tenant_uuid,
            "the tenant is not a UUID in its 1 spelling",
        )?;
        let invite_id = document.name(
            "invite_id",
            check_hex16,
            "the invite_id is not 32 lower-case hexadecimal digits",
        )?;
        let named = document.name(name.field, name.check, name.why)?;
        let (signed_at, expires) = (document.uint("ts")?, document.uint("expires")?);
        let life = expires
            .checked_sub(signed_at)
            .filter(|life| (1..=MAX_LIFE).contains(life))
            .ok_or_else(|| document.refuse("expires is not 1 to 3,600 seconds after ts"))?;
        let key = document.key_line(
            "invite_key",
            "the invite_key is not exactly 1 public key in its 1 spelling",
        )?;
        if key.key_type() != KeyType::Ed25519 {
            return Err(document.refuse("the invite_key is not an ssh-ed25519 key"));
        }
        Ok(Self {
            tenant,
            id: invite_id,
            name: named,
            signed_at,
            expires,
            life,
            key,
        })
    }

    /// The rows that both kinds show after their own: when it ends, its id, its key, its tenant and when it was signed.
    /// The 1 headline of an invite, which widens power: `adds`, the words up to the name, then `name`, the agent or the
    /// device that whoever holds the token may add, and the time that the invite ends. `field` is the document's key
    /// of the name. The time that it starts is in the details.
    pub(super) fn headlines(
        &self,
        field: &'static str,
        adds: &'static str,
        name: Name<'_>,
    ) -> Vec<Line> {
        let line = Line::join([
            Line::fixed(adds),
            Line::name(&name),
            Line::fixed(" until "),
            Line::time(self.expires),
        ]);
        let headline = Headline::new(field, Line::name(&name), 0, Some(Class::Widens), line);
        order(Vec::new(), vec![vec![headline]], Vec::new()).into_lines()
    }

    pub(super) fn details(&self) -> [Detail; 5] {
        [
            Detail::labelled("expires", moment(self.expires)),
            Detail::labelled("invite id", escape(self.id)),
            Detail::labelled("invite key fingerprint", escape(&self.key.fingerprint())),
            Detail::labelled("tenant", show::account_name(self.tenant)),
            Detail::labelled("signed at", moment(self.signed_at)),
        ]
    }
}

/// The row of the invite's `commits`: the devices that its entries name, in the document's order. `commits` has 1 entry
/// for each entry of the invite's seal (agentdoc.md, "The invite"), so these are the devices that the invite says it is
/// sealed to. The helper holds no seal and does not compare them with the read keys of the stored policy, so the label
/// says that the list is the invite's own. A check against the policy would refuse every invite whenever this device's
/// policy lags the head that `tilism` sealed to.
///
/// # Errors
///
/// The refusals of agentdoc.md's rules of `commits`: 1 to 16 entries in ascending byte order of `device` with no
/// `device` twice, each `device` an account name and each `commit` 64 lower-case hexadecimal digits.
pub(super) fn commits_detail(document: &Document) -> Result<Detail, Refusal> {
    Ok(Detail::labelled(
        "devices of the invite's seal, as the invite says",
        show::list(commit_devices(document)?),
    ))
}

fn commit_devices(document: &Document) -> Result<Vec<&str>, Refusal> {
    let commits = document.objects("commits", |entry| {
        Ok((entry.string("device")?, entry.string("commit")?))
    })?;
    if commits.is_empty() {
        return Err(document.refuse("the commits are empty"));
    }
    for (device, commit) in &commits {
        check_account_name(device)
            .map_err(|_| document.refuse("a commit's device is not an account name"))?;
        if !is_digest(commit) {
            return Err(document.refuse("a commit is not 64 lower-case hexadecimal digits"));
        }
    }
    if !commits.windows(2).all(|pair| pair[0].0 < pair[1].0) {
        return Err(document
            .refuse("the commits are not in ascending byte order of device with no device twice"));
    }
    Ok(commits.into_iter().map(|(device, _)| device).collect())
}
