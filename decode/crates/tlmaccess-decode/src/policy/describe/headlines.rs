//! The headlines of a policy (signer.md, "Approval headlines"): what each change of its key and trust fields does, in
//! the class of that section's 4 steps and in the describer's own words, with a recovery key's change and the threshold
//! named as `policydoc.md`'s "Recovery keys" says.
//!
//! Each field's facts come from the comparison that its rows in the Details use ([`by_identity`], [`recovery_delta`]
//! and [`Delta::between`] over the same views), so a field has 1 comparison and 2 views of it. A key that a change
//! removes is named by the head, and 1 that it adds by the new document, because a removed key is what the head held it
//! as and an added key is what the new document will hold it as. A headline of a field that `policydoc.md`'s "How many
//! signatures a change needs" holds to the head's threshold never folds ([`held_to_threshold`]).

use super::keys::by_identity;
use super::need::held_to_threshold;
use super::report::{Kind, Report, nothing};
use crate::KeyLine;
use crate::change::{ChangeKind, Delta, Shown, identity_view, recovery_delta};
use crate::document::ADMIN_KINDS;
use crate::headline::{Class, Headline, KeyName, Line, Name};
use crate::policy::{AdminKey, Doc, ReadKey, Service, Services};
use crate::refusal::{Field, Refusal, TextFault};

/// The JSON keys of the policy's fields, which sort a document's headlines in canonical order.
pub(crate) mod field {
    pub(crate) const ADMIN_KEYS: &str = "admin_keys";
    pub(crate) const ADMIN_THRESHOLD: &str = "admin_threshold";
    pub(crate) const AGENTS: &str = "agents";
    pub(crate) const BREAK_GLASS: &str = "break_glass";
    pub(crate) const CA_HOST: &str = "ca_host";
    pub(crate) const DELEGATIONS: &str = "delegations";
    pub(crate) const EXPIRES: &str = "expires";
    pub(crate) const GRANTS: &str = "grants";
    pub(crate) const HOSTS: &str = "hosts";
    pub(crate) const NARROWING_KEY: &str = "narrowing_key";
    pub(crate) const READ_KEYS: &str = "read_keys";
    pub(crate) const REVOKED_HOST_KEYS: &str = "revoked_host_keys";
    pub(crate) const ROLES: &str = "roles";
    pub(crate) const ROUTINE_CA: &str = "routine_ca";
    pub(crate) const ROUTINE_CA_OPERATOR: &str = "routine_ca_operator";
    pub(crate) const ROUTINE_SYNC_HOURS: &str = "routine_sync_hours";
    pub(crate) const SERVICES: &str = "services";
    pub(crate) const SYNC_KEYS: &str = "sync_keys";
}

/// The headlines of `new` against `stored`, the policy that it is described against, or against the document with
/// nothing in it when none is stored, as signer.md judges a document with no earlier version. `report` is the same
/// comparison's rows. The `tenant`, `version` and `previous` get none, because they place the document in its chain.
///
/// The access fields (the agents, the roles, the grants, the hosts and the delegations) are told by the kind of their
/// change alone, which names no value, so that a policy whose only change is to them never opens as one that changes
/// nothing.
///
/// # Errors
///
/// [`Refusal::Description`] for a name of either document outside its grammar, which their reader refused already, so
/// it is a bug of the caller.
pub(super) fn headlines(
    stored: Option<&Doc>,
    new: &Doc,
    report: &Report,
) -> Result<Vec<Headline>, Refusal> {
    let nothing = nothing();
    let old = stored.unwrap_or(&nothing);
    let mut lines = Lines {
        old,
        new,
        recovery_signs: old.recovery_keys().next().is_some(),
        out: Vec::new(),
    };
    lines.keys_of_devices()?;
    lines.recovery_keys()?;
    lines.threshold();
    lines.break_glass();
    lines.ca_host()?;
    lines.expires();
    lines.narrowing_key();
    lines.revoked_host_keys();
    lines.routine_ca();
    if stored.is_some() {
        // A comparison with nothing has no operator to change from, as its row says.
        lines.operator();
    }
    lines.sync_hours();
    lines.services();
    lines.sync_keys();
    lines.access(report);
    Ok(lines.out)
}

/// The headlines of 1 comparison as they are made.
struct Lines<'a> {
    old: &'a Doc,
    new: &'a Doc,
    /// Whether the head has a recovery key, so that a change against the recovery keys needs 1 of their signatures.
    recovery_signs: bool,
    out: Vec<Headline>,
}

impl Lines<'_> {
    fn push(&mut self, field: &'static str, subject: Line, class: Option<Class>, line: Line) {
        let headline = Headline::new(field, subject, 0, class, line);
        self.out
            .push(if held_to_threshold(field, self.old, self.new) {
                headline.never_folds()
            } else {
                headline
            });
    }

    /// `line` with the recovery key's signature that a change against the recovery keys needs, when the head has a
    /// recovery key to give it (policydoc.md, "Recovery keys").
    fn against_recovery(&self, line: Line) -> Line {
        if self.recovery_signs {
            Line::join([
                line,
                Line::fixed(", which needs a recovery key's signature"),
            ])
        } else {
            line
        }
    }

    /// The admin keys that are not recovery keys and the read keys, with an admin key and the read key whose `device`
    /// is its `label` as 1 device when both come in or both go out (signer.md, "Approval headlines").
    fn keys_of_devices(&mut self) -> Result<(), Refusal> {
        let (old, new) = (self.old, self.new);
        let admins = by_identity(&old.admin_keys, &new.admin_keys, |admin| &admin.key);
        let reads = by_identity(&old.read_keys, &new.read_keys, |read| &read.key);
        let added = Devices::of(
            admins.added.iter().map(|(_, admin)| *admin),
            reads.added.iter().map(|(_, read)| *read),
        );
        let removed = Devices::of(
            admins.removed.iter().map(|(_, admin)| *admin),
            reads.removed.iter().map(|(_, read)| *read),
        );
        self.devices(&added, &removed)?;
        self.lone_keys(&added, &removed)?;
        for (_, was, now) in admins.kept {
            self.kept_admin_key(was, now)?;
        }
        for (_, was, now) in reads.kept {
            self.kept_read_key(was, now)?;
        }
        Ok(())
    }

    /// The devices that come in and go out, each as 1 headline that names it by its label alone.
    fn devices(&mut self, added: &Devices<'_>, removed: &Devices<'_>) -> Result<(), Refusal> {
        for (admin, read) in &added.both {
            let label = Name::account(&admin.label)?;
            let mut keys = vec![
                Line::join([Line::fixed("admin key "), Line::fingerprint(&admin.key)]),
                Line::join([Line::fixed("read key "), Line::fingerprint(&read.key)]),
            ];
            keys.extend(seal(read));
            let line = Line::join([
                Line::fixed("Add "),
                Line::name(&label),
                Line::fixed(" to your account"),
            ]);
            self.push(
                field::ADMIN_KEYS,
                Line::name(&label),
                Some(Class::Widens),
                opened(line, keys),
            );
        }
        for (admin, _) in &removed.both {
            let label = Name::account(&admin.label)?;
            let line = Line::join([
                Line::fixed("Remove "),
                Line::name(&label),
                Line::fixed(" from your account"),
            ]);
            self.push(
                field::ADMIN_KEYS,
                Line::name(&label),
                Some(Class::Narrows),
                line,
            );
        }
        Ok(())
    }

    /// The admin keys and the read keys that come in or go out apart from a device.
    fn lone_keys(&mut self, added: &Devices<'_>, removed: &Devices<'_>) -> Result<(), Refusal> {
        let (old, new) = (self.old, self.new);
        for admin in &added.admins {
            let name = Line::key(&KeyName::of(&admin.key, Some(new))?);
            let line = Line::join([Line::fixed("Let "), name, Line::fixed(" approve changes")]);
            let subject = Line::name(&Name::account(&admin.label)?);
            self.push(
                field::ADMIN_KEYS,
                subject,
                Some(Class::Widens),
                opened(line, vec![Line::fingerprint(&admin.key)]),
            );
        }
        for admin in &removed.admins {
            let name = Line::key(&KeyName::of(&admin.key, Some(old))?);
            let subject = Line::name(&Name::account(&admin.label)?);
            self.push(
                field::ADMIN_KEYS,
                subject,
                Some(Class::Narrows),
                Line::join([Line::fixed("Remove "), name]),
            );
        }
        for read in &added.reads {
            let name = Line::key(&KeyName::of(&read.key, Some(new))?);
            let line = Line::join([Line::fixed("Let "), name, Line::fixed(" read your account")]);
            let keys = [Line::fingerprint(&read.key)].into_iter().chain(seal(read));
            let subject = Line::name(&Name::account(&read.device)?);
            self.push(
                field::READ_KEYS,
                subject,
                Some(Class::Widens),
                opened(line, keys.collect()),
            );
        }
        for read in &removed.reads {
            let name = Line::key(&KeyName::of(&read.key, Some(old))?);
            let subject = Line::name(&Name::account(&read.device)?);
            self.push(
                field::READ_KEYS,
                subject,
                Some(Class::Narrows),
                Line::join([Line::fixed("Remove "), name]),
            );
        }
        Ok(())
    }

    /// An admin key that both documents hold by identity. A move to or from `recovery` is the recovery keys' own
    /// ([`Self::recovery_keys`]), and so is a new encoding of a recovery key, which the chain rule compares by encoding.
    fn kept_admin_key(&mut self, was: &AdminKey, now: &AdminKey) -> Result<(), Refusal> {
        let (old_label, new_label) = (Name::account(&was.label)?, Name::account(&now.label)?);
        let fingerprint = || vec![Line::fingerprint(&now.key)];
        let designation = was.is_recovery() || now.is_recovery();
        if !designation && was.key.wire() != now.key.wire() {
            // Verifiers trust exact encodings, so the new encoding is a key that can approve and the old one is gone.
            let line = Line::join([
                Line::fixed("Replace "),
                Line::name(&old_label),
                Line::fixed("'s admin key"),
            ]);
            self.push(
                field::ADMIN_KEYS,
                Line::name(&old_label),
                Some(Class::Widens),
                opened(line, fingerprint()),
            );
        }
        if was.label != now.label {
            let line = Line::join([
                Line::fixed("Rename "),
                Line::name(&old_label),
                Line::fixed("'s admin key to "),
                Line::name(&new_label),
            ]);
            self.push(
                field::ADMIN_KEYS,
                Line::name(&old_label),
                Some(Class::Neutral),
                opened(line, fingerprint()),
            );
        }
        if !designation && was.kind != now.kind {
            let line = Line::join([
                Line::fixed("Change how "),
                Line::name(&new_label),
                Line::fixed("'s admin key is held from "),
                kind(was)?,
                Line::fixed(" to "),
                kind(now)?,
            ]);
            self.push(
                field::ADMIN_KEYS,
                Line::name(&new_label),
                Some(Class::Neutral),
                opened(line, fingerprint()),
            );
        }
        Ok(())
    }

    /// A read key that both documents hold by identity: a new `device` is a rename, a new seal key widens, because
    /// every later invite's secret goes to whoever holds its private half, and a seal key that goes is no step that
    /// signer.md names, so it widens by step 4.
    fn kept_read_key(&mut self, was: &ReadKey, now: &ReadKey) -> Result<(), Refusal> {
        let (old_device, new_device) = (Name::account(&was.device)?, Name::account(&now.device)?);
        if was.device != now.device {
            let line = Line::join([
                Line::fixed("Rename "),
                Line::name(&old_device),
                Line::fixed("'s read key to "),
                Line::name(&new_device),
            ]);
            self.push(
                field::READ_KEYS,
                Line::name(&old_device),
                Some(Class::Neutral),
                opened(line, vec![Line::fingerprint(&now.key)]),
            );
        }
        let point = |read: &ReadKey| read.seal_key.as_ref().map(|seal| seal.point().to_vec());
        if point(was) == point(now) {
            return Ok(());
        }
        let line = match &now.seal_key {
            Some(seal) => opened(
                Line::join([
                    Line::fixed("Give "),
                    Line::name(&new_device),
                    Line::fixed("'s read key a new seal key"),
                ]),
                vec![Line::seal_fingerprint(seal)],
            ),
            None => Line::join([
                Line::fixed("Remove the seal key of "),
                Line::name(&new_device),
                Line::fixed("'s read key"),
            ]),
        };
        let class = now.seal_key.as_ref().map(|_| Class::Widens);
        self.push(field::READ_KEYS, Line::name(&new_device), class, line);
        Ok(())
    }

    /// The recovery keys, by encoding: a key that comes in, or an admin key that becomes one, widens, and a key that
    /// goes, or stops being one, narrows (policydoc.md, "Recovery keys").
    fn recovery_keys(&mut self) -> Result<(), Refusal> {
        let (old, new) = (self.old, self.new);
        let delta = recovery_delta(old.recovery_keys(), new.recovery_keys());
        for (_, key) in delta.added {
            let label = label_of(new, key)?;
            let designated = old.admin_key(key).is_some();
            let line = if designated {
                Line::join([
                    Line::fixed("Make "),
                    Line::name(&label),
                    Line::fixed("'s admin key a recovery key"),
                ])
            } else {
                Line::join([Line::fixed("Add recovery key "), Line::name(&label)])
            };
            let line = opened(self.against_recovery(line), vec![Line::fingerprint(key)]);
            self.push(
                field::ADMIN_KEYS,
                Line::name(&label),
                Some(Class::Widens),
                line,
            );
        }
        for (_, key) in delta.removed {
            let label = label_of(old, key)?;
            let kept = new.admin_key(key).is_some();
            let line = if kept {
                Line::join([
                    Line::fixed("Stop "),
                    Line::name(&label),
                    Line::fixed("'s admin key being a recovery key"),
                ])
            } else {
                Line::join([Line::fixed("Remove recovery key "), Line::name(&label)])
            };
            let line = self.against_recovery(line);
            self.push(
                field::ADMIN_KEYS,
                Line::name(&label),
                Some(Class::Narrows),
                line,
            );
        }
        Ok(())
    }

    /// The threshold, with both thresholds as "<t> of <n> admin keys" (policydoc.md, "Recovery keys"). Against
    /// nothing there is no threshold to name beside the new one.
    fn threshold(&mut self) {
        let (old, new) = (self.old, self.new);
        let (was, now) = (old.admin_threshold, new.admin_threshold);
        if was == now {
            return;
        }
        let of = |threshold: u64, doc: &Doc| {
            Line::join([
                Line::number(threshold),
                Line::fixed(" of "),
                Line::counted(doc.admin_keys.len(), "admin key", "admin keys"),
            ])
        };
        let instead = || Line::join([Line::fixed(", instead of "), of(was, old)]);
        let (class, line) = if was == 0 {
            (
                Class::Widens,
                Line::join([
                    Line::fixed("Let "),
                    of(now, new),
                    Line::fixed(" approve changes"),
                ]),
            )
        } else if now < was {
            (
                Class::Widens,
                Line::join([
                    Line::fixed("Let "),
                    of(now, new),
                    Line::fixed(" approve changes"),
                    instead(),
                ]),
            )
        } else {
            (
                Class::Narrows,
                Line::join([
                    Line::fixed("Require "),
                    of(now, new),
                    Line::fixed(" to approve changes"),
                    instead(),
                ]),
            )
        };
        let line = self.against_recovery(line);
        self.push(
            field::ADMIN_THRESHOLD,
            Line::fixed("threshold"),
            Some(class),
            line,
        );
    }

    fn break_glass(&mut self) {
        let (old, new) = (self.old, self.new);
        let delta = Delta::between(
            &identity_view(&old.break_glass),
            &identity_view(&new.break_glass),
        );
        for (_, key) in delta.added {
            let line = Line::join([
                Line::fixed("Add emergency key "),
                Line::fingerprint(key),
                Line::fixed(" for every server"),
            ]);
            self.push(
                field::BREAK_GLASS,
                Line::fingerprint(key),
                Some(Class::Widens),
                line,
            );
        }
        for (_, key) in delta.removed {
            let line = Line::join([Line::fixed("Remove emergency key "), Line::fingerprint(key)]);
            self.push(
                field::BREAK_GLASS,
                Line::fingerprint(key),
                Some(Class::Narrows),
                line,
            );
        }
    }

    /// The machine that runs the routine CA, whose every change no step of signer.md's classes judges, so it widens by
    /// step 4.
    fn ca_host(&mut self) -> Result<(), Refusal> {
        let (old, new) = (self.old, self.new);
        let at = |name: &str| -> Result<Line, Refusal> { Ok(Line::name(&Name::host(name)?)) };
        let line = match (&old.ca_host, &new.ca_host) {
            (None, Some(now)) => opened(
                Line::join([Line::fixed("Run the routine CA on "), at(&now.name)?]),
                vec![relay(&now.relay_key)],
            ),
            (Some(was), Some(now)) if now.name != was.name => opened(
                Line::join([Line::fixed("Move the routine CA to "), at(&now.name)?]),
                vec![relay(&now.relay_key)],
            ),
            (Some(was), Some(now)) if !now.differing(was).is_empty() => opened(
                Line::join([
                    Line::fixed("Replace the relay key of the routine CA on "),
                    at(&now.name)?,
                ]),
                vec![relay(&now.relay_key)],
            ),
            (Some(was), None) => Line::join([
                Line::fixed("Name no machine for the routine CA, instead of "),
                at(&was.name)?,
            ]),
            _ => return Ok(()),
        };
        self.push(field::CA_HOST, Line::fixed("ca_host"), None, line);
        Ok(())
    }

    /// A later `expires` keeps all the routine and delegated access alive longer, so it widens and names the new time.
    fn expires(&mut self) {
        let (old, new) = (self.old, self.new);
        let (was, now) = (old.expires, new.expires);
        if was == now {
            return;
        }
        let (class, words) = if now > was {
            (Class::Widens, "Keep this policy in force until ")
        } else {
            (Class::Narrows, "End this policy sooner, at ")
        };
        let line = Line::join([Line::fixed(words), Line::signed_time(now)]);
        self.push(field::EXPIRES, Line::fixed("expires"), Some(class), line);
    }

    /// The `narrowing_key`, whose every change widens: a new key can narrow routine access in the coordinator's place,
    /// and its removal ends the coordinator's way to narrow it and lets its records lapse (signer.md, step 1).
    fn narrowing_key(&mut self) {
        let (old, new) = (self.old, self.new);
        let line = match (&old.narrowing_key, &new.narrowing_key) {
            (None, Some(now)) => opened(
                Line::fixed("Let the narrowing key narrow routine access"),
                vec![Line::fingerprint(now)],
            ),
            (Some(was), Some(now)) if was.identity() != now.identity() => opened(
                Line::fixed("Replace the narrowing key"),
                vec![Line::fingerprint(now)],
            ),
            (Some(_), None) => Line::fixed(
                "Remove the narrowing key, which ends the coordinator's way to narrow routine access",
            ),
            _ => return,
        };
        self.push(
            field::NARROWING_KEY,
            Line::fixed("narrowing_key"),
            Some(Class::Widens),
            line,
        );
    }

    fn revoked_host_keys(&mut self) {
        let (old, new) = (self.old, self.new);
        let delta = Delta::between(
            &identity_view(&old.revoked_host_keys),
            &identity_view(&new.revoked_host_keys),
        );
        for (_, key) in delta.removed {
            let line = Line::join([
                Line::fixed("Trust host key "),
                Line::fingerprint(key),
                Line::fixed(" again"),
            ]);
            self.push(
                field::REVOKED_HOST_KEYS,
                Line::fingerprint(key),
                Some(Class::Widens),
                line,
            );
        }
        for (_, key) in delta.added {
            let line = Line::join([
                Line::fixed("Stop trusting host key "),
                Line::fingerprint(key),
            ]);
            self.push(
                field::REVOKED_HOST_KEYS,
                Line::fingerprint(key),
                Some(Class::Narrows),
                line,
            );
        }
    }

    fn routine_ca(&mut self) {
        let (old, new) = (self.old, self.new);
        let (class, line) = match (&old.routine_ca, &new.routine_ca) {
            (None, Some(now)) => (
                Class::Widens,
                opened(
                    Line::fixed("Let the routine CA sign routine logins"),
                    vec![Line::fingerprint(now)],
                ),
            ),
            (Some(was), Some(now)) if was.identity() != now.identity() => (
                Class::Widens,
                opened(
                    Line::fixed("Replace the routine CA"),
                    vec![Line::fingerprint(now)],
                ),
            ),
            (Some(_), None) => (Class::Narrows, Line::fixed("Remove the routine CA")),
            _ => return,
        };
        self.push(
            field::ROUTINE_CA,
            Line::fixed("routine_ca"),
            Some(class),
            line,
        );
    }

    /// Who holds the routine CA's private half, whose every change no step of signer.md's classes judges, so it widens
    /// by step 4.
    fn operator(&mut self) {
        let (old, new) = (self.old, self.new);
        let vendor = new.vendor_operated();
        if old.vendor_operated() == vendor {
            return;
        }
        let line = Line::fixed(if vendor {
            "Let the vendor run the routine CA"
        } else {
            "Run the routine CA yourself, instead of the vendor"
        });
        self.push(
            field::ROUTINE_CA_OPERATOR,
            Line::fixed("routine_ca_operator"),
            None,
            line,
        );
    }

    /// `routine_sync_hours`, whose absence means that routine access never drops, so higher hours or none widen.
    fn sync_hours(&mut self) {
        let (old, new) = (self.old, self.new);
        let hours = |count: u64| Line::counted(count, "hour", "hours");
        let (class, line) = match (old.routine_sync_hours, new.routine_sync_hours) {
            (Some(was), Some(now)) if now > was => (
                Class::Widens,
                Line::join([
                    Line::fixed("Let routine access last "),
                    hours(now),
                    Line::fixed(" without a sync, instead of "),
                    hours(was),
                ]),
            ),
            (Some(was), Some(now)) if now < was => (
                Class::Narrows,
                Line::join([
                    Line::fixed("Drop routine access after "),
                    hours(now),
                    Line::fixed(" without a sync, instead of "),
                    hours(was),
                ]),
            ),
            (None, Some(now)) => (
                Class::Narrows,
                Line::join([
                    Line::fixed("Drop routine access after "),
                    hours(now),
                    Line::fixed(" without a sync"),
                ]),
            ),
            (Some(was), None) => (
                Class::Widens,
                Line::join([
                    Line::fixed(
                        "Let routine access no longer drop when a server misses its syncs, instead of after ",
                    ),
                    hours(was),
                ]),
            ),
            _ => return,
        };
        self.push(
            field::ROUTINE_SYNC_HOURS,
            Line::fixed("routine_sync_hours"),
            Some(class),
            line,
        );
    }

    /// The services, whose every change widens and names no URL, because a URL is text that no grammar of a headline
    /// holds. The console's old and new URL are open in the change instead (signer.md, item 6 of the open values).
    fn services(&mut self) {
        type Of = fn(&Services) -> Option<&Service>;
        let (old, new) = (self.old, self.new);
        let roles: [(&'static str, &'static str, &'static str, Of); 2] = [
            (
                "coordinator",
                "your coordinator",
                "your coordinator's",
                |services| services.coordinator.as_ref(),
            ),
            (
                "routine CA",
                "your routine CA's service",
                "your routine CA service's",
                |services| services.ca.as_ref(),
            ),
        ];
        // A service that a document leaves out is compared as 1 that writes none of its fields.
        let none = Service {
            url: None,
            pin: None,
            root: None,
        };
        for (subject, whom, whose, of) in roles {
            let was = old.services.as_ref().and_then(of).unwrap_or(&none);
            let now = new.services.as_ref().and_then(of).unwrap_or(&none);
            let differing = now.differing(was);
            if differing.contains(&"url") {
                let line = Line::join([
                    Line::fixed("Move "),
                    Line::fixed(whom),
                    Line::fixed(" to another address"),
                ]);
                self.push(
                    field::SERVICES,
                    Line::fixed(subject),
                    Some(Class::Widens),
                    line,
                );
            }
            if differing.iter().any(|field| *field != "url") {
                let line = Line::join([
                    Line::fixed("Change how "),
                    Line::fixed(whose),
                    Line::fixed(" certificate is pinned"),
                ]);
                self.push(
                    field::SERVICES,
                    Line::fixed(subject),
                    Some(Class::Widens),
                    line,
                );
            }
        }
        if old.console_url() != new.console_url() {
            self.push(
                field::SERVICES,
                Line::fixed("console"),
                Some(Class::Widens),
                Line::fixed("Move your console to another address"),
            );
        }
    }

    /// The sync keys: removing the last one takes `routine_sync_hours` with it, so routine access no longer drops, which
    /// widens (signer.md, step 1).
    fn sync_keys(&mut self) {
        let (old, new) = (self.old, self.new);
        let delta = Delta::between(
            &identity_view(&old.sync_keys),
            &identity_view(&new.sync_keys),
        );
        for (_, key) in delta.added {
            let line = Line::join([Line::fixed("Add sync key "), Line::fingerprint(key)]);
            self.push(
                field::SYNC_KEYS,
                Line::fingerprint(key),
                Some(Class::Widens),
                line,
            );
        }
        let last = new.sync_keys.is_empty();
        for (_, key) in delta.removed {
            let removed = Line::join([Line::fixed("Remove sync key "), Line::fingerprint(key)]);
            let (class, line) = if last {
                (
                    Class::Widens,
                    Line::join([
                        removed,
                        Line::fixed(
                            ", which leaves no sync key, so routine access no longer drops",
                        ),
                    ]),
                )
            } else {
                (Class::Narrows, removed)
            };
            self.push(field::SYNC_KEYS, Line::fingerprint(key), Some(class), line);
        }
    }

    /// The access fields, 1 headline for each kind of their change in the report, in the words that the change
    /// sentence calls the kind.
    fn access(&mut self, report: &Report) {
        for kind in report.changed_kinds() {
            let field = match kind {
                Kind::OwnerGrants | Kind::Grants => field::GRANTS,
                Kind::Agents => field::AGENTS,
                Kind::Roles => field::ROLES,
                Kind::Hosts => field::HOSTS,
                Kind::Delegations => field::DELEGATIONS,
                _ => continue,
            };
            let line = Line::join([Line::fixed("Change "), Line::fixed(kind.noun())]);
            self.push(field, Line::fixed(kind.noun()), None, line);
        }
    }
}

/// The admin keys and the read keys that come in, or that go out, with those of 1 device apart. A recovery key is the
/// recovery keys' own, so it is in none of them.
struct Devices<'d> {
    both: Vec<(&'d AdminKey, &'d ReadKey)>,
    admins: Vec<&'d AdminKey>,
    reads: Vec<&'d ReadKey>,
}

impl<'d> Devices<'d> {
    fn of(
        admins: impl Iterator<Item = &'d AdminKey>,
        reads: impl Iterator<Item = &'d ReadKey>,
    ) -> Self {
        let mut reads: Vec<&ReadKey> = reads.collect();
        let mut devices = Self {
            both: Vec::new(),
            admins: Vec::new(),
            reads: Vec::new(),
        };
        for admin in admins.filter(|admin| !admin.is_recovery()) {
            match reads.iter().position(|read| read.device == admin.label) {
                Some(at) => devices.both.push((admin, reads.remove(at))),
                None => devices.admins.push(admin),
            }
        }
        devices.reads = reads;
        devices
    }
}

/// `line` with `keys`, the fingerprints that the owner compares, in parentheses at its end (signer.md, "Approval
/// headlines", item 2 of the open values).
fn opened(line: Line, keys: Vec<Line>) -> Line {
    Line::join([
        line,
        Line::fixed(" ("),
        Line::joined(", ", keys),
        Line::fixed(")"),
    ])
}

/// The seal key of `read`, as the fingerprint beside a read key that comes in.
fn seal(read: &ReadKey) -> Option<Line> {
    read.seal_key
        .as_ref()
        .map(|seal| Line::join([Line::fixed("seal key "), Line::seal_fingerprint(seal)]))
}

/// The relay key of a CA host, as the fingerprint beside it.
fn relay(key: &KeyLine) -> Line {
    Line::join([Line::fixed("relay key "), Line::fingerprint(key)])
}

/// The `label` of the admin key of `doc` that is `key` by encoding.
fn label_of<'d>(doc: &'d Doc, key: &KeyLine) -> Result<Name<'d>, Refusal> {
    let label = doc.admin_key(key).map_or("", |admin| admin.label.as_str());
    Name::account(label)
}

/// An admin key's `kind`, as the word of its enumeration (policydoc.md, "The admin key object") and never as the
/// document's text.
///
/// # Errors
///
/// [`Refusal::Description`] for a kind outside the enumeration, which the reader refused already, so it is a bug of
/// the caller.
fn kind(admin: &AdminKey) -> Result<Line, Refusal> {
    ADMIN_KINDS
        .into_iter()
        .find(|kind| *kind == admin.kind)
        .map(Line::fixed)
        .ok_or(Refusal::Description {
            field: Field::Headline,
            fault: TextFault::Empty,
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::headline::order;
    use crate::policy::CaHost;

    const LAPTOP: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAICI+OYalsDd3TYHdxzNL/0fFGVr43RSulSl7xv1WDC+L";
    const PHONE: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBex1NHjp9ltjsEeBPRJxGiThpZ87WnwuhZvcI4OFFPM";
    const RELAY: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBmzmp5z4+Ps4DMQlDXDoTGoWHCPzRZ9YRtTJDJlEAVM";

    fn admin(line: &str, label: &str) -> AdminKey {
        AdminKey {
            key: KeyLine::parse(line).expect("a key line"),
            label: label.to_owned(),
            kind: "se".to_owned(),
        }
    }

    /// A head of 2 admin keys, `laptop` and `phone`, at a threshold of 1, and a CA host.
    fn head() -> Doc {
        let mut doc = nothing();
        doc.version = 1;
        doc.expires = 2_000_000_000;
        doc.admin_keys = vec![admin(LAPTOP, "laptop"), admin(PHONE, "phone")];
        doc.admin_threshold = 1;
        doc.ca_host = Some(CaHost {
            name: "ca.example.test".to_owned(),
            relay_key: KeyLine::parse(RELAY).expect("a key line"),
        });
        doc
    }

    fn of(old: &Doc, new: &Doc) -> Vec<Headline> {
        let (report, _) = Report::between(Some(old), new);
        headlines(Some(old), new, &report).expect("a head of checked names")
    }

    #[test]
    fn a_rename_is_neutral_and_a_change_that_no_step_judges_widens() {
        type Edit = fn(&mut Doc);
        let rows: [(&str, Edit, Class); 2] = [
            (
                "a new label of an admin key",
                |doc| doc.admin_keys[1].label = "desk".to_owned(),
                Class::Neutral,
            ),
            (
                "a CA host on another machine",
                |doc| {
                    if let Some(host) = doc.ca_host.as_mut() {
                        host.name = "ca2.example.test".to_owned();
                    }
                },
                Class::Widens,
            ),
        ];
        let old = head();
        for (name, edit, want) in rows {
            let mut new = head();
            edit(&mut new);
            let classes: Vec<Class> = of(&old, &new).iter().map(Headline::class).collect();
            assert_eq!(classes, [want], "{name}");
        }
    }

    #[test]
    fn a_ca_host_that_keeps_its_name_and_gets_another_relay_key_reads_as_a_replaced_key_and_not_a_move()
     {
        let old = head();
        let mut new = head();
        if let Some(host) = new.ca_host.as_mut() {
            host.relay_key = KeyLine::parse(LAPTOP).expect("a key line");
        }
        let lines = order(Vec::new(), vec![of(&old, &new)], Vec::new()).into_lines();
        let lines: Vec<&str> = lines.iter().map(Line::as_str).collect();
        let want = format!(
            "Replace the relay key of the routine CA on ca.example.test (relay key {})",
            KeyLine::parse(LAPTOP).expect("a key line").fingerprint()
        );
        assert_eq!(lines, [want.as_str()]);
    }

    #[test]
    fn a_removal_that_the_threshold_holds_never_folds_behind_narrowings_that_sort_before_it() {
        let old = head();
        let mut new = head();
        new.admin_keys.truncate(1);
        let earlier: Vec<Headline> = ["a", "b", "c", "d", "e", "f"]
            .into_iter()
            .map(|subject| {
                Headline::new(
                    "a",
                    Line::fixed(subject),
                    0,
                    Some(Class::Narrows),
                    Line::fixed(subject),
                )
            })
            .collect();
        let lines = order(Vec::new(), vec![earlier, of(&old, &new)], Vec::new()).into_lines();
        let lines: Vec<&str> = lines.iter().map(Line::as_str).collect();
        assert!(lines.contains(&"Remove phone's admin key"), "{lines:?}");
    }
}
