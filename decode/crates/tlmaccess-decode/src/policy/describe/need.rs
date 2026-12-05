//! Which signers a change needs (policydoc.md, "How many signatures a change needs", "Recovery keys" and check 5 of
//! "Following the head").

use std::collections::BTreeSet;

use super::headlines::field;
use super::keys::read_view;
use super::owner::moves;
use super::services::console_moves;
use crate::KeyLine;
use crate::change::{identities, identity_view};
use crate::headline::Line;
use crate::policy::Doc;
use crate::text::Text;

/// The signers that a change needs: the 3 counts of check 5.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Need {
    /// How many distinct admin keys of the stored policy must sign, which is `need`.
    pub(crate) signatures: u64,
    /// How many admin keys the stored policy has.
    pub(crate) of: usize,
    /// Whether a recovery key of the stored policy must be among the signers, which a change against the recovery keys
    /// asks when the stored policy or the document has one. A stored policy with none has none to sign, so a document
    /// that designates the first recovery keys after it never meets this.
    pub(crate) recovery: bool,
    /// What the document's own admin keys must sign when the admin keys or the threshold change, and `None` otherwise.
    pub(crate) own: Option<Own>,
}

/// The first count of check 5 that the signers of a change fall short of.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Shortfall {
    /// Fewer distinct admin keys of the stored policy signed than `need`.
    Quorum { signed: usize, needed: u64 },
    /// The change is against the recovery keys, the stored policy or the document has one, and no recovery key of the
    /// stored policy signed, which is always so when it has none.
    Recovery,
    /// The admin keys or the threshold change, and fewer of the document's own admin keys, by encoding, signed than its
    /// own threshold.
    OwnQuorum { signed: usize, needed: u64 },
}

/// The document's own threshold of its own admin keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Own {
    /// The document's `admin_threshold`.
    pub(crate) signatures: u64,
    /// How many admin keys the document has.
    pub(crate) of: usize,
}

impl Need {
    /// `signatures` of the `of` admin keys of the stored policy, and nothing else.
    pub(crate) const fn of_stored(signatures: u64, of: usize) -> Self {
        Self {
            signatures,
            of,
            recovery: false,
            own: None,
        }
    }

    /// What the change needs, such as `2 of 3 admin keys, a recovery key among them, and 2 of its own 3 admin keys`.
    pub(crate) fn text(self) -> Text {
        self.worded(None).text()
    }

    /// [`Self::text`] as a headline's [`Line`], with the stored policy named as whose admin keys the first count reads,
    /// such as `2 of 3 admin keys of the stored policy`.
    pub(crate) fn line_of_stored(self) -> Line {
        self.worded(Some(" of the stored policy"))
    }

    /// Whether `signers`, the signers of the change from `was` to `next` that this is the need of, meet each of the 3
    /// counts of check 5, in order.
    ///
    /// `signers` are distinct keys that the verifier trusted, so a key and its FIDO twin are 1 signer. Counts 1 and 2 read
    /// a signer by identity, so the twin of a key of `was` that `next` lists counts as that key. Count 3 reads it by
    /// encoding, so a key that `next` lists counts only when that exact encoding signed. A need that does not fit a count
    /// is not met, so that the check fails closed.
    ///
    /// # Errors
    ///
    /// The first count that `signers` fall short of.
    pub(crate) fn met_by(
        self,
        was: &Doc,
        next: &Doc,
        signers: &[&KeyLine],
    ) -> Result<(), Shortfall> {
        let of_was = signers
            .iter()
            .filter(|signer| {
                was.admin_keys
                    .iter()
                    .any(|admin| same_identity(&admin.key, signer))
            })
            .count();
        if !meets(of_was, self.signatures) {
            return Err(Shortfall::Quorum {
                signed: of_was,
                needed: self.signatures,
            });
        }
        if self.recovery
            && !signers
                .iter()
                .any(|signer| was.recovery_keys().any(|key| same_identity(key, signer)))
        {
            return Err(Shortfall::Recovery);
        }
        if let Some(own) = self.own {
            let of_next = signers
                .iter()
                .filter(|signer| next.has_admin_key(signer))
                .count();
            if !meets(of_next, own.signatures) {
                return Err(Shortfall::OwnQuorum {
                    signed: of_next,
                    needed: own.signatures,
                });
            }
        }
        Ok(())
    }

    fn worded(self, whose: Option<&'static str>) -> Line {
        let mut parts = vec![
            Line::number(self.signatures),
            Line::fixed(" of "),
            Line::number(self.of),
            Line::fixed(" admin keys"),
        ];
        parts.extend(whose.map(Line::fixed));
        if self.recovery {
            parts.push(Line::fixed(", a recovery key among them"));
        }
        if let Some(own) = self.own {
            parts.extend([
                Line::fixed(", and "),
                Line::number(own.signatures),
                Line::fixed(" of its own "),
                Line::number(own.of),
                Line::fixed(" admin keys"),
            ]);
        }
        Line::join(parts)
    }
}

/// What the change from `head` to `next` needs.
///
/// `need` is the head's threshold when the change can take over a server or trusts a stolen host key again, and 1 for
/// any other change. That is when the admin keys differ (each key's encoding with its label and kind), the read keys
/// differ (each key's identity with its device and seal key), the break-glass keys differ by identity, a revoked host
/// key of `head` is not among those of `next` by identity, the owner's grants move, the console URL differs (an absent
/// one included), or the threshold differs in either direction. The other services stay at 1, because the coordinator
/// and the CA that they name can't grant access. The admin keys compare by encoding because verifiers trust exact
/// encodings, so rewriting an admin key as its FIDO twin is a change and rewriting a read key so is none. Adding a
/// revoked host key alone needs 1, so that the owner revokes a lost host key from 1 device at once.
///
/// A recovery key of the head must sign when the change is against the recovery keys (they differ by encoding, the
/// threshold differs, or the console URL differs, an absent one included) and the head or `next` has one. A head with
/// none has none to sign, so only a tenant's first document designates recovery keys, and a later one that designates
/// the first is refused, while a console that moves under a head with none needs the threshold alone. The document's own
/// threshold of its own keys must sign when the admin keys or the threshold differ.
pub(crate) fn need(head: &Doc, next: &Doc) -> Need {
    let threshold_moves = held_to_threshold(field::ADMIN_THRESHOLD, head, next);
    let admin_keys_move = held_to_threshold(field::ADMIN_KEYS, head, next);
    let console_moves = held_to_threshold(field::SERVICES, head, next);
    let quorum = HELD
        .into_iter()
        .any(|field| held_to_threshold(field, head, next));
    let (head_recovery, next_recovery) = (recovery_encodings(head), recovery_encodings(next));
    let against_recovery = threshold_moves || console_moves || head_recovery != next_recovery;
    Need {
        signatures: if quorum { head.admin_threshold } else { 1 },
        of: head.admin_keys.len(),
        recovery: against_recovery && !(head_recovery.is_empty() && next_recovery.is_empty()),
        own: (admin_keys_move || threshold_moves).then_some(Own {
            signatures: next.admin_threshold,
            of: next.admin_keys.len(),
        }),
    }
}

/// What a closure of `head` needs (signin.md, "What a closure needs"): `admin_threshold` signatures by the closing keys
/// of `head`, its admin keys that are neither recovery keys nor key files, and nothing else, so `of` counts those keys
/// alone and `recovery` is `false`. A key and its FIDO twin are 1 signer, and an admin key that shares its identity with
/// a recovery key or a key file is left out, as Go's `policydoc.ClosureKeys` leaves it out by identity. This is the
/// decoder's 1 count of closure signers, the twin of `policydoc.ClosureShortfall`.
///
/// `None` when the head can't close, because those keys number fewer than its threshold, so no set of signers meets
/// the need and the coordinator refuses every closure of it with `CannotClose`.
pub(crate) fn closure_need(head: &Doc) -> Option<Need> {
    let mut closers: Vec<&KeyLine> = Vec::new();
    for admin in &head.admin_keys {
        let key = &admin.key;
        let left_out = head
            .admin_keys
            .iter()
            .filter(|other| other.is_recovery() || other.is_key_file())
            .any(|other| same_identity(&other.key, key));
        let counted = closers.iter().any(|closer| same_identity(closer, key));
        if !left_out && !counted {
            closers.push(key);
        }
    }
    let can_close = head.admin_threshold >= 1 && meets(closers.len(), head.admin_threshold);
    can_close.then_some(Need::of_stored(head.admin_threshold, closers.len()))
}

/// The fields of a policy that [`held_to_threshold`] can hold, in canonical order.
const HELD: [&str; 7] = [
    field::ADMIN_KEYS,
    field::ADMIN_THRESHOLD,
    field::BREAK_GLASS,
    field::GRANTS,
    field::READ_KEYS,
    field::REVOKED_HOST_KEYS,
    field::SERVICES,
];

/// Whether the change of `field`, a JSON key of the policy, from `head` to `next` is one that policydoc.md's "How many
/// signatures a change needs" holds to the head's `admin_threshold`. It is the 1 rule of that section, which [`need`]
/// counts signatures by and which keeps every headline of such a field out of the fold (signer.md, "Approval
/// headlines"), so that the fold never hides what the quorum guards. Each field is compared as the section says: the
/// admin keys as triples of encoding, label and kind, the read keys as triples of identity, device and seal key, the
/// break-glass keys by identity, the revoked host keys by whether 1 of `head`'s is gone, the grants by whether the
/// owner's grants move, and the services by whether the console moves ([`console_moves`]). A field that the section
/// doesn't name is held to 1 signature.
pub(crate) fn held_to_threshold(field: &str, head: &Doc, next: &Doc) -> bool {
    match field {
        field::ADMIN_KEYS => admin_encodings(head) != admin_encodings(next),
        field::ADMIN_THRESHOLD => head.admin_threshold != next.admin_threshold,
        field::BREAK_GLASS => identity_view(&head.break_glass)
            .keys()
            .ne(identity_view(&next.break_glass).keys()),
        field::GRANTS => !moves(head, next).is_empty(),
        field::READ_KEYS => read_view(head).keys().ne(read_view(next).keys()),
        field::REVOKED_HOST_KEYS => {
            !identities(&head.revoked_host_keys).is_subset(&identities(&next.revoked_host_keys))
        }
        field::SERVICES => console_moves(head, next),
        _ => false,
    }
}

/// The admin keys as the triples of encoding, label and kind that `need` compares.
fn admin_encodings(doc: &Doc) -> BTreeSet<(&[u8], &str, &str)> {
    doc.admin_keys
        .iter()
        .map(|admin| (admin.key.wire(), admin.label.as_str(), admin.kind.as_str()))
        .collect()
}

/// The recovery keys by encoding.
fn recovery_encodings(doc: &Doc) -> BTreeSet<&[u8]> {
    doc.recovery_keys().map(KeyLine::wire).collect()
}

fn same_identity(key: &KeyLine, signer: &KeyLine) -> bool {
    key.identity() == signer.identity()
}

/// Whether `signed` distinct signers meet a count of `needed`.
fn meets(signed: usize, needed: u64) -> bool {
    usize::try_from(needed).is_ok_and(|needed| signed >= needed)
}
