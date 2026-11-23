//! Which signers a change needs (policydoc.md, "How many signatures a change needs", "Recovery keys" and check 5 of
//! "Following the head").

use std::collections::BTreeSet;

use super::keys::read_view;
use super::owner::moves;
use crate::KeyLine;
use crate::change::{RecoverySigners, identity_view};
use crate::policy::Doc;
use crate::show::number;
use crate::text::Text;

/// The signers that a change needs: the 3 counts of check 5.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Need {
    /// How many distinct admin keys of the stored policy must sign, which is `need`.
    pub(crate) signatures: u64,
    /// How many admin keys the stored policy has.
    pub(crate) of: usize,
    /// Whether a recovery key of the stored policy must be among the signers, which a change against the recovery keys
    /// asks when the stored policy has one.
    pub(crate) recovery: bool,
    /// What the document's own admin keys must sign when the admin keys or the threshold change, and `None` otherwise.
    pub(crate) own: Option<Own>,
}

/// The first count of check 5 that the signers of a change fall short of.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Shortfall {
    /// Fewer distinct admin keys of the stored policy signed than `need`.
    Quorum { signed: usize, needed: u64 },
    /// The change is against the recovery keys of the stored policy, which has one, and none of them signed.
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
        self.worded(None)
    }

    /// [`Self::text`] with the stored policy named as whose admin keys the first count reads, such as `2 of 3 admin keys
    /// of the stored policy`.
    pub(crate) fn text_of_stored(self) -> Text {
        self.worded(Some(" of the stored policy"))
    }

    /// Who must sign a change of the recovery keys: a recovery key when the stored policy has one, and otherwise its
    /// admin threshold alone. A change of the recovery keys moves an admin key's kind or presence, which can take over a
    /// server, so `signatures` is the stored policy's threshold whenever this is read.
    pub(crate) fn recovery_signers(self) -> RecoverySigners {
        RecoverySigners::of_head(self.recovery, self.signatures, self.of)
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

    fn worded(self, whose: Option<&'static str>) -> Text {
        let mut parts = vec![
            number(self.signatures),
            Text::fixed(" of "),
            number(self.of),
            Text::fixed(" admin keys"),
        ];
        parts.extend(whose.map(Text::fixed));
        if self.recovery {
            parts.push(Text::fixed(", a recovery key among them"));
        }
        if let Some(own) = self.own {
            parts.extend([
                Text::fixed(", and "),
                number(own.signatures),
                Text::fixed(" of its own "),
                number(own.of),
                Text::fixed(" admin keys"),
            ]);
        }
        Text::join(parts)
    }
}

/// What the change from `head` to `next` needs.
///
/// `need` is the head's threshold when the change can take over a server, and 1 for any other change. A change can take
/// over a server when the admin keys differ (each key's encoding with its label and kind), the read keys differ (each
/// key's identity with its device and seal key), the break-glass keys differ by identity, the owner's grants move, or
/// the threshold differs in either direction. The admin keys compare by encoding because verifiers trust exact
/// encodings, so rewriting an admin key as its FIDO twin is a change and rewriting a read key so is none.
///
/// A recovery key of the head must sign when the head has one and the change is against the recovery keys: the
/// recovery keys differ by encoding, or the threshold differs. The document's own threshold of its own keys must sign
/// when the admin keys or the threshold differ.
pub(crate) fn need(head: &Doc, next: &Doc) -> Need {
    let threshold_moves = head.admin_threshold != next.admin_threshold;
    let admin_keys_move = admin_encodings(head) != admin_encodings(next);
    let takes_over = admin_keys_move
        || threshold_moves
        || read_view(head).keys().ne(read_view(next).keys())
        || identity_view(&head.break_glass)
            .keys()
            .ne(identity_view(&next.break_glass).keys())
        || !moves(head, next).is_empty();
    let against_recovery = threshold_moves || recovery_encodings(head) != recovery_encodings(next);
    Need {
        signatures: if takes_over { head.admin_threshold } else { 1 },
        of: head.admin_keys.len(),
        recovery: against_recovery && head.recovery_keys().next().is_some(),
        own: (admin_keys_move || threshold_moves).then_some(Own {
            signatures: next.admin_threshold,
            of: next.admin_keys.len(),
        }),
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
