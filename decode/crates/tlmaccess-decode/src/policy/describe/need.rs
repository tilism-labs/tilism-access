//! How many admin keys of the stored policy must sign a change (policydoc.md, "How many signatures a change needs").

use super::keys::{admin_view, read_view};
use super::owner::moves;
use crate::change::identity_view;
use crate::policy::Doc;
use crate::show::number;
use crate::text::Text;

/// The signatures that a change needs, and the keys they come from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Need {
    /// How many distinct admin keys of the stored policy must sign.
    pub(crate) signatures: u64,
    /// How many admin keys the stored policy has.
    pub(crate) of: usize,
}

impl Need {
    /// What the change needs of the stored policy, such as `2 of 3 admin keys`.
    pub(crate) fn text(self) -> Text {
        Text::join([
            number(self.signatures),
            Text::fixed(" of "),
            number(self.of),
            Text::fixed(" admin keys"),
        ])
    }
}

/// The `need` of the change from `head` to `next`: the head's threshold when the change can take over a server, and 1 for
/// any other change.
///
/// A change can take over a server when the admin keys differ (each key with its label and kind), the read keys differ
/// (each key with its device and seal key), the break-glass keys differ, the owner's grants move, or the threshold
/// differs in either direction. Keys are compared by identity, so rewriting a key as its FIDO twin changes nothing.
pub(crate) fn need(head: &Doc, next: &Doc) -> Need {
    let takes_over = admin_view(head).keys().ne(admin_view(next).keys())
        || read_view(head).keys().ne(read_view(next).keys())
        || identity_view(&head.break_glass)
            .keys()
            .ne(identity_view(&next.break_glass).keys())
        || !moves(head, next).is_empty()
        || head.admin_threshold != next.admin_threshold;
    Need {
        signatures: if takes_over { head.admin_threshold } else { 1 },
        of: head.admin_keys.len(),
    }
}
