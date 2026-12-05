//! How every approval opens (signer.md, "Approval headlines"): the lines that say what changes in the owner's words.
//!
//! A headline holds only a value that passed a grammar of `policydoc.md`'s or `bundle.md`'s "Grammars", a value of a
//! fixed type, or the describer's own words, so no text that a requester or the coordinator writes can reach one. The
//! types here hold that rule: [`Line`] is the only type that [`crate::Description::new`] takes for a headline, and it is
//! built only from a [`Name`], which its constructor checks, a [`KeyName`], which names a key by the verified head, a
//! fixed phrase, a number, a duration, a time or a fingerprint. [`order`] is the 1 owner of the order, the fold and the
//! headline that the OS prompt's reason names ([`Ordered::reason`]), and [`reason_from`] the reason of a fixed form.
//!
//! The rules that pick a headline's words and its class belong to each describer, which hands its headlines to
//! [`order`] and never sorts or folds them itself.

mod key;
mod line;
mod name;
mod order;

pub use key::KeyName;
pub use line::Line;
pub use name::Name;
pub use order::{Class, Headline};
pub(crate) use order::{DropLine, Ordered, order, reason_from};
