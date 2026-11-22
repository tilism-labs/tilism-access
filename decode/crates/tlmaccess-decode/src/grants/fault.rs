//! The refusal of a grants document.

use std::fmt;

use crate::document::{self, Reason};

/// Why a grants document is refused: the verdict of the document readers, in a type of its own.
///
/// The policy reader refuses with [`document::Fault`] itself, and `Refusal` converts that one into its policy variant.
/// If this were the same type, a `?` in the describer of grants documents would compile and report a grants refusal as
/// a policy one, so this wraps it and has no conversion into [`Refusal`](crate::Refusal). The describer names the
/// grants variant itself.
///
/// ```compile_fail
/// use tlmaccess_decode::{Refusal, grants};
///
/// fn refusal(fault: grants::Fault) -> Refusal {
///     fault.into()
/// }
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fault(document::Fault);

impl Fault {
    /// Why the document was refused.
    #[must_use]
    pub const fn reason(&self) -> Reason {
        self.0.reason()
    }

    /// The sentence about the rule.
    #[must_use]
    pub fn detail(&self) -> &str {
        self.0.detail()
    }
}

impl From<document::Fault> for Fault {
    fn from(fault: document::Fault) -> Self {
        Self(fault)
    }
}

impl fmt::Display for Fault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.0, f)
    }
}

impl std::error::Error for Fault {}
