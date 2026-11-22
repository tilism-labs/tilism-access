//! The members of an object whose keys are names.

/// The members of an object whose keys are names, in the key order of the document, with no name twice.
#[derive(Clone, Debug)]
pub struct Entries<T>(pub(crate) Vec<(String, T)>);

impl<T> Entries<T> {
    /// How many members there are.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether there are no members.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// The members in the key order of the document.
    pub fn members(&self) -> impl Iterator<Item = (&str, &T)> {
        self.0.iter().map(|(name, value)| (name.as_str(), value))
    }

    /// The member called `name`. It scans the members, so a caller that looks up many names builds a set first.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&T> {
        self.members()
            .find_map(|(found, value)| (found == name).then_some(value))
    }
}
