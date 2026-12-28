//! Id mapping: rewriting the ids in a list's named entries through a
//! translation the caller supplies, such as from one user namespace to another.

use alloc::vec::Vec;
use core::fmt;

use crate::{Acl, Entry, Invalid, Qualifier, Tag};

impl Acl {
    /// Translates each named user's id with `uid` and each named group's with
    /// `gid`, and returns the list in canonical order.
    ///
    /// When a list moves to where its ids mean other users, its ids need
    /// translating. That happens across a user namespace's map, or when it goes
    /// to another system's accounts. The kernel translates a list's ids itself
    /// when a process reads or sets it through a user namespace. It keeps the
    /// entries in the order they were stored, so the value it gives can have
    /// ids out of order. [`xattr::decode`] reads that value as the list this
    /// method returns.
    ///
    /// The translations are called for the named entries in canonical order,
    /// and stop at the first one that returns `None`. The owner's, owning
    /// group's, mask's and other's entries name no id, so they stay as they
    /// were.
    ///
    /// ```
    /// use file_acl::{Acl, Entry, MapError, Perm, Qualifier, Tag};
    ///
    /// let acl = Acl::new(vec![
    ///     Entry::new(Qualifier::UserObj, Perm::ALL),
    ///     Entry::new(Qualifier::User(1), Perm::READ),
    ///     Entry::new(Qualifier::GroupObj, Perm::READ),
    ///     Entry::new(Qualifier::Group(27), Perm::READ),
    ///     Entry::new(Qualifier::Mask, Perm::READ),
    ///     Entry::new(Qualifier::Other, Perm::NONE),
    /// ])?;
    /// // A namespace mapping its ids from 1 to 100000 on.
    /// let outside = |id: u32| id.checked_add(99_999);
    /// let mapped = acl.map_ids(outside, outside)?;
    /// assert_eq!(mapped.perm(Qualifier::User(100_000)), Some(Perm::READ));
    /// assert_eq!(mapped.perm(Qualifier::Group(100_026)), Some(Perm::READ));
    ///
    /// // A translation without an answer for user 1.
    /// assert_eq!(
    ///     acl.map_ids(|_| None, Some),
    ///     Err(MapError::Unmapped { tag: Tag::User, id: 1 })
    /// );
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    ///
    /// [`xattr::decode`]: crate::xattr::decode
    ///
    /// # Errors
    ///
    /// - [`MapError::Unmapped`] gives the first named entry, in canonical
    ///   order, whose translation returned `None`.
    /// - [`MapError::Invalid`] if the translated entries do not make a valid
    ///   list. Either two ids were translated to one, or an id was translated
    ///   to [`UNDEFINED_ID`](crate::UNDEFINED_ID).
    pub fn map_ids(
        &self,
        mut uid: impl FnMut(u32) -> Option<u32>,
        mut gid: impl FnMut(u32) -> Option<u32>,
    ) -> Result<Acl, MapError> {
        let mut entries = Vec::with_capacity(self.entries().len());
        for entry in self.entries() {
            let qualifier = match entry.qualifier {
                Qualifier::User(id) => {
                    Qualifier::User(uid(id).ok_or(MapError::Unmapped { tag: Tag::User, id })?)
                }
                Qualifier::Group(id) => Qualifier::Group(gid(id).ok_or(MapError::Unmapped {
                    tag: Tag::Group,
                    id,
                })?),
                object => object,
            };
            entries.push(Entry::new(qualifier, entry.perm));
        }
        Ok(Acl::new(entries)?)
    }

    /// Translates the list as [`map_ids`](Self::map_ids) does, but leaves out a
    /// named entry whose translation returns `None`.
    ///
    /// Every other entry stays as it was, the mask included. What the left-out
    /// entry granted or denied is lost. If it named a group, that can affect a
    /// member who does have an id on the other side.
    ///
    /// If the file cannot have a list at all, use [`narrowed`](Self::narrowed)
    /// instead. It gives a named user or group what their class is granted,
    /// which can be more than the list granted them.
    ///
    /// The translations are called for every named entry, in canonical order.
    ///
    /// ```
    /// use file_acl::{Acl, Entry, Perm, Qualifier};
    ///
    /// let acl = Acl::new(vec![
    ///     Entry::new(Qualifier::UserObj, Perm::ALL),
    ///     Entry::new(Qualifier::User(1), Perm::NONE),
    ///     Entry::new(Qualifier::User(2), Perm::READ),
    ///     Entry::new(Qualifier::GroupObj, Perm::READ),
    ///     Entry::new(Qualifier::Mask, Perm::READ),
    ///     Entry::new(Qualifier::Other, Perm::READ),
    /// ])?;
    /// // A namespace mapping user 1 to 100000, and no one else.
    /// let partial = acl.map_ids_partial(|id| (id == 1).then_some(100_000), |_| None)?;
    /// // User 1's denial is kept for the id it is mapped to.
    /// assert_eq!(partial.list.perm(Qualifier::User(100_000)), Some(Perm::NONE));
    /// assert_eq!(partial.left_out, 1);
    /// # Ok::<(), file_acl::Invalid>(())
    /// ```
    ///
    /// # Errors
    ///
    /// [`Invalid`] if the translated entries do not make a valid list. Either
    /// two ids were translated to one, or an id was translated to
    /// [`UNDEFINED_ID`](crate::UNDEFINED_ID).
    pub fn map_ids_partial(
        &self,
        mut uid: impl FnMut(u32) -> Option<u32>,
        mut gid: impl FnMut(u32) -> Option<u32>,
    ) -> Result<Partial, Invalid> {
        let mut entries = Vec::with_capacity(self.entries().len());
        let mut left_out = 0usize;
        for entry in self.entries() {
            let qualifier = match entry.qualifier {
                Qualifier::User(id) => uid(id).map(Qualifier::User),
                Qualifier::Group(id) => gid(id).map(Qualifier::Group),
                object => Some(object),
            };
            match qualifier {
                Some(qualifier) => entries.push(Entry::new(qualifier, entry.perm)),
                None => left_out = left_out.saturating_add(1),
            }
        }
        Ok(Partial {
            list: Acl::new(entries)?,
            left_out,
        })
    }
}

/// A list without the named entries whose translation or lookup gave no id,
/// from [`Acl::map_ids_partial`] or
/// [`Parsed::resolve_partial`](crate::text::Parsed::resolve_partial).
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
#[non_exhaustive]
pub struct Partial {
    /// The list, with every entry that has an id, and the entries that name no
    /// one.
    pub list: Acl,
    /// The number of named entries left out because their translation or lookup
    /// gave no id.
    pub left_out: usize,
}

/// Why a list's ids cannot be translated.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
#[non_exhaustive]
pub enum MapError {
    /// The translation returned `None` for a named entry's id. This is the
    /// first such entry, in canonical order.
    Unmapped {
        /// [`Tag::User`] or [`Tag::Group`].
        tag: Tag,
        /// The id that has no translation.
        id: u32,
    },
    /// The translated entries do not make a valid list. Either two ids were
    /// translated to one, so the list names it twice, or an id was translated
    /// to the undefined id.
    Invalid(Invalid),
}

impl From<Invalid> for MapError {
    fn from(invalid: Invalid) -> MapError {
        MapError::Invalid(invalid)
    }
}

impl fmt::Display for MapError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            MapError::Unmapped { tag, id } => {
                write!(f, "{} has no id in the map", Qualifier::new(*tag, *id))
            }
            MapError::Invalid(invalid) => invalid.fmt(f),
        }
    }
}

impl core::error::Error for MapError {}
