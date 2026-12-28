//! The binary form: the value of the `system.posix_acl_access` and
//! `system.posix_acl_default` extended attributes.
//!
//! A value is a 4-byte header that holds the version, 2, followed by one 8-byte
//! record for each entry. A record holds the entry's tag ([`Tag::to_raw`]), its
//! permissions ([`Perm::bits`]) and its id, as little-endian integers of 16, 16
//! and 32 bits. Linux's `getxattr` and `setxattr` use this form.
//!
//! ```
//! use file_acl::{Perm, Qualifier, xattr};
//!
//! let value = [
//!     2, 0, 0, 0, // version 2
//!     0x01, 0, 6, 0, 0xff, 0xff, 0xff, 0xff, // owner: rw-
//!     0x02, 0, 4, 0, 0xe8, 0x03, 0, 0, // user 1000: r--
//!     0x04, 0, 4, 0, 0xff, 0xff, 0xff, 0xff, // owning group: r--
//!     0x10, 0, 4, 0, 0xff, 0xff, 0xff, 0xff, // mask: r--
//!     0x20, 0, 0, 0, 0xff, 0xff, 0xff, 0xff, // other: ---
//! ];
//! let acl = xattr::decode(&value)?.expect("the value holds a list");
//! assert_eq!(acl.perm(Qualifier::User(1000)), Some(Perm::READ));
//! assert_eq!(xattr::encode(&acl), value);
//! # Ok::<(), xattr::DecodeError>(())
//! ```
//!
//! # Length
//!
//! The kernel takes an extended attribute value of at most 65,536 bytes
//! ([`MAX_LEN`]). That is room for 8,191 entries ([`MAX_ENTRIES`]), since a
//! 4-byte header and 8,191 8-byte records make 65,532 bytes. As the kernel
//! does, [`decode`] refuses a longer value before it checks anything else, and
//! [`mode::set`](crate::mode::set) does the same for a longer list. [`encode`]
//! writes a value for a list of any length.
//!
//! A filesystem can refuse a shorter list with `ENOSPC`, which the crate cannot
//! know. For example, ext4 with 4 KiB blocks refuses a list of a thousand
//! entries, and tmpfs stores it.

use alloc::vec::Vec;
use core::fmt;

use crate::acl::{Acl, Entry, Invalid, Perm, Qualifier, Tag, UNDEFINED_ID};

/// The name of the extended attribute that holds a file's access list.
pub const ACCESS: &str = "system.posix_acl_access";

/// The name of the extended attribute that holds a directory's default list. A
/// file or directory created in that directory starts from this list.
pub const DEFAULT: &str = "system.posix_acl_default";

/// The only version of the form.
const VERSION: u32 = 2;

/// The length of the header, which holds the version.
const HEADER: usize = 4;

/// The length of an entry: tag, permissions and id.
const ENTRY: usize = 8;

/// The longest value the kernel takes for any extended attribute, in bytes:
/// 65,536 (`XATTR_SIZE_MAX`). [`decode`] refuses a longer one.
pub const MAX_LEN: usize = 65_536;

/// The most entries that fit in a value the kernel takes: 8,191. See
/// [Length](crate::xattr#length).
///
/// [`encode`] still writes the value of a longer list, but the kernel refuses
/// it with `E2BIG`. [`mode::set`](crate::mode::set) refuses to set such a list.
pub const MAX_ENTRIES: usize = (MAX_LEN - HEADER) / ENTRY;

/// Reads the list that `value` holds, or returns `None` if it holds none.
///
/// `decode` accepts what the kernel accepts from a process in the initial user
/// namespace, with one exception. The kernel stores a value that names the same
/// user or group twice, and `decode` refuses it, as libacl's checker and
/// [`Acl`] do. From any other user namespace, the kernel also refuses a value
/// with an id that the namespace does not map, which `decode` cannot know.
///
/// It reads a value as follows:
///
/// - A value [longer than the kernel takes](crate::xattr#length) is refused
///   before anything else is checked. The value of any list of more than 8,191
///   entries is this long.
/// - An empty value, or only a header, is `None`. The kernel takes either one
///   as removing the list.
/// - Named users, and named groups, may come in any order among themselves, as
///   the kernel accepts them. The returned list holds them in canonical order,
///   so [`encode`] can write them in a different order from `value`.
/// - The id fields of the owner, owning group, mask and other entries are
///   ignored, as the kernel ignores them.
///
/// # Errors
///
/// [`DecodeError`] gives the first rule `value` breaks, checked in this order:
///
/// 1. Its length, if it is [`TooLong`].
/// 2. Its length, if it is shorter than a header.
/// 3. Its version.
/// 4. Its length again, if it does not end with a whole entry.
/// 5. Each entry in turn: an [`UnknownTag`], [`StrayPerm`], [`TagOrder`] or
///    [`UnmappedId`].
/// 6. The rules for a valid list, in the order [`Acl::new`] checks them.
///
/// The kernel refuses the same values, except one that names a user or group
/// twice. It returns `E2BIG` if the value is too long, `EOPNOTSUPP` if the
/// version is wrong, and `EINVAL` for everything else.
///
/// [`TooLong`]: DecodeError::TooLong
/// [`UnknownTag`]: DecodeError::UnknownTag
/// [`StrayPerm`]: DecodeError::StrayPerm
/// [`TagOrder`]: DecodeError::TagOrder
/// [`UnmappedId`]: DecodeError::UnmappedId
pub fn decode(value: &[u8]) -> Result<Option<Acl>, DecodeError> {
    // Each rule, and the order the errors are found in where it decides the
    // kernel's errno, is the kernel's as measured. `tests/xattr.rs` compares
    // them with it: `every_value_the_kernel_was_asked_about_decodes_as_measured`
    // holds the measured values, and `decode_agrees_with_the_kernel_*` sets
    // them and generated values on a file and a directory, and
    // `the_length_decode_takes_agrees_with_the_kernel_*` sets the values
    // about its length.
    if value.len() > MAX_LEN {
        return Err(DecodeError::TooLong { len: value.len() });
    }
    if value.is_empty() {
        return Ok(None);
    }
    let partial = DecodeError::Partial { len: value.len() };
    let (header, rest) = value.split_first_chunk::<HEADER>().ok_or(partial)?;
    let version = u32::from_le_bytes(*header);
    if version != VERSION {
        return Err(DecodeError::Version { version });
    }
    let (records, trailing) = rest.as_chunks::<ENTRY>();
    if !trailing.is_empty() {
        return Err(partial);
    }
    if records.is_empty() {
        return Ok(None);
    }
    let mut entries = Vec::with_capacity(records.len());
    let mut previous = None;
    for (at, record) in records.iter().enumerate() {
        let [tag_lo, tag_hi, perm_lo, perm_hi, id_0, id_1, id_2, id_3] = *record;
        let raw = u16::from_le_bytes([tag_lo, tag_hi]);
        let tag = Tag::from_raw(raw).ok_or(DecodeError::UnknownTag { entry: at, raw })?;
        let bits = u16::from_le_bytes([perm_lo, perm_hi]);
        let perm = Perm::from_bits(bits).ok_or(DecodeError::StrayPerm { entry: at, bits })?;
        // Equal tags are not out of order: named entries share a tag, and an
        // object entry given twice is the list's fault, which `Acl::new`
        // names.
        if let Some(previous) = previous
            && tag < previous
        {
            return Err(DecodeError::TagOrder {
                entry: at,
                tag,
                previous,
            });
        }
        previous = Some(tag);
        let id = u32::from_le_bytes([id_0, id_1, id_2, id_3]);
        if tag.is_named() && id == UNDEFINED_ID {
            return Err(DecodeError::UnmappedId { entry: at, tag });
        }
        entries.push(Entry::new(Qualifier::new(tag, id), perm));
    }
    Acl::new(entries).map(Some).map_err(DecodeError::Invalid)
}

/// Writes the value that holds `acl`.
///
/// The entries are written in canonical order, and the owner, owning group,
/// mask and other entries have [`UNDEFINED_ID`] as their id. The same list
/// therefore always gives the same value. [`decode`] reads the value back as
/// `acl`, unless the list is too long.
///
/// In the initial user namespace, the kernel accepts the value of a list of at
/// most [`MAX_ENTRIES`] entries. A filesystem can still refuse it with
/// `ENOSPC`. A stored value reads back byte for byte. The value of a longer
/// list is [longer than the kernel takes](crate::xattr#length), and [`decode`]
/// refuses it ([`DecodeError::TooLong`]). To refuse such a list before writing
/// its value, compare `acl.entries().len()` with [`MAX_ENTRIES`].
#[must_use]
pub fn encode(acl: &Acl) -> Vec<u8> {
    let entries = acl.entries();
    let mut value = Vec::with_capacity(entries.len().saturating_mul(ENTRY).saturating_add(HEADER));
    value.extend_from_slice(&VERSION.to_le_bytes());
    for entry in entries {
        let id = entry.qualifier.id().unwrap_or(UNDEFINED_ID);
        value.extend_from_slice(&entry.qualifier.tag().to_raw().to_le_bytes());
        value.extend_from_slice(&entry.perm.bits().to_le_bytes());
        value.extend_from_slice(&id.to_le_bytes());
    }
    value
}

/// Why a value does not hold a list: the rule it breaks.
///
/// An entry is identified by its position in the value, counting from 0. Its
/// record starts at byte `4 + 8 * entry`.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
#[non_exhaustive]
pub enum DecodeError {
    /// The value is longer than 65,536 bytes, [the most the kernel
    /// takes](crate::xattr#length). The value of any list of more than 8,191
    /// entries is this long. The kernel refuses it with `E2BIG`, before any
    /// other check.
    TooLong {
        /// The value's length, in bytes.
        len: usize,
    },
    /// The value's version is not 2. The kernel refuses it with `EOPNOTSUPP`.
    Version {
        /// The version the value states.
        version: u32,
    },
    /// The value ends partway through its header or an entry. Its length is not
    /// that of a 4-byte header and a number of whole 8-byte entries.
    Partial {
        /// The value's length, in bytes.
        len: usize,
    },
    /// An entry's tag is not one that POSIX.1e defines.
    UnknownTag {
        /// The entry's position in the value.
        entry: usize,
        /// The tag as the value stores it.
        raw: u16,
    },
    /// An entry's permissions have a bit set other than read, write and
    /// execute.
    StrayPerm {
        /// The entry's position in the value.
        entry: usize,
        /// The permissions as the value stores them.
        bits: u16,
    },
    /// An entry comes after one that belongs later in the canonical order. That
    /// order is the owner, named users, the owning group, named groups, the
    /// mask, then other. Named users, and named groups, may come in any order
    /// among themselves.
    TagOrder {
        /// The entry's position in the value.
        entry: usize,
        /// The entry's tag.
        tag: Tag,
        /// The tag of the entry before it.
        previous: Tag,
    },
    /// A named entry has [`UNDEFINED_ID`] as its id, which the kernel refuses
    /// to set.
    ///
    /// A value from any source can hold one, such as an archive's record. The
    /// kernel also gives one to a process in a user namespace, for a named
    /// entry whose id that namespace does not map. It reports that id as
    /// `UNDEFINED_ID`, and not as the overflow id that `stat` reports for an
    /// unmapped owner. A list read this way cannot be set again as it is.
    UnmappedId {
        /// The entry's position in the value.
        entry: usize,
        /// [`Tag::User`] or [`Tag::Group`].
        tag: Tag,
    },
    /// The entries do not make a valid list: a required entry is missing, or an
    /// entry is repeated.
    Invalid(Invalid),
}

impl From<Invalid> for DecodeError {
    fn from(invalid: Invalid) -> DecodeError {
        DecodeError::Invalid(invalid)
    }
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DecodeError::TooLong { len } => write!(
                f,
                "the value is {len} bytes long, \
                 longer than the {MAX_LEN} bytes an extended attribute holds"
            ),
            DecodeError::Version { version } => {
                write!(f, "the value is of version {version}, not {VERSION}")
            }
            DecodeError::Partial { len } => write!(
                f,
                "the value is {len} bytes long, \
                 which is not a {HEADER}-byte header and whole {ENTRY}-byte entries"
            ),
            DecodeError::UnknownTag { entry, raw } => write!(
                f,
                "the entry at position {entry} has tag {raw:#x}, which POSIX.1e does not define"
            ),
            DecodeError::StrayPerm { entry, bits } => write!(
                f,
                "the entry at position {entry} has permission bits {bits:#o}, \
                 beyond read, write and execute"
            ),
            DecodeError::TagOrder {
                entry,
                tag,
                previous,
            } => write!(
                f,
                "the {tag} entry at position {entry} follows the {previous} entry, out of order"
            ),
            DecodeError::UnmappedId { entry, tag } => write!(
                f,
                "the {tag} entry at position {entry} has the undefined id {UNDEFINED_ID}"
            ),
            DecodeError::Invalid(invalid) => invalid.fmt(f),
        }
    }
}

impl core::error::Error for DecodeError {}
