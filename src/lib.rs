//! POSIX.1e access control lists as data, in safe Rust.
//!
//! file-acl holds the model of a POSIX access control list: its entries, the
//! rules a valid list follows, and the order its entries go in. It does four
//! things with one:
//!
//! - Reads and writes the binary form, the value that Linux's extended
//!   attributes hold ([`xattr`]).
//! - Reads and writes the text form, which `getfacl --omit-header` prints and
//!   tar's `SCHILY.acl.*` records hold ([`text`]).
//! - Keeps a list and a file's mode in step, as the kernel does ([`mode`]).
//! - Translates the ids in a list, such as through a user namespace's map
//!   ([`Acl::map_ids`]).
//!
//! It does no I/O. The caller reads and writes the extended attributes, and
//! looks up user and group names. The crate contains no `unsafe` code and has
//! no dependencies. It is `no_std`, and needs only an allocator and pointers of
//! 32 bits or more. It is in early development, and its API is not yet stable.
//!
//! An [`Acl`] is a list of [`Entry`]s. Each one grants a [`Perm`] to the user
//! or group that its [`Qualifier`] names. An `Acl` is always valid by the rules
//! of the kernel and libacl, and its entries are always in canonical order. Two
//! lists with the same entries are therefore equal, whatever order the entries
//! were given in:
//!
//! ```
//! use file_acl::{Acl, Entry, Perm, Qualifier};
//!
//! let acl = Acl::new(vec![
//!     Entry::new(Qualifier::Other, Perm::NONE),
//!     Entry::new(Qualifier::User(1000), Perm::READ | Perm::WRITE),
//!     Entry::new(Qualifier::UserObj, Perm::READ | Perm::WRITE),
//!     Entry::new(Qualifier::GroupObj, Perm::READ),
//!     Entry::new(Qualifier::Mask, Perm::READ | Perm::WRITE),
//! ])?;
//! assert_eq!(acl.entries()[1].qualifier, Qualifier::User(1000));
//! assert_eq!(acl.mask(), Some(Perm::READ | Perm::WRITE));
//! # Ok::<(), file_acl::Invalid>(())
//! ```
//!
//! [`xattr`] reads and writes the value of the `system.posix_acl_access` and
//! `system.posix_acl_default` extended attributes. It accepts what the kernel
//! accepts in the initial user namespace, except a value that names the same
//! user or group twice. If it refuses a value, the error says which rule the
//! value breaks:
//!
//! ```
//! use file_acl::xattr::{self, DecodeError};
//! use file_acl::{Acl, Entry, Perm, Qualifier};
//!
//! let acl = Acl::new(vec![
//!     Entry::new(Qualifier::UserObj, Perm::ALL),
//!     Entry::new(Qualifier::GroupObj, Perm::READ),
//!     Entry::new(Qualifier::Other, Perm::NONE),
//! ])?;
//! let value = xattr::encode(&acl);
//! assert_eq!(xattr::decode(&value), Ok(Some(acl)));
//!
//! // A header alone holds no list: the kernel takes it as removing one.
//! assert_eq!(xattr::decode(&value[..4]), Ok(None));
//! // A value that ends partway through an entry holds none either.
//! assert_eq!(
//!     xattr::decode(&value[..7]),
//!     Err(DecodeError::Partial { len: 7 })
//! );
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
//!
//! [`text`] reads the text form as libacl does, apart from the differences the
//! module lists. It writes the form as GNU tar does in its `SCHILY.acl.access`
//! and `SCHILY.acl.default` records. A text names users and groups by id or by
//! name, and the caller says what each name stands for:
//!
//! ```
//! use file_acl::text::{self, Prefer, Spelling};
//! use file_acl::{Perm, Qualifier};
//!
//! let parsed = text::parse(b"user::rw-\ngroup::r--\ngroup:staff:rw-\nmask::rw-\nother::---\n")?
//!     .expect("the text holds a list");
//! let groups = |name: &[u8]| (name == b"staff").then_some(50);
//! let acl = parsed.resolve(|_| None, groups, Prefer::Name)?;
//! assert_eq!(acl.perm(Qualifier::Group(50)), Some(Perm::READ | Perm::WRITE));
//! assert_eq!(
//!     text::write(&acl, Spelling::GNU_TAR),
//!     b"user::rw-\ngroup::r--\ngroup:50:rw-\nmask::rw-\nother::---\n"
//! );
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
//!
//! [`mode`] keeps a list and a file's mode in step as the kernel does. It works
//! out what setting a list does to the mode, whether the list is stored at all,
//! and what `chmod` does to a list. If a file cannot have a list, it gives the
//! one to set instead:
//!
//! ```
//! use file_acl::mode::{self, FileKind, ListKind};
//! use file_acl::{Acl, Entry, Perm, Qualifier};
//!
//! let acl = Acl::new(vec![
//!     Entry::new(Qualifier::UserObj, Perm::ALL),
//!     Entry::new(Qualifier::User(1000), Perm::READ | Perm::WRITE),
//!     Entry::new(Qualifier::GroupObj, Perm::READ),
//!     Entry::new(Qualifier::Mask, Perm::READ | Perm::WRITE),
//!     Entry::new(Qualifier::Other, Perm::NONE),
//! ])?;
//! // Set on a file of mode 0644, the list leaves it 0760: the group bits are
//! // the mask's.
//! let set = mode::set(0o644, FileKind::Other, ListKind::Access, Some(acl.clone()))?;
//! assert_eq!(set.mode, 0o760);
//!
//! // Without the list, the mode alone would give the owning group the mask's
//! // `rw-`; its narrowing gives it what the list did.
//! assert_eq!(acl.narrowed().mode_bits(), 0o740);
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

#![no_std]
// The manifest forbids `unsafe` code too; the attribute holds wherever the
// crate is built, Cargo or not. Doctests are crates of their own, which
// neither reaches, so they have it as well, beside the `allow(unused)`
// rustdoc gives them only where no attribute is named.
#![forbid(unsafe_code)]
#![doc(test(attr(allow(unused), forbid(unsafe_code))))]
// Attribute values and archive records come from files and archives this crate
// does not control, so a panic in library code is a decision made where the
// code is written rather than a finding a fuzzer reports later. Each lint below
// names a way to panic, or to compute a wrong length silently; a site that
// genuinely cannot fail and is clearer written directly has
// `#[expect(..., reason = "...")]` on the smallest item that holds it, with the
// reason stating the invariant. Tests are exempt: there a panic is how a check
// fails.
#![cfg_attr(
    not(test),
    deny(
        clippy::alloc_instead_of_core,
        clippy::arithmetic_side_effects,
        clippy::cast_possible_truncation,
        clippy::cast_possible_wrap,
        clippy::cast_sign_loss,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::panic,
        clippy::std_instead_of_alloc,
        clippy::std_instead_of_core,
        clippy::string_slice,
        clippy::todo,
        clippy::unimplemented,
        clippy::unreachable,
        clippy::unwrap_used,
    )
)]

extern crate alloc;
#[cfg(test)]
extern crate std;

mod acl;
mod map;
pub mod mode;
pub mod text;
pub mod xattr;

pub use acl::{Acl, Entry, Invalid, Perm, Qualifier, Tag, UNDEFINED_ID};
pub use map::{MapError, Partial};

// The README's example is compiled as a doctest, so it keeps to the API.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct ReadmeDoctests;
