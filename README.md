# file-acl

file-acl is a Rust library for POSIX access control lists, the lists that
`getfacl` shows and `setfacl` changes. It's written in safe Rust and has no
dependencies.

It treats a list as data: it reads one, checks it and writes it back out. It
does no I/O, so your program reads and writes the extended
attributes and looks up user and group names.

## What it covers

- **The attribute value.** It reads and writes the binary form that the
  `system.posix_acl_access` and `system.posix_acl_default` extended attributes
  hold (version 2). It accepts what the kernel accepts in the initial user
  namespace, except a value that names the same user or group twice. If it
  refuses a value, the error says which rule the value breaks.
- **The text form.** It reads and writes the text that `getfacl --omit-header`
  prints and that tar's `SCHILY.acl.*` records hold. It reads the text the way
  libacl does, apart from the differences the `text` module lists, and writes
  it the way GNU tar does. It can also write each name's id beside the name, as
  star and libarchive do. GNU tar, star and libarchive all read that form when
  it's spelled star's way (`Spelling::STAR`).
- **The file's mode.** It works out what the kernel would do. That covers how
  setting a list changes the mode, whether the list is stored, and what `chmod`
  does to it. If a file can't have a list, it works out a plain mode to use
  instead. Use it in a program that writes files with no kernel to ask, such as
  one that builds a filesystem image.
- **Id translation.** It rewrites the user and group ids in a list through a
  translation you supply, such as a user namespace's map.

These rules come from running the kernel, libacl, GNU tar, libarchive and star,
and the tests compare file-acl with them.

## Example

Read a list's text, look up its names, and write the list as the value of the
attribute that holds it:

```rust
use std::error::Error;

use file_acl::text::{self, Prefer};
use file_acl::{Perm, Qualifier, xattr};

fn main() -> Result<(), Box<dyn Error>> {
    // A `SCHILY.acl.access` record, or what `getfacl --omit-header` prints.
    let text = b"user::rw-\nuser:alice:rw-\ngroup::r--\nmask::rw-\nother::---\n";
    let parsed = text::parse(text)?.expect("the text holds a list");

    // The caller says whom each name stands for: here, alice is user 1000.
    let users = |name: &[u8]| (name == b"alice").then_some(1000);
    let groups = |_: &[u8]| None;
    let acl = parsed.resolve(users, groups, Prefer::Name)?;
    assert_eq!(acl.perm(Qualifier::User(1000)), Some(Perm::READ | Perm::WRITE));
    assert_eq!(acl.mode_bits(), 0o660);

    // The value to set as the file's `system.posix_acl_access` attribute.
    let value = xattr::encode(&acl);
    assert_eq!(xattr::decode(&value)?, Some(acl));
    Ok(())
}
```

[The documentation](https://docs.rs/file-acl) describes each form, and lists
the differences from libacl.

## Requirements

file-acl needs Rust 1.88 or later. A release that needs a later version of Rust
is a new minor version, such as 0.2.0 after 0.1.x.

It's `no_std`, so all it needs from the platform is an allocator, and pointers
of 32 bits or more. It contains no `unsafe` code.

## Status

file-acl is in early development, and its API can still change.

If you find a security problem, please follow [SECURITY.md](SECURITY.md)
instead of opening an issue.

## License

<!-- prose-lint: off -- license text, quoted verbatim. -->

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT license ([LICENSE-MIT](LICENSE-MIT))

at your option.

<!-- prose-lint: on -->
