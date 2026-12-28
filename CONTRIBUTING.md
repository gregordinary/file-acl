# Contributing

file-acl is maintained in spare time. This document explains how to propose a
change, and how to build and test the code.

## Reporting a security issue

Report a security issue privately, as [SECURITY.md](SECURITY.md) describes, and
please don't open a public issue for one. Security issues include a list that
file-acl reads as granting something its input does not, and a panic or runaway
work on hostile input.

## Proposing a change

Open an issue before writing code, so that the design can be agreed before
anyone spends time on it. The lists file-acl accepts, and the bytes and text it
writes, are as much a part of its contract as its public API. If a change
affects either, the changelog says how, even if the change fixes a difference
from a reference implementation.

## Matching the references

file-acl follows the observed behavior of five reference implementations:

- The Linux kernel, for the binary form and for what a list does to a file's
  mode.
- libacl, for the text form and for what a valid list is.
- GNU tar, libarchive's bsdtar and star, for the records an archive holds and
  how each reads them.

Each rule comes from a measurement. To find out what a reference does, run it.

The kernel and GNU tar are GPL-licensed, libacl is LGPL-licensed, libarchive is
BSD-licensed, star is CDDL-licensed, and file-acl is MIT or Apache-2.0. No part
of any of them is translated into file-acl, and their source is not read while
file-acl's code is written. Please follow the same rule in any contribution.

Any difference between file-acl and a reference is a defect, unless the
documentation lists it.

### The comparison tests

The integration tests compare file-acl with the references directly. They need
no `unsafe` code and no dependency to do it. This is how each reference is run:

- `tests/oracle.py` asks the kernel and libacl. It is a small Python program
  that the tests run as a child process. It calls the extended-attribute system
  calls, and loads libacl with `ctypes`.
- The kernel is asked on two filesystems. One holds Cargo's temporary directory
  for tests, and the other is a tmpfs that the oracle mounts in its own user and
  mount namespaces. To test id translation, the kernel is also asked across a
  user namespace whose map does not keep the order of ids.
- libacl looks up the text form's names in an account database that the oracle
  mounts over `/etc/passwd` and `/etc/group`, in its own namespaces. A name in a
  test therefore means the same to libacl as to the crate.
- The oracle runs GNU tar and bsdtar themselves, in user and mount namespaces
  that map your subordinate ids, with the same account database. They extract
  archives the tests write, and archive files the tests give lists.
- star is compared through recorded measurements, since few systems have it.
  `tests/text.rs` holds the records star wrote and how it read the crate's text.

If a reference is missing, its tests are skipped, and say why on standard error.
Each reference has a variable that turns the skip into a failure:

| Variable | Fails if |
| --- | --- |
| `FILE_ACL_REQUIRE_KERNEL` | `python3` cannot be run, or the filesystem of Cargo's temporary directory for tests holds no POSIX access control lists, or a character device numbered 0:0 cannot be made there (Linux before 5.8) |
| `FILE_ACL_REQUIRE_LIBACL` | `python3` cannot load libacl |
| `FILE_ACL_REQUIRE_USERNS` | `unshare --user --map-root-user` cannot enter a user namespace |
| `FILE_ACL_REQUIRE_TMPFS` | `unshare --user --map-root-user --map-auto --mount` cannot enter namespaces that map your subordinate ids, or a tmpfs mounted there holds no POSIX access control lists, or a character device numbered 0:0 cannot be made on it |
| `FILE_ACL_REQUIRE_GNU_TAR` | `tar` is not GNU tar, or cannot be run in namespaces that map your subordinate ids |
| `FILE_ACL_REQUIRE_ID_MAP` | `/etc/subuid` and `/etc/subgid` do not give your user 53 subordinate ids, or `unshare --user` with `--map-users` and `--map-groups` cannot enter a user namespace that maps them |
| `FILE_ACL_REQUIRE_BSDTAR` | the program that `FILE_ACL_BSDTAR` gives (`bsdtar` if it is unset) is not bsdtar, sets no access control list as it extracts, or cannot be run in namespaces that map your subordinate ids |

CI sets all of them, so a green run there means every comparison ran. To run
them all locally:

```sh
FILE_ACL_REQUIRE_KERNEL=1 FILE_ACL_REQUIRE_LIBACL=1 FILE_ACL_REQUIRE_USERNS=1 \
    FILE_ACL_REQUIRE_TMPFS=1 FILE_ACL_REQUIRE_GNU_TAR=1 FILE_ACL_REQUIRE_ID_MAP=1 \
    FILE_ACL_REQUIRE_BSDTAR=1 cargo test
```

bsdtar only applies lists if libarchive was built with support for them.
Ubuntu's `libarchive-tools` package has it, but a static build can lack it. If
your `bsdtar` doesn't have it, set `FILE_ACL_BSDTAR` to the path of one that
does. CI compares with Ubuntu's bsdtar. A weekly workflow, `drift.yml`, runs the
same comparisons with libarchive's newest release, built from its release
tarball.

The libacl comparisons hold the readings of libacl 2.3 and 2.4, and use
whichever one your system has. CI compares with Ubuntu's libacl. `drift.yml`
also runs them with libacl's newest release, built from its signed release
tarball and loaded through `LD_LIBRARY_PATH`. To compare with a libacl you built
yourself:

```sh
cargo test --test mode --test model --test text --test references --no-run
LD_LIBRARY_PATH=<its lib directory> FILE_ACL_REQUIRE_LIBACL=1 \
    cargo test --test mode --test model --test text --test references libacl
```

Ubuntu 23.10 and later restrict unprivileged user namespaces.
`sysctl -w kernel.apparmor_restrict_unprivileged_userns=0` lifts the
restriction.

The tmpfs, id mapping and tar comparisons map your subordinate ids, so that a
list can name more than one id. They need two things:

- `newuidmap` and `newgidmap`, from the `uidmap` package on Debian and Ubuntu.
- Entries for your user in `/etc/subuid` and `/etc/subgid`. `useradd` makes them
  by default. For an existing user, run `usermod` with `--add-subuids` and
  `--add-subgids`.

## Building and testing

The toolchain is pinned in `rust-toolchain.toml`, so `rustup` installs the right
version, components and targets for you.

```sh
cargo build
cargo test
```

The library has no dependencies. The fuzzing harness in `fuzz/` does (see
[Fuzzing](#fuzzing)). The library builds for any target with an allocator and
pointers of 32 bits or more. Its tests only compile on Unix, and their
references are on Linux.

## Before opening a pull request

CI runs all of these. Run them locally first, since that is faster than waiting
for CI:

```sh
cargo fmt --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo fmt --check --manifest-path fuzz/Cargo.toml
cargo clippy --manifest-path fuzz/Cargo.toml --all-targets -- -D warnings
cargo test --workspace --all-features
cargo doc --workspace --all-features --no-deps    # RUSTDOCFLAGS='-D warnings'
cargo build --lib --target thumbv7em-none-eabihf
cargo package --locked
cargo +1.88 check --workspace --all-targets --all-features    # RUSTFLAGS='-D warnings'
cargo deny check licenses advisories sources
cargo deny --manifest-path fuzz/Cargo.toml check licenses advisories sources
```

Some of them need an explanation:

- The third and fourth format and lint the fuzzing harness, which is a workspace
  of its own.
- The seventh builds the library for a target with no standard library.
- The eighth builds the crate from the files it publishes, so commit your changes
  first. It warns that the integration tests are not among those files. That is
  expected, because the package holds only the library and its documentation.
- The ninth checks the minimum supported Rust version. That version is older
  than the pinned toolchain, so run `rustup toolchain install 1.88` first.
- The last two check the licenses, advisories and sources of two dependency
  graphs: the library's, and the fuzzing harness's, which holds the only
  third-party crates. They need
  [cargo-deny](https://github.com/EmbarkStudios/cargo-deny). `drift.yml` checks
  the advisories weekly too, since a new one can appear without any change here.

The minimum supported Rust version is `rust-version` in `Cargo.toml`. A release
that raises it is a new minor version, such as 0.2.0 after 0.1.x. Every patch
release, including one that fixes a security issue, builds with the compiler that
its minor version's first release did.

### Other targets

CI also runs the tests on s390x, a big-endian target, under qemu-user. The
binary form is little-endian on every host, so only a big-endian build shows a
value read or written in the host's byte order. On Debian or Ubuntu,
install `gcc-s390x-linux-gnu`, `libc6-dev-s390x-cross` and `qemu-user`, then run:

```sh
rustup target add s390x-unknown-linux-gnu
CARGO_TARGET_S390X_UNKNOWN_LINUX_GNU_LINKER=s390x-linux-gnu-gcc \
    CARGO_TARGET_S390X_UNKNOWN_LINUX_GNU_RUNNER='qemu-s390x -L /usr/s390x-linux-gnu' \
    cargo test --target s390x-unknown-linux-gnu
```

CI runs the tests natively on i686 too, a 32-bit target. There, a text of a few
hundred megabytes has more entries than one `Vec` can hold, which no 64-bit run
reaches:

```sh
rustup target add i686-unknown-linux-musl
CARGO_TARGET_I686_UNKNOWN_LINUX_MUSL_LINKER=rust-lld \
    cargo test --target i686-unknown-linux-musl
```

### The public API

The public API is recorded in `public-api.txt`, and CI fails on any change that
the file doesn't show. If you add to the API or change it, regenerate the file
with [cargo-public-api](https://github.com/cargo-public-api/cargo-public-api),
using the nightly that the CI job pins:

```sh
RUSTUP_TOOLCHAIN=nightly-2026-07-09 cargo public-api -p file-acl --all-features \
    --omit blanket-impls,auto-derived-impls > public-api.txt
```

CI's `semver` job runs
[cargo-semver-checks](https://github.com/obi1kenobi/cargo-semver-checks) to
compare the newest release tag with the tree. While `version` still names the
last release, the job fails on a breaking change and lists the items that break.
Raise the version to the next breaking release, such as 0.1.x to 0.2.0, to turn
it green. Then add a **Breaking.** entry to CHANGELOG.md for each item it listed.

The job only sees the API's signatures. It does not notice a change in the lists
file-acl accepts, or in what it writes. Record such a change in the changelog
anyway. If you run `cargo semver-checks` locally, it compares the tree with the
newest release on crates.io.

## Fuzzing

`fuzz/` holds [cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz) targets. They
are in a workspace of their own, so the harness never joins the library's build:

- `decode` decodes arbitrary input as an attribute value. It checks that only an
  empty value or a bare header is no list. If a refusal names an entry, it
  checks that the value holds that entry. It also checks that a list encodes
  canonically, and that decoding and encoding it again changes nothing. The
  canonical form is the input with its named entries sorted by id, and the other
  entries' ids set to `UNDEFINED_ID`.
- `text` parses arbitrary input as a list's text. It checks that only an empty
  text is no list, and that any offset in a refusal is within the text. It
  checks that a parsed text resolves, narrows and computes its mask without
  panicking. It also writes each resolved list in every spelling, with numeric
  ids and with generated names, and checks that it reads back as itself.
- `round_trip` builds entries from arbitrary input, with names of any bytes
  except `0xff`. It checks that a list is its entries in canonical order, and
  that its binary form decodes to it and encodes again unchanged. It checks that
  the list's text reads back as the list in every spelling, with numeric ids and
  with the names. If the spelling records ids, the text also has to read back
  with no lookup. It checks that the text's narrowing and computed mask are the
  list's. If the entries make no list, it checks that they break the rule the
  error names.

The targets need a nightly toolchain. CI builds them and runs each for a fixed
number of runs. After changing the binary or the text form, run its target for a
while before opening the pull request:

```sh
cd fuzz
cargo +nightly fuzz run text
cargo +nightly fuzz run text -- -jobs=4 -workers=4
```

`cargo fuzz list` lists the targets. With `-jobs`, libFuzzer writes each job's
log to `fuzz-<n>.log` in the directory it runs in. Run it from `fuzz/`, so that
the logs stay beside the corpus and out of the repository's status. An input that
fails is saved under `fuzz/artifacts/`. To replay it, run
`cargo +nightly fuzz run <target> <file>`.

## Code conventions

- **No `unsafe`.** The crate forbids it, its tests included.
- **No panics in library code.** Attribute values and archive records come from
  files and archives the caller does not control, so a reachable panic is a
  denial of service. Outside tests, the lints at the top of `src/lib.rs` deny the
  common ways to panic or to compute a wrong length silently. Those are indexing,
  unchecked arithmetic, truncating casts, `unwrap`, `expect` and the panicking
  macros. If a site can't fail and is clearer written directly, mark the smallest
  item that holds it with `#[expect(lint, reason = "...")]`. The reason states the
  invariant that makes it safe.
- **Ask fallibly for memory that a text sizes.** A `Vec` asked for more than it
  can have panics, and no lint finds that. If a text sets the size, use
  `try_reserve`, or show that the size is no more than memory already held.
- **Bounded work.** Reading and writing are linear in their input, except for
  sorting a list's entries, which is `O(n log n)`. Nothing recurses on the input.
- **`no_std` with `alloc`.** The library needs only an allocator and pointers of
  32 bits or more from its platform.
- **Errors are typed and say what.** An error gives the rule that was broken and
  the entry that broke it, as structured fields and not strings. Error enums are
  `#[non_exhaustive]`, so a new kind of failure is not a breaking change, and
  their `Display` is written by hand.
- **Types a caller matches on are exhaustive.** `Tag` and `Qualifier` list what
  POSIX.1e defines, so a caller's match on them can cover every case.
- **Documentation is part of the change.** Public items have rustdoc, and
  internal items have it if their behavior is not obvious. Comments explain
  *why*, not *what*. A rule taken from a reference's behavior names the test that
  compares with it.
- **No emoji** in code, comments, documentation, or commit messages.

## Commit messages

Write in the imperative mood, and describe the change in the repository's own
terms. If the reasoning isn't obvious, explain it in the body.

## License

<!-- prose-lint: off -- license terms, quoted verbatim. -->

The project is dual-licensed under Apache-2.0 and MIT. Unless you state
otherwise, any contribution you intentionally submit for inclusion, as defined
in the Apache-2.0 license, is dual-licensed the same way, with no additional
terms or conditions.

<!-- prose-lint: on -->
