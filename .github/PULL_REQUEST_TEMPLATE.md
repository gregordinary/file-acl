<!-- Agree a change in an issue before you write it, as CONTRIBUTING.md says.
     If there is an issue, link it here. -->

## What this changes

<!-- What the code now does, in the repository's own terms. -->

## Why

<!-- The reasoning, if it isn't obvious from the change itself. -->

## Checks

<!-- CI runs all of these. Run them locally first, since that is faster than
     waiting for CI. See CONTRIBUTING.md. -->

- [ ] `cargo fmt --check`
- [ ] `cargo clippy --workspace --all-targets --all-features -- -D warnings`
- [ ] The same two for the fuzzing harness, with
      `--manifest-path fuzz/Cargo.toml`
- [ ] `cargo test --workspace --all-features`, with the `FILE_ACL_REQUIRE_*`
      variables set if the references are available, and the same with
      `--target i686-unknown-linux-musl`
- [ ] `cargo doc --workspace --all-features --no-deps` with `RUSTDOCFLAGS='-D warnings'`
- [ ] `cargo build --lib --target thumbv7em-none-eabihf`
- [ ] `cargo package --locked`
- [ ] `cargo +1.88 check --workspace --all-targets --all-features` with `RUSTFLAGS='-D warnings'`
- [ ] `cargo deny check licenses advisories sources`, and the same with
      `--manifest-path fuzz/Cargo.toml`, if a dependency changed
- [ ] `cargo +nightly fuzz build` in `fuzz/`, if the API the fuzz targets
      drive changed
- [ ] The public surface is unchanged, **or** `public-api.txt` is regenerated
      and the diff is intentional
- [ ] `cargo semver-checks` finds no breaking change, **or** the version
      names the next breaking release, with a **Breaking.** changelog entry
      per item listed

## What it accepts and writes

- [ ] No list is accepted, refused, read or written differently, **or** the
      description says which, and a comparison test shows the reference's
      behavior
- [ ] A difference from a reference the change introduces or leaves is
      listed in the documentation
