# Security policy

file-acl decides what an access control list means, and so who may read, write
and execute a file. It reads attribute values from files, and list texts from
archives, that its caller does not control. A defect can grant access that a list
does not, or let crafted input stop the program that reads it. For that reason,
security reports are handled separately from ordinary bugs.

## Reporting a vulnerability

**Do not open a public issue.** Report it through GitHub's [private vulnerability
reporting](https://github.com/gregordinary/file-acl/security/advisories/new) for
this repository. That opens a draft advisory that only you and the maintainers can
see.

Please include as much of this as you can:

- The input: the attribute value as hexadecimal, or the list's text, and the call
  that read it.
- What file-acl returned, and what it should have returned. If the kernel,
  `getfacl` or GNU tar reads the input differently, include what they report and
  their versions.
- The commit or version of file-acl.

You will get an acknowledgement within a few days. Once a fix exists, the advisory
names you as the reporter unless you ask otherwise.

## Scope

- **A list read as granting what its input does not.** file-acl reads a value or a
  text as a list whose entries, ids or permissions differ from what it states. Or
  it writes a list to bytes or text that read back as a different list, here or by
  the kernel, libacl or GNU tar.
- **A list accepted that the kernel refuses**, or one refused that it accepts,
  unless the documentation lists the difference.
- **Panics and runaway work on hostile input.** Values and texts come from outside
  the caller's control, and the library is written not to panic on any of them.
  Its time and memory are linear in its input, except for sorting a list's
  entries, which takes `O(n log n)` time in their number. A panic, or time or
  memory that grows faster than that, on any value or text, is a vulnerability.

## Out of scope

- **The documented differences from libacl and GNU tar.** The `text` module's
  documentation lists where file-acl reads or writes differently from them on
  purpose. A difference that is not listed is a defect. Please report it as an
  ordinary issue, unless it is one of the cases above.
- **The length of a text.** file-acl reads a text of any length, and holds up to
  ten times the text's length for its entries, as `text::parse` documents. If your
  program reads texts from a source it does not control, limit their length. A text
  there is no room to hold is refused. Once a list is held, an allocation that the
  system refuses aborts the process, as it does with Rust's collections.
- **What a name means.** file-acl does not look up user or group names. The caller
  supplies the lookup, and a wrong result from it is the caller's to fix.

If you are not sure which side of the line a finding falls on, report it
privately, and the maintainers will decide.

## Supported versions

Security fixes are made to the newest release and published as a release of their
own. Earlier releases are not patched, so upgrade to the newest release to get a
fix. While the major version is 0, a fix that breaks the public API is published as
a new minor version, such as 0.2.0 after 0.1.x. Any other fix is published as a new
patch version.
