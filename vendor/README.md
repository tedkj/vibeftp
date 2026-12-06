# Vendored crates: the check list

A crate patched in through `[patch.crates-io]` has no registry source in `Cargo.lock`, so
`cargo audit`, `cargo deny` and the family's supply audit (which counts the "from crates.io"
packages) no longer see it: a RustSec advisory for it would not be reported for VibeFTP
(RINF-4, review of the input round, 2026-10-28). So, by hand:

| Crate | Tracks upstream | Why it is here |
|---|---|---|
| `russh-sftp` | 3.0.1 (crates.io), two accessors | bounded folder listings; the command line's safe write (below) |

- **Every family supply audit and every dependency bump:** look each name up in the RustSec
  advisory database (`https://rustsec.org/packages/<name>.html`, or `crates/<name>/` in a
  checkout of `rustsec/advisory-db`) and check the affected versions against the one tracked
  here. An advisory that covers it means: move the vendored copy to the fixed release and carry
  the patch over, or drop the patch if upstream has it.
- **Every Slint bump** (the masked password `Field`, SEC-FTP-1, RINF-9): read
  `InternalKeyEvent::shortcut()` in the new `i-slint-core` (`input.rs`): the `Field` drops
  Ctrl+C, Ctrl+X and Ctrl+Insert; if Slint now maps the Windows-classic Ctrl+Insert or
  Shift+Delete to Copy or Cut, the `Field` must drop that key too. Read the `TextInput` mouse
  paths (`items/text.rs`) as well: selecting copies to the selection clipboard, which on Windows
  writes nothing (`SilentClipboardContext`), and 1.18 has no context menu or drag-out. A new
  copy route, or a Linux build (primary selection), needs the masked field to stay out of it.
- **Comparing with the published crate:** `.gitattributes` turns line-ending conversion off under
  `vendor/` (RINF-5), so the files are the `.crate`'s bytes in the repo and in any clone: a hash
  of each file against the `.crate` (`~/.cargo/registry/cache/.../<name>-<version>.crate`, a
  `.tar.gz`) differs only in the files the patches name.

# i-slint-core: no longer vendored

Until Slint 1.19 a patched `i-slint-core` 1.18.1 lived here: a Text that was not drawn for two
frames could lose its repaints for good after a text layout cache sweep (seen live in VibeTrace,
2026-10-19). Slint 1.19.1 passes `app/tests/repaint.rs` as published, so the copy and its patch
entry were removed with the bump (2026-12-06). The test stays as the guard.

# vendor/russh-sftp-3.0.1

russh-sftp 3.0.1 as published (the crates.io source, without its dotfiles), used through
`[patch.crates-io]` in Cargo.toml, with one addition marked "VibeWare patch":
`SftpSession::raw()` in `src/client/session.rs`, which hands out the `RawSftpSession` the
session already holds. Nothing else is changed: every other file is byte for byte the 3.0.1
`.crate`'s (checked 2026-10-28 against the registry cache, whose checksum is the one the old
`Cargo.lock` carried).

## Why

`SftpSession::read_dir` reads a folder until the server sends EOF: no limit on entries or
batches, every batch re-collects all entries before it (quadratic), and `ReadDir::next` calls
itself once per `.`/`..` it skips. A hostile server that never sends EOF grows memory and CPU
without end (IN-VibeFTP-2, input-safety audit 2026-10-28). VibeFTP reads folders with its own
OPENDIR/READDIR loop on the raw session instead (`core/src/protocol/sftp.rs`, `read_folder`):
bounded entries, bytes and name length, an overall deadline, and `.`/`..` dropped in the loop.
The raw session is private in 3.0.1 and opening a second SFTP channel for listings would fail on
servers that allow one channel per connection, hence the accessor.

Remove it (and the patch entry) once russh-sftp exposes the raw session or bounds `read_dir`.

A second accessor, `SftpSession::supports_hardlink()` (2026-11-25, VibeFTP-cli.exe phase 2): the
`hardlink` flag the session already parsed from the server's version reply, which 3.0.1 keeps
`pub(crate)`. The command line gives an uploaded file its name only by `hardlink@openssh.com`
(a link never replaces a file), and must know before it writes anything whether the server
advertised it; calling `hardlink` to find out would send a request. Remove it once russh-sftp
exposes its features.
An upstream pull request for either is worth filing (not filed: nothing of VibeFTP is public yet).
