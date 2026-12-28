# VibeFTP

An FTP, FTPS and SFTP client for Windows that stays small and out of your way.

Two panes, this computer and the server, with a transfer queue between them. Saved sites keep
their passwords in Windows Credential Manager, never in a file. An SFTP server's host key, and an
FTPS certificate that no public authority vouches for, is pinned the first time you trust it, so
a changed one stops the connection and asks you again. An FTPS certificate from a public
authority is accepted as a browser would accept it. Open a remote file in your own editor and VibeFTP sends your saves back. It is written in
Rust with a native Slint interface, with no browser engine inside, and uses about 9 MB of memory
when idle.

## What is in this repository

| Folder | What it is |
|--------|-----------|
| `core/` | The engine: FTP, FTPS and SFTP, connection pools, transfers, edit copies, sites and pins. No interface. |
| `app/` | The Windows app: the Slint interface (`ui/`, the VibeWare design system in `ui/vibeware/`), the updater and the installer (`installer/`). |
| `tools/release/` | The release tool: makes the release key and signs each installer and its update manifest. Never shipped. |
| `vendor/` | One crate with a small patch: `russh-sftp` 3.0.1 (two accessors). `vendor/README.md` says what changed and why. |

## What it connects to

Only the servers you connect to, GitHub to look for updates (a few seconds after each start,
which you can turn off in the menu, or when you ask) and getvibeware.com when you press About's
"Check this install". Updates are signed with the VibeWare release key, and the app checks the
signature before anything is installed. To check the installer's code signature during an update,
Windows itself may fetch certificates from Windows Update and Certum (who issued the certificate).

"Check this install" fetches only the release list. Its signature check stays offline, so it does
not ask whether the signing certificate was revoked. It compares each file with the signed release
list instead. An old copy of that list can hide that a newer version exists. It cannot make a
changed file pass.

## From a script or an AI agent

`VibeFTP-cli.exe` (built from `app/src/bin/vibeftp-cli.rs`, installed beside `VibeFTP.exe`)
is VibeFTP for scripts and AI agents: a console program that answers with one JSON document on
stdout (exit code 0 done, 1 not done, 2 wrong command line), so `$x = & VibeFTP-cli.exe sites` in
PowerShell waits for it and captures the answer. `VibeFTP-cli.exe help` describes every command,
option, field and error code. It never opens a window or a dialog, never asks for administrator
rights and never changes VibeFTP's preferences. It changes your saved sites only when it is asked
to with `site add`, `site edit` or `site remove` (below).

It connects only to sites you opened to it: each saved site has an **Agents** switch in the site
manager (Off, Look, Change), and it is Off until you change it. Look lets it read; Change also
lets it change the server the way the window does (below). The command line never sets that
switch itself. A site that is off is
refused before anything goes over the network. The command line connects only to sites VibeFTP
saved, picked by their id or name; it never takes a host, a password or a key from the command
line. The saved password stays in Windows Credential Manager and is read by VibeFTP's own engine,
exactly as the window reads it; host keys and certificates are the ones you trusted in the window,
and an unknown or changed one is refused (`needs_window`), never accepted.

| Command | What it does |
|---|---|
| `help`, `version` | Every command, option and result field; the app, its version and the contract |
| `sites [--private]` | The saved sites and their Agents switch (no network; the user name only with `--private`, never a password or a key file's path) |
| `test <site> [--log]` | Logs in and out: does the saved login still work, is the server the one you trusted |
| `ls <site> [<folder>]` | One folder, as the server pane lists it |
| `tree <site> <folder> [--since 24h] [--depth 16]` | Everything below a folder, never into a link, with what changed since a time |
| `get <site> <path>... --to <folder> [--if-exists skip\|overwrite\|newer\|resume] [--resume] [--max-items 100000] [--max-bytes 10G]` | Downloads into a folder on this PC or a mapped drive; a file already there is left, replaced or continued as you ask, like the window's question |
| `plan put <site> <files or folders>... --to <remote folder> [--contents] [--if-exists skip\|overwrite\|newer\|resume] [--download-online]` | Plans an upload, folders made as needed; changes nothing |
| `plan delete\|mkdir\|rename\|chmod <site> ...` | Plans a delete (folders with everything in them), new folders, a rename or move, permissions |
| `apply <plan id>`, `undo <batch>`, `recover <batch> [--abandon]`, `history` | Carries a plan out once, takes a batch back, settles or gives up an interrupted one, lists the batches |
| `site add\|edit\|remove ... [--password-stdin]` | The site manager's add, edit and remove; a password only from standard input |
| `start get\|apply\|plan\|tree\|undo\|recover ...`, `status <id>`, `stop <id>`, `runs` | Runs a long command in the background (up to 24 hours) and follows it |

`get` writes into an existing folder on this PC's own disks or on a drive letter you mapped to a
server (a share written as `\\server\share` is refused: give its drive letter), through the
folder's handle, one name at a time and never through a link; each file comes down into a
temporary file and takes its name only when it is whole. A file already there is left as it is
unless `--if-exists` says otherwise: `overwrite` replaces it, `newer` only when the server's copy
is newer, `resume` goes on from the end of a shorter file, as the window's Resume. An FTP server
that gives only LIST times gives them in its own time zone, so `newer` can be off by that zone's
hours, for `get` and `plan put` alike. A folder or a link at the name is never replaced. A server's
file name that Windows would read as something
else (a device, a stream, `desktop.ini`, a shortcut) is skipped, never renamed. `--resume` goes on
only with a part file its own record lists, proved to be that file and the same server file; on a
USB stick formatted FAT or exFAT (no file identities) `get` works without it. A login the server
turns down (a wrong password, FTP's 530) rests that site for 30 minutes (or until the site is
saved with changed login details: its host, port, user, protocol or key file, or another password saved or
the saved one forgotten, in the window or with `site edit`; any other save does not end the rest), so a script in a loop cannot lock your address out; a busy server that only hangs up is
tried again at once, until that has happened 5 times in 10 minutes: then the site rests too. An FTP site in active mode is refused unless `--passive` (`plan`, `apply`, `undo` and `recover` also take `--active`, which connects in active mode as the window does).

`start <command> ...` runs `get`, `apply`, `plan`, `tree`, `undo` or `recover` in a background copy of
`VibeFTP-cli.exe` and answers at once with a run id: `status <id>` says how far it is (files,
bytes, and at the end the command's own numbers and ids), `stop <id>` ends it between two steps
(the file in flight is kept as `get`'s part, or settled by `apply`'s record), `runs` lists them.
At most 4 run at once; closing the site's Agents switch ends a run too. A run that ended just as
its last progress save failed is still answered as ended, and its summary says the numbers are
from the save before. A background run leaves the terminal's job when the job allows it, so it
keeps running after the terminal closes. With `--out <file> --overwrite`, the old file is gone
once the run starts.

The command line's shared plumbing (`cli_guard`, `cli_core` and `cli_runs`) is the
[`vibeware-cli`](https://github.com/tedkj/vibeware-cli) library, the same for every VibeWare app. Not every app uses every part of it.

On a site you set to **Change** it does what the window does, FTP, FTPS and SFTP alike: upload
files and whole folders, delete, make folders, rename and
move, set permissions; an existing file is skipped, overwritten, resumed (only when the server's
copy is the start of yours) or, the command line's own, overwritten when yours is newer; it uploads
from this PC's disks or a mapped drive, and with
`--download-online` it reads online-only cloud files as the window does (Windows' sync client
downloads them). Each change is planned first (`plan ...` changes nothing), carried out once
by `apply <plan id>` with the window's own steps, and written to the command line's own record
before it happens, so `recover` can settle a batch that was interrupted. `undo <batch>` puts back
what the window could: a new file goes, an overwritten file gets its old bytes back from the copy
kept before the overwrite, a made folder goes while it is empty, a rename is renamed back; a delete
is final. Like the window, it looks before it acts, so a file that appears on the server between
that look and the change can be replaced or removed. On an SFTP server that offers
`hardlink@openssh.com`, a new file never replaces anything. What it uploads is read from the very
file `plan` saw (never through a link swapped in), VibeFTP's own folders are never uploaded, and
`undo`/`recover` act only on a batch bound to the plan it applied; someone who can already write
VibeFTP's own data folder as you can forge those files. `site add`/`edit`/`remove` work like the
site manager. They contact no server, so they do not depend on the Agents switch: they can edit or
remove any saved site, whatever its switch says. They never open the switch, and a new site starts
Off. Changing a site's server or user forgets its saved password and sets its switch back to Off
(you opened one server to agents, not a name), and a host key or
certificate is still trusted only in the window. A plain-FTP site sends its saved password
unencrypted, exactly as the window does for that site. An error never carries the server's own
words (only a kind and a reply code), and VibeFTP masks a saved password in every log line and
error text, in the window too, should a server repeat it back.

## Download

Get the installer from [Releases](https://github.com/tedkj/vibeftp/releases). It installs for your
user only, without admin rights, and puts `VibeFTP.exe` and its command line `VibeFTP-cli.exe` in
place together: an update replaces both or neither, and the uninstaller removes nothing while
either one is still running. The installer, both exes and the uninstaller are code signed by
"Open Source Developer Ted Kenneth Johansen" (right-click › Properties › Digital Signatures). You can also compare the
installer's SHA-256 with the one in `SHA256SUMS.txt` on the release page:

```powershell
Get-FileHash .\VibeFTP_0.8.0_x64-setup.exe
```

Builds are not reproducible yet. The hash and the signature show that your download is the
published file. They do not show that it was built from this source.

The app looks for updates among full releases only, never pre-releases.

The uninstaller removes both exes, the uninstaller itself, the licence files, the Start menu
shortcut, the install folder (by default `%LOCALAPPDATA%\Programs\VibeFTP`) when nothing else is
left in it, downloaded updates
(`%LOCALAPPDATA%\com.tedkj.vibeftp\update`) and the uninstall entry in the registry
(`HKCU\Software\Microsoft\Windows\CurrentVersion\Uninstall\VibeFTP`). It leaves your data, so a
reinstall finds it where it was: sites, known hosts and preferences in
`%APPDATA%\com.tedkj.vibeftp`, edit copies and the command line's records and runs in
`%LOCALAPPDATA%\com.tedkj.vibeftp`, and saved passwords in Windows Credential Manager. Delete
those yourself to remove everything. A `VibeFTP-data` folder beside the exe stays too, and the
uninstaller says where it is.

There is a portable copy too, `VibeFTP_<version>_x64-portable.zip`, on the same release page: the
same two signed exes with a file named `portable` beside them, and no installer. Unzip it to a folder of your own
and start `VibeFTP.exe`; it keeps what it saves in `VibeFTP-data` next to the exe. Its SHA-256 is
in `SHA256SUMS.txt` as well.

Run from a USB stick (or with a file named `portable` next to the exe), VibeFTP keeps its sites,
known hosts and preferences in `VibeFTP-data\config` beside the exe, and edit copies and the
command line's records in `VibeFTP-data\local`, instead of in your profile. A copy on the drive
that holds Windows or your AppData folder is never taken for a stick; only a file named `portable`
makes it portable, also when Windows itself runs from a USB disk. A portable copy saves
no passwords: Windows Credential Manager belongs to this Windows user on this PC, not to the stick,
so VibeFTP asks for the password at each connect (the command line answers `secret_missing`). The
pinned host keys and certificates travel with the stick. A local folder or key file on the stick's
own drive is kept as `?:\...`, so it is found again when the stick gets another letter; paths on
other drives stay as typed. A portable copy does not update itself: get the new zip from the release
page. Nothing goes to the PC's profile or registry, but Windows still records that a program ran
(Prefetch, recent-programs lists), the folders its file dialogs opened, and an allow rule for that
exe if you answer its firewall question for active FTP. A stick that cannot be written keeps the
sites and settings it has, and changes last until VibeFTP closes.

## Building from source

You need Rust on Windows (the MSVC target) and NASM, which assembles the crypto code (aws-lc).
`rust-toolchain.toml` pins Rust 1.99.1, and rustup picks it up by itself.

```sh
cargo build --release -p vibeftp-app --bin vibeftp-native --bin vibeftp-cli
```

The app is then at `target\release\vibeftp-native.exe` and its command line at
`target\release\vibeftp-cli.exe`. `cargo run -p vibeftp-app --bin kitchen`
shows the design system's kitchen sink.

The test suites are kept out of this repository. Comments in the code that name a file under
`tests/` refer to them. Mentions of SPEC or DECISIONS in comments
point to the author's own notes, which are not published.

`cargo audit` reports 0 vulnerabilities, and a handful of "unmaintained" notices for crates that
the UI toolkit (Slint) pulls in. Those have no fixed version upstream yet.
One advisory is set aside in `.cargo/audit.toml`: RUSTSEC-2026-0724 in `zbus`, a crate for
Linux desktops that is not part of the Windows app.

### Building the installer

`app\installer\build.ps1` builds the app, its command line and their installer,
`target\release\bundle\VibeFTP_<version>_x64-setup.exe`. It needs the official NSIS 3.13:
download `nsis-3.13.zip` from SourceForge (SHA-256
`ba63dffc4410ee89193e1cb5a41989991bd77c61068da17e3156d136b7b0b3d8`) and unpack it to
`_tools\nsis-3.13` in the folder that holds this repository. The script checks that whole folder
against a pinned hash before it runs anything from it. It also needs the official NASM 3.02:
`nasm.exe` and `LICENSE` from nasm.us's Windows x64 build, in `_tools\nasm-3.02` beside NSIS's
folder. That folder is pinned the same way, and the script puts it first on PATH for the build.
`app\installer\notices.ps1` writes `THIRD-PARTY-NOTICES.txt` for each build (every crate the app
links, with its licence text), and the installer puts it and `LICENSE` next to the app.

## License

[AGPL-3.0](LICENSE). Use it, change it, share it. If you hand out a changed version, or run one as
a service for other people, you share your changes under the same license. Slint is used under
its GPLv3 option.

Made in Norway by Ted K. Johansen.
