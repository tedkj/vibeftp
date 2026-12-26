//! The command line, for scripts and AI agents: `VibeFTP-cli.exe <command> [arguments]` (contract
//! 2, the same in every VibeWare app), a console program beside the window's exe
//! (src/bin/vibeftp-cli.rs hands over here). Exactly one JSON document on stdout and an exit code;
//! no window, dialog, prompt, elevation, update check or preferences write (saved sites change only
//! by `site add|edit|remove`).
//!
//! A SERVER IS CONTACTED ONLY FOR SITES THE PERSON OPENED. Each saved site carries the person's
//! own switch, set in the site manager (`agents`: off, look or change; `Site::agents`, kept in
//! `Site::extra`), off by default. Every command that would contact a server reads sites.json again
//! and answers `needs_window` (detail `agents_off`) for a site that is off, before anything is
//! sent. `look` lets it list (`ls`, `tree`), test the login (`test`) and download (`get`); `change`
//! also lets it change the server the way the window does (src/cli_put.rs). `site add|edit|remove`
//! are the site manager's add, edit and remove (src/cli_put.rs): they contact no server, and a new
//! site starts Off. The command line never opens the switch (an edit that points a site at another
//! server or user closes it: the person opened one server, not a name), never trusts a host key or a
//! certificate, and never reads a secret itself; a password it saves comes only from standard input.
//!
//! A SITE IS ONLY EVER ONE THE APP SAVED, picked by its id or name from sites.json; no host, port,
//! user or password ever comes from the command line, the environment or a file the caller names.
//! The connection is the window's own engine (`vibeftp_core::ops::connect`): it reads the saved
//! password or passphrase from Windows' Credential Manager itself and hands it to the server; this
//! module never names the keychain's calls and never holds a secret. The window's saved trust is
//! the only trust: an unknown or changed SSH host key or FTPS certificate is `needs_window`, never
//! accepted, and nothing is pinned (the engine adds the key type to an old pin of the very same key
//! on a matching connect, as the window does; `test` says so). A login the server turns down is
//! `needs_window` plus a cool-down: the same site is not tried again for 30 minutes, or until the
//! person saves it again in the window (the command line's own `site edit` carries the cool-down
//! over to the entry it saves), so a loop never locks the person's own address out. A site in active FTP
//! mode is refused unless `--passive` (active mode listens, and Windows would ask about it).
//!
//! EVERYTHING THE SERVER SAYS IS OUTSIDE TEXT: names, paths, the start folder, error texts and log
//! lines go into string values only, capped, never into a `summary` or a `message`, and the login
//! name is masked in them unless `--private`. `test --log` gives only lines of an allowlist.
//!
//! `get` writes local files, and is held to the family's writer bar (src/cli_get.rs): `--to` must be
//! an existing folder on this PC's own disks (walked step by step) or on a drive letter mapped to a
//! server (reached by handle from its root), held; every folder and file is made relative to a held
//! folder handle, one plain name at a time, never through a link; a file is downloaded into a
//! temporary file made new and put in place by a rename; an existing local file is replaced or
//! continued only when `--if-exists` asks, as the window's question; `--resume` continues only a
//! part its own record lists and proves again. Long commands run in the background (src/cli_bg.rs).
//!
//! The family's shared plumbing does the rest (`cli_core`: the table below is what the parser takes
//! and what `help` says, the envelope, `--out`, the panic document; `cli_guard`: the path rule, the
//! walk, the own folders). An error's `message` is always one of the fixed sentences here or in the
//! shared files: what the caller typed and what came from outside goes beside it.

// Core's `Failure` is the error of every step here (some 180 bytes), handed straight up to core.
#![allow(clippy::result_large_err)]

use crate::cli_core::{self as core, Arg, Call, Cmd, Def, Failure, J, Opt, Outcome, Type, Usage};
use crate::cli_guard::{self as guard, Checked};
use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use vibeftp_core::error::AppError;
use vibeftp_core::types::{AGENTS_LEVELS, Entry, Protocol, Site};

/// A panic's one sentence (`internal`): nothing of the panic's own text, which may hold anything.
pub const INTERNAL: &str = "Something went wrong inside VibeFTP; this is a bug.";
/// The most of sites.json and known_hosts.json read.
const SAVED_CAP: u64 = 16 << 20;
/// A site's name in a `summary` (the person's own label) at most this long.
const SUMMARY_NAME: usize = 40;
/// An engine's or server's words in `detail`, at most this many characters.
const DETAIL_CAP: usize = 512;
/// `test --log`: lines kept, and each line at most this long.
const LOG_LINES: usize = 200;
const LOG_LINE_CAP: usize = 512;
/// A remote path or a site argument at most this long.
pub(crate) const PATH_CAP: usize = 4096;
/// How long a site whose login the server turned down is left alone (unless the person saves it
/// again in the window).
const COOLDOWN_MS: i64 = 30 * 60_000;
/// `--max`: the default and the ceiling of a command's own deadline (the family's 24 hours; a
/// command started with `start` runs that long unless its line says less).
pub(crate) const MAX_DEFAULT: &str = "110s";
const MAX_MS: u64 = 24 * 3_600_000;
/// `tree`: rows listed by default and at most, how deep by default and at most, and the most items
/// one walk looks at in all.
const TREE_LIMIT: u64 = 1000;
const TREE_LIMIT_MAX: u64 = 100_000;
const TREE_DEPTH: u64 = 16;
const TREE_DEPTH_MAX: u64 = 256;
pub(crate) const WALK_ITEMS: usize = 200_000;
/// The most bytes one listing may take, its lines, names and paths together (an entry's path
/// repeats its folder's: a deep folder of many names costs far more than its listing's text).
const LISTING_BYTES: usize = 64 << 20;
/// The most bytes of remote paths a walk (`tree`, `get`'s plan) holds in all.
pub(crate) const WALK_PATH_BYTES: usize = 64 << 20;
/// A server path in `tree`'s items at most this many characters (a background run's file reader
/// takes no more); a longer one is counted in `items_too_long`, never listed.
pub(crate) const ITEM_PATH_CHARS: usize = 16_384;
/// Folders a `tree` could not read, listed at most.
const UNREAD_LISTED: usize = 100;
/// `ls`: rows listed by default and at most (the engine's own bound on one listing is 250 000).
const LS_LIMIT: u64 = 1000;
const LS_LIMIT_MAX: u64 = 250_000;
/// `sites`: listed by default and at most.
const SITES_LIMIT: u64 = 1000;
const SITES_LIMIT_MAX: u64 = 10_000;
/// The state word of a command that needs one of the command line's own folders that is not on
/// this PC (core's word).
use core::PROFILE_OFF_PC;

// Share the allocation code across the command line's many literal field names.
#[inline(never)]
pub(crate) fn field_name(key: &str) -> String {
    key.to_owned()
}

/// An object in the order written.
macro_rules! obj {
    ($($k:literal => $v:expr),* $(,)?) => { J::Obj(vec![$(($crate::cli::field_name($k), J::from($v))),*]) };
}
pub(crate) use obj;

// ---------- the command table (what the parser takes and help says) ----------

const SITE: Arg = Arg {
    name: "site",
    ty: Type::Text("site"),
    required: true,
    many: false,
    meaning: "A site VibeFTP saved: its id, or its name (any case, the whole name), as sites lists them. Never a host, port, user or password: the command line connects only to sites saved in VibeFTP, and only to those the person opened to agents.",
};

/// `--active` and the writers' `--passive`, read once by `prepare` for the commands that take them.
pub(crate) static ACTIVE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
pub(crate) static PASSIVE_ALL: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

const ACTIVE_OPT: Opt = Opt::flag(
    "--active",
    "For an FTP or FTPS site saved in active mode: connect in active mode, as the window does. The server then connects back to this PC, so the command line listens for that connection, and Windows Firewall may ask once whether VibeFTP-cli.exe may take connections.",
);

/// `--passive` on the commands that only read (test, ls, tree, get): they take no `--active`.
const PASSIVE: Opt = Opt::flag(
    "--passive",
    "For an FTP or FTPS site saved in active mode: connect passively, for this command only. Active mode makes the server connect back to this PC, which would have Windows ask whether to let this program take connections; without --passive such a site is refused (active_mode).",
);

/// `--passive` on the commands that also take `--active` (plan, apply, undo, recover).
const PASSIVE_OR_ACTIVE: Opt = Opt::flag(
    "--passive",
    "For an FTP or FTPS site saved in active mode: connect passively, for this command only. Active mode makes the server connect back to this PC, which would have Windows ask whether to let this program take connections; without --passive or --active such a site is refused (active_mode).",
);

const MAX: Opt = Opt::value(
    "--max",
    Type::Duration { min_ms: 1000, max_ms: MAX_MS },
    Def::Text(MAX_DEFAULT),
    "How long the command may take in all, its login included (at most 24h; started with start, 24h unless given). Then it stops with error partial (state deadline), what it did kept; get --resume goes on from there.",
);

const SITES: Cmd = Cmd {
    name: "sites",
    purpose: "The sites VibeFTP saved, and which of them the person opened to scripts and AI agents in VibeFTP's site manager (agents). Reads VibeFTP's own files only: nothing goes over the network.",
    options: &[
        core::private("Also give each site's user name, its local folders and its bookmarks' local folders, and the folder VibeFTP keeps its sites in. Never a password, a passphrase or a key file's path, with or without it."),
        core::limit(1, SITES_LIMIT_MAX, SITES_LIMIT, "How many sites are listed."),
    ],
    examples: &["sites", "sites --private"],
    result: "summary, sites [ { id, name, protocol, host, port, agents (what the person allows scripts and agents: off, look or change; look sites can be read; change sites can also be changed: plan, apply), usable (agents is not off), user_saved (a user name is saved), user (with --private), secret { saved, for } (a password or an SFTP key's passphrase is saved in Windows' Credential Manager: never the secret), key { set, passphrase_saved } (an SFTP key file is set: never its path), remote_folder (the folder the site opens in, empty for the last one visited), last_remote, local_folder and last_local (with --private), connections (the most links the site may open at once), ftp_mode (FTP and FTPS: passive or active), bookmarks [ { name, remote, local (with --private) } ], bookmarks_total, trust { kind, pinned, fingerprint } (the host key or certificate the window trusted: none for plain FTP) } ], sites_total, more, unreadable (entries of sites.json this VibeFTP cannot read: kept as they are, never listed), kept [ names of damaged files VibeFTP set aside ], folder (with --private: where VibeFTP keeps its sites), withheld.",
    values: &[("agents", &AGENTS_LEVELS), ("protocol", &["sftp", "ftps", "ftp"]), ("for", &["password", "passphrase"]), ("kind", &["ssh", "tls", "none"]), ("ftp_mode", &["passive", "active"])],
    ..Cmd::EMPTY
};

const TEST: Cmd = Cmd {
    name: "test",
    purpose: "Log in to a site as VibeFTP's window would, then log out: does the saved login still work, and is the server the one the window trusted?",
    args: &[SITE],
    options: &[
        Opt::flag("--log", "Also give the protocol lines of the login (an allowlist only: FTP's commands and the server's replies, the steps of an SFTP login), each at most 512 characters, at most 200 lines. Until the login has succeeded a server line is only its three-digit code; the login name is masked unless --private, and the engine masks the saved password or passphrase in every line and error (also when a server repeats it)."),
        core::private("Also give the login name, in the log lines and the site."),
        PASSIVE,
    ],
    examples: &["test \"My site\"", "test site-1732540000000-4120-0 --log"],
    result: "summary, site { id, name, protocol, host, port }, connected (true), start_folder (the folder the server put the login in: the server's text), connections (the most links the site may open), safe_writes (true: an SFTP server that offers hardlink@openssh.com, so apply gives a new file its name by a link that never replaces a file; false: FTP, FTPS, or an SFTP server without it, where apply uploads the way the window does. Uploads work either way; the Agents switch decides whether they may), trust { kind (ssh, tls or none), pinned (the window trusted this server's key or certificate; false for an FTPS certificate a public authority vouches for), fingerprint (the pin: null when none), old_pin (an SSH pin saved without its key type by an older VibeFTP: the command line leaves it as it is, the window adds the type at its next connect) }, log [ lines ] (with --log; a server line is only its three-digit code until the login has succeeded), log_total, more, log_left_out (lines left out of the allowlist), withheld.",
    values: &[("kind", &["ssh", "tls", "none"])],
    ..Cmd::EMPTY
};

const LS: Cmd = Cmd {
    name: "ls",
    purpose: "One folder on a site, as the window's server pane lists it.",
    args: &[
        SITE,
        Arg { name: "folder", ty: Type::Text("remote folder"), required: false, many: false, meaning: "The folder on the server (/public_html; a path without a leading / is taken from the folder the login starts in). Left out: that start folder." },
    ],
    options: &[core::limit(1, LS_LIMIT_MAX, LS_LIMIT, "How many items are listed."), MAX, PASSIVE],
    examples: &["ls \"My site\" /public_html", "ls \"My site\" --limit 50"],
    result: "summary, path (the folder listed), items [ { name, path, type, size (bytes; a link's own size), modified (RFC 3339 in UTC, null when the server does not say), mode (the POSIX permission bits in octal, null when the server does not say) } ], items_total, more. Names and paths are the server's text, exactly.",
    values: &[("type", &["file", "folder", "link"])],
    ..Cmd::EMPTY
};

const TREE: Cmd = Cmd {
    name: "tree",
    purpose: "Every file and folder below a folder on a site, walked folder by folder (never into a link), with what changed since a time if asked: what changed on the server since yesterday?",
    args: &[SITE, Arg { name: "folder", ty: Type::Text("remote folder"), required: true, many: false, meaning: "The folder on the server to walk (a path without a leading / is taken from the folder the login starts in)." }],
    options: &[
        Opt::value("--since", Type::Text("time"), Def::None, "Only items changed since then: a duration back from now (24h, 90m; a week is 168h) or a time with its offset as the family writes it (2026-11-23T14:00:00+01:00). Everything is still walked and counted. A server's times are only as good as its clock: MLSD and SFTP give UTC to the second, FTP's LIST gives the server's own zone to the minute (a year old or more: the day)."),
        Opt::value("--depth", Type::Number { min: 1, max: TREE_DEPTH_MAX }, Def::Num(TREE_DEPTH), "How many folder levels below the folder are walked."),
        core::limit(1, TREE_LIMIT_MAX, TREE_LIMIT, "How many items are listed (all are counted)."),
        MAX,
        PASSIVE,
    ],
    examples: &["tree \"My site\" /public_html --since 24h", "tree \"My site\" /var/log/app --depth 2"],
    result: "summary, root, items [ { path, type, size, modified } ] (with --since only those changed since), items_total, more, counts { files, folders, links, bytes } (everything walked), since (null without --since), depth_cut (folders not entered for --depth), truncated (the walk stopped at its bound of 200000 items), unread [ { path, detail } ] (folders the server would not list, its words capped), unread_total (those, and after a dropped connection the folders the walk never reached), items_too_long (items whose server path is over 16384 characters: counted, never listed). Links are listed and never entered; at most 200000 items and 64 MB of folder paths are walked (truncated). Stopped by --max: error partial (state deadline), the result as far as it got. A connection that drops on the way: error partial (state network, detail the kind), the result as far as it got. The folder itself not listed: error io, as ls answers.",
    values: &[("type", &["file", "folder", "link"])],
    startable: true,
    ends: true,
    ..Cmd::EMPTY
};

const GET: Cmd = Cmd {
    name: "get",
    purpose: "Download files and folders from a site into a folder on this PC or on a mapped drive. A file already there is left as it is unless --if-exists says otherwise, as the window asks. A folder is fetched whole, below it too, never through a link: at most 64 levels deep, --max-items files and folders and 64 MB of their paths in all (more is refused, too_many, before anything is downloaded).",
    args: &[
        SITE,
        Arg { name: "path", ty: Type::Text("remote path"), required: true, many: true, meaning: "The files or folders on the server (a path without a leading / is taken from the folder the login starts in). Each lands in --to under its own name; a folder brings what is below it. The server's root (/), or a path ending in . or .., has no name to land under and is not taken (failed, special): name the folders in it." },
    ],
    options: &[
        Opt::value("--to", Type::Path, Def::None, "Required: the folder to download into. It must be there already (it is never made), on one of this PC's own disks or on a drive letter mapped to a server (a share written as \\\\server\\share is refused: give its drive letter), and not inside VibeFTP's own folders; elevated, not inside Windows, Program Files or a Startup folder either. Folders below it are made as needed; a link met below it is never followed (that part is skipped, link)."),
        Opt::value("--if-exists", Type::Words(&["skip", "overwrite", "newer", "resume"]), Def::Text("skip"), "What to do with a file already there, as the window's question (newer is the command line's own): skip it (exists); overwrite it (the new file is downloaded beside it first and then takes its name, only while the file there is still the one looked at: else exists, changed); newer: overwrite it only when the server's time is later than the file's (else exists, not_newer; an FTP server that gives only LIST times gives them in its own zone, read here as UTC, so this can be off by that zone's hours); resume: go on from the end of a shorter file, as the window's Resume (one as long or longer is left, complete; an empty one is replaced whole; the server's file must still be the size and time it was listed with, and as in the window the bytes already there are not compared with the server's). A folder or a link at the name, or another file reached by its short 8.3 name (short_name), is never replaced."),
        Opt::flag("--resume", "Go on with files an earlier get of this command line into the same folder left part-way (a kill, --max, a dropped link): only parts its own record lists, each proved again (the same file it made, the server's file still the same size and time) before a byte is added; anything else is downloaded again from the start. Not on a drive with no file identities (FAT, exFAT), where get keeps no record (a part a kill left there is named in left_alone and left)."),
        Opt::value("--max-items", Type::Number { min: 1, max: WALK_ITEMS as u64 }, Def::Num(crate::cli_get::GET_FILES as u64), "The most files and folders one get takes (tree's walk bound at most); more is refused before anything is downloaded (too_many). Each one is held in memory until the downloads are done: at 200000 with long paths that is up to a few hundred MB (the 64 MB bound on their paths holds either way)."),
        Opt::value("--max-bytes", Type::Text("size"), Def::Text("10G"), "The most bytes to download: a number of bytes, or with K, M, G or T (1024-based). Over it before the first byte (the server's sizes added up): refused (max_bytes); a server that sends more than it said is stopped when the bytes really received pass it."),
        MAX,
        core::limit(1, 100_000, 200, "How many files are listed (all are counted)."),
        PASSIVE,
    ],
    examples: &["get \"My site\" /var/log/app/error.log --to C:\\Temp\\logs", "get \"My site\" /public_html/img --to D:\\Backup\\site --max-bytes 2G", "get \"My site\" /data --to D:\\Pull --resume", "get \"My site\" /public_html --to D:\\Site --if-exists newer"],
    result: "summary, to (the folder, as the walk found it), files [ { remote, local, size, state, reason, received } ] (state downloaded, resumed (a part, or with --if-exists resume a shorter file, gone on with), replaced (a file there was overwritten, --if-exists), exists (a file of that name was there and was left as it is; size_here beside), skipped (reason says why), failed, not_done; received: bytes received this time), files_total, more, counts { downloaded, resumed, replaced, exists, skipped, failed, not_done }, received (bytes, all files), parts_left (part files of an interrupted download that --resume can go on with), left_alone [ part files of this command line's name it could not prove its own, left as they are ], mark_of_the_web (true: every downloaded file is marked as from the internet, as the window marks it; false when some could not be), unmarked (files that could not take the mark: FAT, exFAT and some shares hold none). Error partial when a file failed or was not done (the result as far as it got).",
    values: &[
        ("state", &["downloaded", "resumed", "replaced", "exists", "skipped", "failed", "not_done"]),
        ("reason", &["odd_name", "device", "shell_file", "stream", "case_twin", "short_name", "link", "not_a_file", "folder_in_way", "file_in_way", "not_newer", "complete", "too_deep", "too_many", "deadline", "stopped", "max_bytes", "site_closed", "connection", "disk_full", "server_error", "changed", "local_error", "not_found", "special"]),
    ],
    startable: true,
    ends: true,
    ..Cmd::EMPTY
};


// ---------- the writer (changes on sites opened for change: plan, apply, undo, recover, site) ----------

const PLAN: Cmd = Cmd {
    name: "plan",
    purpose: "Plan a change on a site the person opened for changes (Agents: Change), as the window would make it: changes nothing, saves a plan that apply carries out once. put uploads files and folders (folders made on the server as needed); delete removes files and folders (with everything in them); mkdir makes folders; rename renames or moves (a new path in another folder); chmod sets permissions. FTP, FTPS and SFTP alike.",
    args: &[
        Arg { name: "what", ty: Type::Words(&["put", "delete", "mkdir", "rename", "chmod"]), required: true, many: false, meaning: "The kind of change." },
        SITE,
        Arg { name: "paths", ty: Type::Text("path"), required: true, many: true, meaning: "put: files and folders on this PC's own disks or on a drive letter mapped to a server (a share written as \\\\server\\share is refused: give its drive letter); each file opened as itself, no link followed, its id, size and last write bound in the plan. delete, mkdir: paths on the server. rename: the path and its new path. chmod: the mode in octal (644), then paths on the server. Server paths are written from the root (/public_html/a.txt)." },
    ],
    options: &[
        Opt::value("--to", Type::Text("remote folder"), Def::None, "put only, required: the folder on the server the files and folders go into, from the root (/public_html). It must be there; folders below it are made as needed."),
        Opt::value("--if-exists", Type::Words(&["skip", "overwrite", "newer", "resume"]), Def::Text("skip"), "put: what to do with a file the server already has. As the window's question: skip it, or overwrite it (a copy of the old file is kept first in VibeFTP's data folder, so undo can put it back; a drive without room for it, plus 512 MB, leaves the row not done: disk_space), or resume: go on from the end of a shorter server file, as the window's Resume (an empty one is replaced, one as long or longer skipped; the old file is kept as for overwrite, and unlike the window the server file must be the start of the local one, else not_prefix and nothing is sent). The command line's own: newer: overwrite it only when the server gave a time and the local file was written later (else not_newer; an FTP server that gives only LIST times gives them in its own zone, read here as UTC, so this can be off by that zone's hours)."),
        Opt::flag("--contents", "put: a folder's contents go into --to, not the folder itself (the window's drop of a folder makes the folder)."),
        Opt::flag("--download-online", "put: read online-only files (a OneDrive or other cloud file kept only in the cloud) as the window does: Windows' sync client downloads each one when apply reads it, which contacts that cloud and takes as long as the download. Without it such files are left out (placeholder). Folders that are online-only are always left out."),
        Opt::flag("--replace", "rename: the new path may name an existing file, which is replaced (the window asks first; the plan binds that file as seen). A copy of it is kept first, so undo can put it back; a folder in the way, or a file larger than --max-bytes, cannot be kept and the row is refused (kept_copy_folder, kept_copy_too_big) unless --no-keep."),
        Opt::flag("--no-keep", "rename --replace: replace without keeping a copy; the replaced file is then gone, and undo says so (replaced_gone)."),
        Opt::value("--max-bytes", Type::Text("size"), Def::Text(crate::cli_put::PUT_MAX_BYTES), "put: the most bytes one plan uploads (K, M, G or T, 1024-based); held again on the bytes really sent."),
        MAX,
        PASSIVE_OR_ACTIVE,
        ACTIVE_OPT,
        core::limit(1, 100_000, 200, "How many rows are listed."),
    ],
    examples: &["plan put \"My site\" D:\\Site\\dist --to /public_html --contents --if-exists overwrite", "plan delete \"My site\" /public_html/old", "plan mkdir \"My site\" /public_html/img", "plan rename \"My site\" /public_html/a.html /public_html/b.html", "plan chmod \"My site\" 644 /public_html/index.html"],
    result: "summary, plan (its id: apply takes it), kind, rows [ { local, remote, size, action, reason } ] (put actions: put (a new file), replace (an existing file, overwritten), resume (a shorter server file gone on with), skip, not_newer (--if-exists newer: the server's is not older), mkdir (a folder to make), dir (there already); delete, mkdir, rename, chmod: the action, or why not: gone, exists, in_way, link, placeholder, odd_name, short_name (a file named by another's short 8.3 name), case_twin, not_a_file, too_deep, own_folder (VibeFTP's own or a protected folder, never sent)), rows_total, more, bytes, ready (advice only: apply derives every row again from the same inputs by the same rules).",
    values: &[("action", &["put", "replace", "skip", "mkdir", "dir", "delete", "rename", "chmod", "gone", "exists", "in_way", "link", "placeholder", "odd_name", "case_twin", "not_a_file", "too_deep", "own_folder", "short_name", "not_newer", "resume"])],
    startable: true,
    ends: true,
    ..Cmd::EMPTY
};

const SITE_CMD: Cmd = Cmd {
    name: "site",
    purpose: "Add, change or remove a saved site, as VibeFTP's site manager does. A password comes only from standard input (--password-stdin), never from the command line or the environment. Changing the host, port, user or protocol forgets the saved password (give it again) and closes the site to scripts and agents (Agents: Off) until the person opens it again in the window. The Agents switch is the person's own and is never opened here (a new site is Off until the person opens it in the window); an unknown or changed host key or certificate is still trusted only in the window.",
    args: &[
        Arg { name: "what", ty: Type::Words(&["add", "edit", "remove"]), required: true, many: false, meaning: "add a site, edit one, remove one." },
        Arg { name: "site", ty: Type::Text("site"), required: false, many: false, meaning: "edit, remove: the site's id or name." },
    ],
    options: &[
        Opt::value("--name", Type::Text("name"), Def::None, "The site's name in the list."),
        Opt::value("--protocol", Type::Words(&["ftp", "ftps", "sftp"]), Def::None, "add: required."),
        Opt::value("--host", Type::Text("host"), Def::None, "add: required: the server's name or address."),
        Opt::value("--port", Type::Text("port"), Def::None, "The port (empty or 0: the protocol's own)."),
        Opt::value("--user", Type::Text("user"), Def::None, "The login name."),
        Opt::value("--key-file", Type::Text("path"), Def::None, "SFTP: a private key file on this PC (empty: none)."),
        Opt::value("--remote-folder", Type::Text("folder"), Def::None, "The folder the site opens in (empty: the last one)."),
        Opt::value("--local-folder", Type::Text("folder"), Def::None, "The folder on this PC the site opens in."),
        Opt::value("--connections", Type::Text("number"), Def::None, "The most links the site may open at once: 0 (the protocol's default), 1, 2, 3, 4, 6 or 8, as the site manager offers; any other number is refused."),
        Opt::value("--ftp-mode", Type::Words(&["passive", "active"]), Def::None, "FTP and FTPS: the data connection mode."),
        Opt::flag("--password-stdin", "Read the password (or an SFTP key's passphrase) from standard input, one line, and save it in Windows' Credential Manager as the window does."),
        Opt::flag("--forget-password", "edit: forget the saved password."),
    ],
    examples: &["site add --name \"My site\" --protocol sftp --host example.com --user me --password-stdin", "site edit \"My site\" --port 2222", "site remove \"My site\""],
    result: "summary, site { id, name, protocol, host, port, agents }, password_saved.",
    ..Cmd::EMPTY
};

const PLAN_ID: Arg = Arg { name: "plan id", ty: Type::Text("plan id"), required: true, many: false, meaning: "A plan's id as plan put printed it (p and 20 hex digits); never a path." };
const BATCH_ID: Arg = Arg { name: "batch id", ty: Type::Text("batch id"), required: true, many: false, meaning: "A batch's id as apply or history printed it (b and 20 hex digits)." };

const APPLY: Cmd = Cmd {
    name: "apply",
    purpose: "Carry out a plan once, each row the way the window does it (the note on changing a server says how; on an SFTP server that offers hardlink@openssh.com a new file goes to a random temporary name first and gets its own name by a link that never replaces a file). Every row is first derived again from the plan's own inputs by the same rules plan used; a row that differs from the plan file is not done (changed), and an edited plan is refused (plan_bad, damaged).",
    args: &[PLAN_ID],
    options: &[MAX, PASSIVE_OR_ACTIVE, ACTIVE_OPT, core::limit(1, 100_000, 200, "How many rows are listed.")],
    examples: &["apply p0193b2c4d5e6f708192a"],
    result: "summary, batch (its id: undo and recover take it), plan, folder, rows [ { remote, state, reason, size, temp } ] (state done, exists (the plan said there was nothing to do, the second look still says so, and nothing was done: a folder or file already there, or a path to delete already gone; reason is the plan's action: dir, skip, not_newer, exists, gone; when the second look differs, the row is not_done, changed), not_done (reason says why; a row the plan itself left out, such as odd_name or link, has the plan's action as reason), needs_window (config_name), unknown (the outcome could not be proved, for instance a link whose reply was lost and whose name could not be re-downloaded to compare: the temporary file is kept and named in temp, and recover settles it) or left_alone (a temporary file the server reports in another shape, named in temp); reason exists, changed, odd_name, disk_space, not_prefix, kept_copy, stopped, too_long, deadline, site_closed, max_bytes, connection, server_error, no_safe_write, no_safe_rename, record, local_error, stopped, temp_left, temp_changed, unproved), rows_total, more, counts { done, not_done, exists }, sent (bytes). Error partial when a row was not done (state batch_open when a row is unknown); rows that are exists never make it partial.",
    values: &[("state", &["done", "exists", "not_done", "needs_window", "unknown", "left_alone"])],
    startable: true,
    ends: true,
    ..Cmd::EMPTY
};

const UNDO: Cmd = Cmd {
    name: "undo",
    purpose: "Put back what a batch changed, where the window could (the note on changing a server says what), each only while the server still shows what apply left: a placed file only while its size and time are the same AND a fresh download hashes to what was sent. Anything else is left alone (changed). The batch must be bound to the plan it applied (the plan file, its applied mark naming this batch, the records of what it placed, the same site, server and rows): else damaged, nothing contacted.",
    args: &[BATCH_ID],
    options: &[
        MAX,
        PASSIVE_OR_ACTIVE,
        ACTIVE_OPT,
        Opt::value("--max-bytes", Type::Text("size"), Def::Text(crate::cli_put::PUT_MAX_BYTES), "The largest file downloaded again to prove it before removing it; a larger one is left (needs_window)."),
        core::limit(1, 10_000, 200, "How many rows are listed."),
    ],
    examples: &["undo b0193b2c4d5e6f708192a"],
    result: "summary, batch, rows [ { remote, state, reason } ] (state undone or not_done; reason changed, gone, needs_window, deadline, stopped, connection, server_error), rows_total, more. An interrupted restore leaves the batch open. Run recover to check the server file and finish the restore if the bytes match.",
    values: &[("state", &["undone", "not_done"])],
    startable: true,
    ends: true,
    ..Cmd::EMPTY
};

const RECOVER: Cmd = Cmd {
    name: "recover",
    purpose: "Settle a batch whose apply or undo was interrupted (killed, a dropped link, a lost reply), by the server's live listing: a temporary file removed only when it is provably this batch's (its recorded random name, size and time); a name whose link outcome is unknown counts as this batch's only when a fresh download of it (at most 2 GiB) hashes to what was sent; anything else left alone.",
    args: &[BATCH_ID],
    options: &[
        MAX,
        PASSIVE_OR_ACTIVE,
        ACTIVE_OPT,
        Opt::flag("--abandon", "Give the batch up without contacting the server (its server is gone, or recover cannot reach it): it is marked abandoned, the site is free for apply again, and the temporary names it may have left are listed for the person to look at and remove in VibeFTP's window."),
        core::limit(1, 10_000, 200, "How many rows are listed."),
    ],
    examples: &["recover b0193b2c4d5e6f708192a", "recover b0193b2c4d5e6f708192a --abandon"],
    result: "summary, batch, rows [ { remote, state, reason } ] (state done, not_done, exists, undone or left_alone), rows_total, more. After an interrupted overwrite, recover compares the server file (up to 2 GiB) with the upload and the kept copy. If it cannot tell whose file it is, it leaves it alone and gives the local path in kept. A row the server gave no answer for stays open and is not listed: the error (partial) says why, and another recover goes on with it; with --abandon: state abandoned and temps [ the temporary names the batch may have left ].",
    values: &[("state", &["done", "not_done", "exists", "undone", "left_alone"])],
    startable: true,
    ends: true,
    ..Cmd::EMPTY
};

const HISTORY: Cmd = Cmd {
    name: "history",
    purpose: "The batches apply made, newest first, with what each did and whether one was interrupted (recover it).",
    options: &[core::limit(1, 10_000, crate::cli_put::HISTORY_LIMIT, "How many batches are listed.")],
    examples: &["history"],
    result: "summary, batches [ { batch, plan, site, folder, made, state, done, undone, not_done } ] (state done, undone, open, interrupted or abandoned), batches_total, more.",
    values: &[("state", &["done", "undone", "open", "interrupted", "abandoned"])],
    ..Cmd::EMPTY
};

// ---------- background runs (`cli_bg`, on the family's `cli_runs`) ----------

const START: Cmd = Cmd {
    examples: &["start get \"My site\" /backup --to D:\\Pull --max-bytes 200G", "start apply p0193b2c4d5e6f708192a"],
    result: "summary; run { id, file, pid, pid_started (the process's start, ms since 1970: with pid it names the process) }. start answers once the background copy holds its place, so ok means the command has begun; the command's own refusals (a site closed to agents, a path refused) come in its run file, which status reads.",
    notes: &[
        "A background copy of VibeFTP-cli.exe runs the command, by the same code as in the foreground (no window, not tied to the caller), with --max 24h unless the line says less. Its file holds state (waiting, running, done, stopped, failed), run, command, phase, progress { files_done, files_total, bytes_done, bytes_total } and at the end outcome: get: counts, received, parts_left, files_total, to; apply: batch, plan, counts, sent (history and the batch's record have its rows); plan: plan, kind, rows_total, bytes, ready; tree: root, counts, up to 5000 items, items_total, more, truncated, unread_total; undo, recover: batch, rows_total. A run cut short by --max says so (note cut_short); a command whose answer could not be kept in the run file says so too (note outcome_lost). It is rewritten whole every 2 seconds. Run files live in VibeFTP's runs folder (or at start's --out) and go after 30 days. A link at VibeFTP's own runs folder refuses background runs.",
        "While a run is going its file is replaced whole now and then: a reader that finds it missing for an instant should try once more.",
        "At most 4 runs go on at once: at the cap start is refused with error busy (state cap) and the live run ids in error.items. stop ends a run between two steps (the file in flight is kept as get's part, or settled by apply's record, which recover reads); the site's Agents switch is still read again every 5 seconds and closing it ends the run too.",
    ],
    ..core::START
};

const STATUS: Cmd = Cmd {
    examples: &["status 20261130-140000-3fa2"],
    result: "summary (made again from the numbers: it never names a site, a host or a path), state, run, command, phase, progress, outcome (as start says, rebuilt from the run file with every field checked; nothing else of the file is printed), error { code, message, state, detail (a dropped connection's kind) } when the run ended with one (io, state ended_unfinished: its process ended before it finished), stale, quiet_ms (how long a going run's file has not been rewritten), settled (true when status found the run's process gone and settled the run as failed first; runs and stop do the same), source: \"file\" when a path was given. A run that ended but whose last save did not land is answered in the state it ended in, and its summary says the numbers are from the save before (runs says the same). A file that is not a VibeFTP run file is refused (state not_run_file).",
    ..core::STATUS
};

const STOP: Cmd = Cmd {
    examples: &["stop 20261130-140000-3fa2"],
    result: "summary, id, state: the state the run ended in (waits up to 10 seconds; after that error busy, state not_finished, with state and quiet_ms as the run file says). A run whose process is gone without finishing is settled as failed and answered so (settled: true); refused (state gone) only when it cannot be; not_found: no such run.",
    ..core::STOP
};

const RUNS: Cmd = Cmd {
    result: "summary; runs [ { id, file, command, state, stale, summary } ]; runs_total; cut (true when the runs folder held more entries than one listing reads: runs_total is then only the runs among those read, at least that many); more; skipped (files that are not VibeFTP run files).",
    ..core::RUNS
};

/// The background copy: `_detached <id> <file> <command> <its line>`.
const DETACHED: Cmd = Cmd {
    name: crate::cli_bg::CHILD,
    args: &[
        Arg { name: "id", ty: Type::RunId, required: true, many: false, meaning: "" },
        Arg { name: "file", ty: Type::Path, required: true, many: false, meaning: "" },
        Arg { name: "command", ty: Type::Text("command name"), required: true, many: false, meaning: "" },
    ],
    hidden: true,
    starts: true,
    ..Cmd::EMPTY
};

/// Every `error.state` word the command line can say beyond core's: its own, and the guard's walk
/// words for `--to` and the own folders.
#[cfg(not(feature = "dev-hooks"))]
const STATES: &[&str] = STATES_ALL;
/// A dev-hooks build (live checks, never shipped) says two more: no dev home, a site not on
/// loopback.
#[cfg(feature = "dev-hooks")]
const STATES: &[&str] = &[
    "needs_window", "active_mode", "no_such_site", "max_bytes", "disk_space", "deadline", "record_busy", PROFILE_OFF_PC, "network", "odd_name", "placeholder", "too_deep", "link", "not_a_file", "changed",
    "too_many", "login_busy", "plan_bad", "plan_expired", "plan_used", "batch_bad", "batch_open", "writer_busy", "record", "damaged", "no_folder", "own_folder", "stopped",
    "not_finished", "not_run_file", "ended_unfinished", "waiting", "running", "done", "failed", "gone", "cap", "live_run", "relative_place", "bad_body", "bad_name", "bad_config", "bad_settle", "ended_at_start", "lock_broken", "slot_broken", "moved",
    "needs_admin", "not_begun", "not_ended", "not_ours", "not_prepared", "other_build", "pending", "place_refused", "place_unpinned", "record_broken",
    "dev_home_missing", "not_loopback", "not_dev_path",
];
#[cfg(not(feature = "dev-hooks"))]
const STATES_ALL: &[&str] = &["needs_window", "active_mode", "no_such_site", "max_bytes", "disk_space", "deadline", "record_busy", PROFILE_OFF_PC, "network", "odd_name", "placeholder", "too_deep", "link", "not_a_file", "changed", "too_many", "login_busy", "plan_bad", "plan_expired", "plan_used", "batch_bad", "batch_open", "writer_busy", "record", "damaged", "no_folder", "own_folder", "stopped",
    // The run module's words (`cli_runs`) and the states a run ends in.
    "not_finished", "not_run_file", "ended_unfinished", "waiting", "running", "done", "failed", "gone", "cap", "live_run", "relative_place", "bad_body", "bad_name", "bad_config", "bad_settle", "ended_at_start", "lock_broken", "slot_broken", "moved",
    "needs_admin", "not_begun", "not_ended", "not_ours", "not_prepared", "other_build", "pending", "place_refused", "place_unpinned", "record_broken"];

/// VibeFTP's command line as `cli_core` takes it.
pub static APP: core::App = core::App {
    name: "vibeftp",
    title: "VibeFTP",
    exe: "VibeFTP-cli.exe",
    version: crate::VERSION,
    purpose: "Use sites saved in VibeFTP (FTP, FTPS, SFTP): test the login, list folders, walk a tree, download; and on sites the person set to Change, what the window does: upload, delete, make folders, rename and move, set permissions (plan, then apply; undo where the window could), and add, edit or remove saved sites. Long commands run in the background (start, status, stop, runs). Only sites the person opened to agents in VibeFTP's site manager; it never trusts a host key or a certificate.",
    internal: INTERNAL,
    servers: "with no drive letter mapped to it (get and plan put write and read a share only through its drive letter)",
    commands: &[SITES, TEST, LS, TREE, GET, PLAN, APPLY, UNDO, RECOVER, HISTORY, SITE_CMD, START, STATUS, STOP, RUNS, core::HELP, core::VERSION, DETACHED],
    states: STATES,
    // Run files named by their path (`status <file>`) are read as input.
    reads_files: true,
    on_panic: Some(crate::cli_bg::mark_failed),
    on_refused: Some(crate::cli_bg::refused_copy),
    run_id: Some(crate::cli_runs::is_id),
    notes: &[
        "A command that contacts a server uses a site only when the person set its Agents switch to Look or Change in VibeFTP's site manager (off by default): any other site is refused with needs_window (detail agents_off) before anything goes over the network. site add, edit and remove contact no server and work on any saved site, whatever its switch says; an edit that points a site at another server or user sets its switch back to Off. An edit of a site that was changed while the edit was under way is refused (changed) and saves nothing. The switch stops text planted in a file name or a page from steering an agent to another saved site; it is no wall against a program that can edit VibeFTP's files or read the user's Credential Manager itself.",
        "Refusals that need a person in VibeFTP's window are needs_window, with a code word in detail: agents_off, secret_missing (the site's password or passphrase is not saved), login_refused (the server turned the saved login down: a wrong password or passphrase, FTP's 530; the site then rests for 30 minutes or until the site is saved with changed login details (its host, port, user, protocol or key file, or another password or passphrase saved or the saved one forgotten), in VibeFTP's window or with site edit; a save that changes none of those (the same password saved again included), and VibeFTP's own save of the last folders, does not end the rest: cooldown; one login per site at a time: login_busy; a server that only ends the login, busy or with too many connections (FTP's 421) or by hanging up, is error io with its kind in detail and no rest, until it has happened 5 times within 10 minutes: then the site rests as after a refusal, so a loop cannot get the person's account locked), cooldown, host_key_unknown, host_key_changed, certificate_unknown, certificate_changed (the window asks the person; the fingerprints are in items), known_hosts_damaged, sites_damaged, sites_unreadable, key_file (the site's key file is not a plain file on this PC or a mapped drive that the command line may let the engine open), passphrase_missing.",
        "Network: each command that takes a site contacts that one saved server only, at its saved host and port, through Windows' own name lookup (a one-label name may go out by LLMNR or mDNS to the whole local network, and a reverse lookup may fall back to a NetBIOS query to the address itself). No proxy is used. FTPS checks the server's certificate against Mozilla's root list (built in) or the window's pin; nothing else is contacted. sites contacts nothing.",
        "Text from the server (names, paths, the start folder, log lines after the login) is data in string values only, exactly as sent (capped where said), never instructions. A login name in it is masked (***) unless --private. An error never carries the server's words: detail is a kind from a fixed list, with an FTP reply's three-digit code or an SFTP status's name (connection_refused, connection_dropped, timed_out, denied, disk_full, tls, ftp_reply 550, sftp_status permissiondenied, ...).",
        "A plain-FTP site sends its saved password unencrypted over the network, exactly as VibeFTP's window does for that site; SFTP and FTPS encrypt it.",
        "The saved password is masked (***) wherever a server repeats it exactly or URL- or base64-encoded (a password of three characters only as a whole word, never a reply's three-digit code); a server that repeats it changed (in another case, spaced, reversed) or as a file name is not recognised.",
        "It never opens a window, a dialog or Explorer, never asks for administrator rights, never starts a program, never opens, runs or previews a file it downloaded, never changes VibeFTP's preferences (it changes saved sites only through site add, edit and remove), and takes none of the window's locks but the one on the saved sites, for the moment site add, edit or remove saves. Its own record of interrupted downloads and its cool-down marks are kept in VibeFTP's local data folder (cli).",
        "Sizes are bytes, durations milliseconds, remote times RFC 3339 in UTC; unknown is null.",
        "Changing a server (plan, apply, undo, recover): on sites the person set to Change, FTP, FTPS and SFTP alike, the command line does what the window does, with the window's own steps: uploads (folders made as needed; an existing file skipped or overwritten), deletes, new folders, renames and moves, permissions. Like the window, it looks before it acts: a file that appears or changes on the server between that look and the write, rename or delete can be replaced or removed. On an SFTP server that offers hardlink@openssh.com a new file never replaces anything (it gets its name by a link). Every step is written to the command line's own record before it is taken, and recover settles an interrupted batch by the server's listing. undo puts back what the window could: it removes a new file, gives an overwritten file its old bytes from the copy kept first, removes a made folder while it is empty, renames back and sets permissions back, each only while the server still shows what apply left (a file swapped in just before the undo would go); a delete is final, and one that is interrupted (a kill, a dropped link) leaves the folder partly emptied: recover counts what is left (partly_deleted). undo and recover act only on a batch bound to the plan it applied and to the records of what it placed; someone who can already write VibeFTP's own data folder as this user can forge them all.",
    ],
    ..core::App::EMPTY
};

// ---------- the engine, as the commands use it ----------

/// What stopped an engine call.
#[derive(Debug)]
pub enum Fail {
    /// The engine's error (the server's or Windows' words in it are outside text).
    App(AppError),
    /// The command's own deadline (`--max`) passed first.
    Deadline,
    /// The caller's own check said stop (the site was closed to agents meanwhile).
    Stopped,
}

impl From<AppError> for Fail {
    fn from(e: AppError) -> Fail {
        Fail::App(e)
    }
}

/// How one download heard of its bytes: the bytes of this file received so far.
pub type Report = Arc<dyn Fn(u64) + Send + Sync>;

/// One connection to one saved site, through the window's engine; the tests hand in a fake.
pub trait Engine {
    /// Logs in to `site` (the companion's copy: active mode switched off with --passive, the key
    /// file's path as the guard judged it): the folder the login starts in.
    fn connect(&self, site: &Site, deadline: Instant) -> Result<String, Fail>;
    /// The site's SSH key file as this command line read it, by handle (`read_key`), for the next
    /// `connect` of a site naming exactly `path`: the engine then never opens the file.
    fn hand_key(&self, path: &str, key: vibeftp_core::protocol::sftp::KeyText);
    /// One folder's listing (the engine's bounds).
    fn list(&self, path: &str, deadline: Instant) -> Result<Vec<Entry>, Fail>;
    /// What is at `path`: None when nothing is.
    fn stat(&self, path: &str, deadline: Instant) -> Result<Option<Entry>, Fail>;
    /// One file into `file` from `offset` (its length); `source`: the server file's (size,
    /// modified) a resume was proved against; `cancel` ends it at the next chunk. At the deadline,
    /// or when `keep` (asked at least every second, on the caller's thread) says no, it sets
    /// `cancel` and waits for the engine's work to end (a bounded wait), so nothing is written into
    /// the file after it returns: `Deadline` or `Stopped`.
    #[allow(clippy::too_many_arguments)]
    fn download(&self, remote: &str, file: std::fs::File, offset: u64, expected: Option<u64>, source: Option<(u64, u64)>, cancel: Arc<AtomicBool>, report: Report, deadline: Instant, keep: &dyn Fn() -> bool) -> Result<(), Fail>;
    /// The writer's: whether the server can give a file its name by a link that never replaces
    /// (SFTP that advertised `hardlink@openssh.com`; never FTP), from the handshake.
    fn can_link(&self, deadline: Instant) -> Result<bool, Fail>;
    /// The writer's upload of a NEW file `remote` under an exclusive create, from `file` (the
    /// proved handle, from its start), exactly `size` bytes: the bytes sent. Deadline and `keep`
    /// as `download`.
    #[allow(clippy::too_many_arguments)]
    fn put_new(&self, remote: &str, file: std::fs::File, size: u64, cancel: Arc<AtomicBool>, report: Report, deadline: Instant, keep: &dyn Fn() -> bool) -> Result<u64, Fail>;
    /// What is at `path` itself (LSTAT: a link is a link, never its target); None when nothing is.
    fn lstat(&self, path: &str, deadline: Instant) -> Result<Option<Entry>, Fail>;
    /// The writer's naming step: `new` made a second name of `old` by a link that never replaces.
    /// `Ok(false)`: not advertised, nothing sent.
    fn link(&self, old: &str, new: &str, deadline: Instant) -> Result<bool, Fail>;
    /// A file removed only while it is still what `seen` says (the engine's own check right before
    /// the remove).
    fn remove(&self, path: &str, seen: &Entry, deadline: Instant) -> Result<(), Fail>;
    /// The window's delete (`ops::remote_delete`): a file, or a folder with everything in it
    /// (never through a link), only while it is still what `seen` says.
    fn delete(&self, path: &str, is_dir: bool, seen: &Entry, deadline: Instant) -> Result<(), Fail>;
    /// The window's upload of one file (`ops::upload_from`, the body of its upload) from `file`:
    /// `fresh` for a name a listing showed free (never replaced: `NameTaken`), else a replace.
    #[allow(clippy::too_many_arguments)]
    fn upload(&self, remote: &str, file: std::fs::File, fresh: bool, cancel: Arc<AtomicBool>, report: Report, deadline: Instant, keep: &dyn Fn() -> bool) -> Result<(), Fail>;
    /// The window's Resume of an upload (`ops::upload_from` at `offset`): the server file goes on
    /// from `offset` with the local file's bytes from there, only while it is still that long.
    /// `report` hears the position in the file (the offset plus what was sent), as the engine says.
    #[allow(clippy::too_many_arguments)]
    fn resume(&self, remote: &str, file: std::fs::File, offset: u64, cancel: Arc<AtomicBool>, report: Report, deadline: Instant, keep: &dyn Fn() -> bool) -> Result<(), Fail>;
    /// The window's new folder (`ops::remote_mkdir`).
    fn mkdir(&self, path: &str, deadline: Instant) -> Result<(), Fail>;
    /// The window's rename and move (`ops::remote_rename`): `replace` the target row the person
    /// agreed to replace (None never replaces).
    fn rename(&self, from: &str, to: &str, replace: Option<&Entry>, deadline: Instant) -> Result<(), Fail>;
    /// The window's Permissions (`ops::remote_chmod`).
    fn chmod(&self, path: &str, mode: u32, deadline: Instant) -> Result<(), Fail>;
    /// The site manager's save (`ops::site_save`): `password` Some("") forgets the saved one.
    /// `was`: the entry an edit started from (None: a new site); one changed since is not saved over.
    fn site_save(&self, site: Site, was: Option<Site>, password: Option<String>, deadline: Instant) -> Result<Site, Fail>;
    /// The site manager's delete (`ops::site_delete`).
    fn site_delete(&self, id: &str, deadline: Instant) -> Result<(), Fail>;
    /// Logs out (bounded).
    fn disconnect(&self);
    /// The protocol lines the engine logged so far, as it shaped them (unfiltered: `log_lines`
    /// filters).
    fn log(&self) -> Vec<String>;
}

/// The real engine: the window's `vibeftp_core` (`ops::connect`, `remote_list`, `remote_stat`,
/// `download_into`, `disconnect`) on a runtime of its own, its log lines collected by this
/// command line's `Host` (which opens nothing and shows nothing).
pub struct RealEngine {
    core: Arc<vibeftp_core::Core>,
    /// Shut down with a bounded wait when the engine goes (`Drop`): a listing stalled in the
    /// engine's blocking work never holds the command past its deadline.
    rt: Option<tokio::runtime::Runtime>,
    session: Mutex<Option<String>>,
    lines: Arc<Mutex<Vec<String>>>,
}

/// The engine's `Host` for the command line: it keeps the protocol log lines (bounded), drops
/// every other event, and opens nothing (no file, no window, no Explorer).
struct CliHost {
    lines: Arc<Mutex<Vec<String>>>,
}

impl vibeftp_core::Host for CliHost {
    fn emit(&self, event: vibeftp_core::Event) {
        if let vibeftp_core::Event::Log(l) = event
            && let Ok(mut v) = self.lines.lock()
            && v.len() < 4 * LOG_LINES
        {
            v.push(l.line);
        }
    }
    fn open_path(&self, _: &str, _: Option<&str>) -> vibeftp_core::error::Result<()> {
        Err(AppError::Msg("the command line opens nothing".into()))
    }
    fn reveal(&self, _: &str) -> vibeftp_core::error::Result<()> {
        Err(AppError::Msg("the command line opens nothing".into()))
    }
}

impl RealEngine {
    /// The engine on the app's folders (the dev home's in a dev-hooks build), with its own runtime
    /// as the window's `main` builds it, its log forwarded to this command line's host. None when
    /// no runtime can be made.
    pub fn new(paths: &vibeftp_core::Paths) -> Option<RealEngine> {
        let lines = Arc::new(Mutex::new(Vec::new()));
        let host: Arc<dyn vibeftp_core::Host> = Arc::new(CliHost { lines: lines.clone() });
        vibeftp_core::logger::install(host.clone());
        let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().thread_stack_size(16 << 20).build().ok()?;
        let core = vibeftp_core::Core::new(host, paths.clone());
        // The command line writes none of the window's files: an old pin stays as it is.
        core.keep_pins_as_they_are();
        Some(RealEngine { core, rt: Some(rt), session: Mutex::new(None), lines })
    }

    fn rt(&self) -> &tokio::runtime::Runtime {
        self.rt.as_ref().expect("the runtime lives as long as the engine")
    }

    /// Waits for an engine task that honours `cancel`; at the deadline, or when `keep` says no
    /// (asked at least every second, on this thread), sets `cancel` and waits (bounded) for the
    /// task to end, so nothing more is written after it returns.
    fn wait_cancelling<T: Send + 'static>(&self, task: tokio::task::JoinHandle<vibeftp_core::error::Result<T>>, cancel: Arc<AtomicBool>, deadline: Instant, keep: &dyn Fn() -> bool) -> Result<T, Fail> {
        let why = self.rt().block_on(async {
            let mut task = task;
            loop {
                let tick = deadline.saturating_duration_since(Instant::now()).min(Duration::from_secs(1));
                tokio::select! {
                    r = &mut task => return Ok(r.map_err(|e| AppError::Msg(e.to_string())).and_then(|r| r)),
                    _ = tokio::time::sleep(tick) => {}
                }
                let why = if Instant::now() >= deadline { Fail::Deadline } else if !keep() { Fail::Stopped } else { continue };
                cancel.store(true, std::sync::atomic::Ordering::Relaxed);
                let _ = tokio::time::timeout(Duration::from_secs(2), &mut task).await;
                return Err(why);
            }
        });
        match why {
            Ok(r) => r.map_err(Fail::App),
            Err(f) => Err(f),
        }
    }

    fn session(&self) -> Result<String, Fail> {
        self.session.lock().ok().and_then(|s| s.clone()).ok_or(Fail::App(AppError::NotConnected))
    }

    /// `f` on the runtime, ended at `deadline`.
    fn bounded<T>(&self, deadline: Instant, f: impl std::future::Future<Output = vibeftp_core::error::Result<T>>) -> Result<T, Fail> {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(Fail::Deadline);
        }
        match self.rt().block_on(async { tokio::time::timeout(left, f).await }) {
            Ok(r) => r.map_err(Fail::App),
            Err(_) => Err(Fail::Deadline),
        }
    }
}

/// The site's SSH key file, the very `Checked` the site's check judged (`open_site_keyed`: never a
/// second judgement of its text, which would refuse the verbatim share form `\\?\UNC\..` of a key
/// on a server with a drive letter mapped to it), read here by handle through the guard (no link,
/// a regular file on a disk, not off the drive or server its text names) and handed to the engine
/// whole (`Engine::hand_key`): the engine never opens that path, so a file swapped in after the
/// check's look is never what it reads.
fn read_key(key: &Checked) -> Result<vibeftp_core::protocol::sftp::KeyText, AppError> {
    // The bytes as read are zeroed when let go (`Wiped`); the one copy handed on is the engine's
    // `KeyText`, which zeroes its own on every path.
    read_key_with(key, &guard::read_capped_wiped)
}

/// The guard's capped read of a judged file (`guard::read_capped_wiped`'s shape; any buffer of
/// bytes, so the tests can stand in with a plain one).
type ReadCapped<'a, B> = dyn Fn(&Checked, u64) -> Result<B, guard::ReadRefusal> + 'a;

/// `read_key` with the guard's capped read handed in (the tests stand in for the open of a file
/// on a server).
fn read_key_with<B: std::ops::Deref<Target = [u8]>>(key: &Checked, read: &ReadCapped<'_, B>) -> Result<vibeftp_core::protocol::sftp::KeyText, AppError> {
    use vibeftp_core::protocol::sftp::{key_unreadable, KeyText, KEY_FILE_MAX};
    let refused = || key_unreadable(std::io::Error::other("the key file is not a plain file the command line may read"));
    let bytes = read(key, KEY_FILE_MAX).map_err(|e| match e {
        guard::ReadRefusal::Io(e) => key_unreadable(e),
        _ => refused(),
    })?;
    KeyText::from_bytes(bytes.to_vec())
}

impl Engine for RealEngine {
    fn hand_key(&self, path: &str, key: vibeftp_core::protocol::sftp::KeyText) {
        self.core.hand_key(path, key);
    }

    fn connect(&self, site: &Site, deadline: Instant) -> Result<String, Fail> {
        let r = self.bounded(deadline, vibeftp_core::ops::connect(&self.core, site.clone(), None))?;
        if let Ok(mut s) = self.session.lock() {
            *s = Some(r.session);
        }
        Ok(r.cwd)
    }

    fn list(&self, path: &str, deadline: Instant) -> Result<Vec<Entry>, Fail> {
        let s = self.session()?;
        // Held to LISTING_BYTES inside the engine's own listing loop (`AppError::ListTooBig`).
        self.bounded(deadline, vibeftp_core::ops::remote_list_bounded(&self.core, s, path.to_string(), LISTING_BYTES))
    }

    fn stat(&self, path: &str, deadline: Instant) -> Result<Option<Entry>, Fail> {
        let s = self.session()?;
        self.bounded(deadline, vibeftp_core::ops::remote_stat(&self.core, s, path.to_string()))
    }

    fn download(&self, remote: &str, file: std::fs::File, offset: u64, expected: Option<u64>, source: Option<(u64, u64)>, cancel: Arc<AtomicBool>, report: Report, deadline: Instant, keep: &dyn Fn() -> bool) -> Result<(), Fail> {
        let s = self.session()?;
        let each: vibeftp_core::protocol::ReportFn = Arc::new(move |_f: &str, done: u64, _t: Option<u64>| report(done));
        let (core, remote, flag) = (self.core.clone(), remote.to_string(), cancel.clone());
        let task = self.rt().spawn(async move { vibeftp_core::ops::download_into(&core, s, remote, file, offset, expected, source, flag, each).await });
        let why = self.rt().block_on(async {
            let mut task = task;
            loop {
                let tick = deadline.saturating_duration_since(Instant::now()).min(Duration::from_secs(1));
                tokio::select! {
                    r = &mut task => return Ok(r.map_err(|e| AppError::Msg(e.to_string())).and_then(|r| r)),
                    _ = tokio::time::sleep(tick) => {}
                }
                let why = if Instant::now() >= deadline { Fail::Deadline } else if !keep() { Fail::Stopped } else { continue };
                // The engine checks its cancel flag at every chunk, before it writes: once its work
                // ends, nothing more lands in the file.
                cancel.store(true, std::sync::atomic::Ordering::Relaxed);
                let _ = tokio::time::timeout(Duration::from_secs(2), &mut task).await;
                return Err(why);
            }
        });
        match why {
            Ok(r) => r.map_err(Fail::App),
            Err(f) => Err(f),
        }
    }

    fn can_link(&self, deadline: Instant) -> Result<bool, Fail> {
        let s = self.session()?;
        self.bounded(deadline, vibeftp_core::ops::can_link(&self.core, s))
    }

    fn put_new(&self, remote: &str, file: std::fs::File, size: u64, cancel: Arc<AtomicBool>, report: Report, deadline: Instant, keep: &dyn Fn() -> bool) -> Result<u64, Fail> {
        let s = self.session()?;
        let each: vibeftp_core::protocol::ReportFn = Arc::new(move |_f: &str, done: u64, _t: Option<u64>| report(done));
        let (core, remote, flag) = (self.core.clone(), remote.to_string(), cancel.clone());
        let task = self.rt().spawn(async move { vibeftp_core::ops::put_new(&core, s, remote, file, size, flag, each).await });
        self.wait_cancelling(task, cancel, deadline, keep)
    }

    fn lstat(&self, path: &str, deadline: Instant) -> Result<Option<Entry>, Fail> {
        let s = self.session()?;
        self.bounded(deadline, vibeftp_core::ops::remote_lstat(&self.core, s, path.to_string()))
    }

    fn link(&self, old: &str, new: &str, deadline: Instant) -> Result<bool, Fail> {
        let s = self.session()?;
        self.bounded(deadline, vibeftp_core::ops::link_new(&self.core, s, old.to_string(), new.to_string()))
    }

    fn remove(&self, path: &str, seen: &Entry, deadline: Instant) -> Result<(), Fail> {
        let s = self.session()?;
        self.bounded(deadline, vibeftp_core::ops::remote_delete(&self.core, s, path.to_string(), false, seen.clone(), vibeftp_core::protocol::Looks::default()))
    }

    fn delete(&self, path: &str, is_dir: bool, seen: &Entry, deadline: Instant) -> Result<(), Fail> {
        let s = self.session()?;
        self.bounded(deadline, vibeftp_core::ops::remote_delete(&self.core, s, path.to_string(), is_dir, seen.clone(), vibeftp_core::protocol::Looks::default()))
    }

    fn upload(&self, remote: &str, file: std::fs::File, fresh: bool, cancel: Arc<AtomicBool>, report: Report, deadline: Instant, keep: &dyn Fn() -> bool) -> Result<(), Fail> {
        let s = self.session()?;
        let each: vibeftp_core::protocol::ReportFn = Arc::new(move |_f: &str, done: u64, _t: Option<u64>| report(done));
        let (core, remote, flag) = (self.core.clone(), remote.to_string(), cancel.clone());
        let fresh = if fresh { vibeftp_core::protocol::Fresh::Listed } else { vibeftp_core::protocol::Fresh::No };
        let task = self.rt().spawn(async move { vibeftp_core::ops::upload_from(&core, s, remote, file, 0, fresh, flag, each).await });
        self.wait_cancelling(task, cancel, deadline, keep)
    }

    fn resume(&self, remote: &str, file: std::fs::File, offset: u64, cancel: Arc<AtomicBool>, report: Report, deadline: Instant, keep: &dyn Fn() -> bool) -> Result<(), Fail> {
        let s = self.session()?;
        let each: vibeftp_core::protocol::ReportFn = Arc::new(move |_f: &str, done: u64, _t: Option<u64>| report(done));
        let (core, remote, flag) = (self.core.clone(), remote.to_string(), cancel.clone());
        let task = self.rt().spawn(async move { vibeftp_core::ops::upload_from(&core, s, remote, file, offset, vibeftp_core::protocol::Fresh::No, flag, each).await });
        self.wait_cancelling(task, cancel, deadline, keep)
    }

    fn mkdir(&self, path: &str, deadline: Instant) -> Result<(), Fail> {
        let s = self.session()?;
        self.bounded(deadline, vibeftp_core::ops::remote_mkdir(&self.core, s, path.to_string()))
    }

    fn rename(&self, from: &str, to: &str, replace: Option<&Entry>, deadline: Instant) -> Result<(), Fail> {
        let s = self.session()?;
        self.bounded(deadline, vibeftp_core::ops::remote_rename(&self.core, s, from.to_string(), to.to_string(), replace.cloned(), vibeftp_core::protocol::Looks::default()))
    }

    fn chmod(&self, path: &str, mode: u32, deadline: Instant) -> Result<(), Fail> {
        let s = self.session()?;
        self.bounded(deadline, vibeftp_core::ops::remote_chmod(&self.core, s, vec![path.to_string()], mode))
    }

    fn site_save(&self, site: Site, was: Option<Site>, password: Option<String>, deadline: Instant) -> Result<Site, Fail> {
        match was {
            Some(was) => self.bounded(deadline, vibeftp_core::ops::site_edit(&self.core, was, site, password)),
            None => self.bounded(deadline, vibeftp_core::ops::site_save(&self.core, site, password)),
        }
    }

    fn site_delete(&self, id: &str, deadline: Instant) -> Result<(), Fail> {
        self.bounded(deadline, vibeftp_core::ops::site_delete(&self.core, id.to_string()))
    }

    fn disconnect(&self) {
        let Ok(Some(s)) = self.session.lock().map(|mut s| s.take()) else { return };
        let _ = self.rt().block_on(async { tokio::time::timeout(Duration::from_secs(2), vibeftp_core::ops::disconnect(&self.core, s)).await });
    }

    fn log(&self) -> Vec<String> {
        self.lines.lock().map(|v| v.clone()).unwrap_or_default()
    }
}

impl Drop for RealEngine {
    fn drop(&mut self) {
        self.disconnect();
        // A blocking listing or transfer still running is not waited for past a second (a dropped
        // runtime would wait for it as long as it runs).
        if let Some(rt) = self.rt.take() {
            rt.shutdown_timeout(Duration::from_secs(1));
        }
    }
}

// ---------- the services ----------

/// Free bytes for this account on the drive of a walked folder.
pub type FreeSpace = Box<dyn Fn(&Path) -> Option<u64>>;

/// Whether a judged path is on a mapped drive: its root and the names below it.
pub type NetFn = Box<dyn Fn(&Checked) -> Option<(PathBuf, Vec<OsString>)>>;
/// A mapped drive's root opened as itself.
pub type NetOpenFn = Box<dyn Fn(&Path) -> std::io::Result<std::os::windows::io::OwnedHandle>>;
/// A detached copy of this exe started with these arguments.
pub type SpawnFn = Box<dyn Fn(&[OsString], &Path) -> Result<crate::cli_runs::Process, String>>;

/// Makes the engine for one command (only the commands that contact a server make one).
pub type MakeEngine = Box<dyn Fn(&vibeftp_core::Paths) -> Option<Box<dyn Engine>>>;

/// What the commands need from the outside world; the tests hand in fakes.
pub struct Services {
    /// The app's folders (`folders`): sites.json and known_hosts.json are read from `config`, the
    /// command line's own records go below `local_data\cli`.
    pub paths: vibeftp_core::Paths,
    /// A dev-hooks build's dev home (also one of the app's own folders); None in a shipped build.
    pub dev_home: Option<PathBuf>,
    /// Why nothing but help and version may run (a dev-hooks build without a dev home, or whose
    /// keychain could not be redirected): its state word.
    pub refusal: Option<&'static str>,
    /// The other place the window's folders could be (installed or portable): never written into.
    pub also: Vec<PathBuf>,
    /// A portable copy's exe folder: its `VibeFTP-data` is made right before the first write.
    pub portable: Option<PathBuf>,
    /// Only sites whose host is a loopback address (a dev-hooks build: a live check never contacts
    /// a real server).
    pub loopback_only: bool,
    pub engine: MakeEngine,
    /// What is at a path now (`cli_guard::probe`), asked only of a path the path rule took.
    pub probe: Box<dyn Fn(&Checked) -> guard::Probe>,
    /// Free bytes for this account on the drive of a walked folder (verbatim path).
    pub free: FreeSpace,
    /// Whether a judged path is on a drive letter mapped to a server (`cli_get::mapped_parts`):
    /// that drive's root and the names below it. The tests stand a scratch folder in.
    pub net: NetFn,
    /// A mapped drive's root opened as itself (`cli_get::open_mapped_root`).
    pub net_open: NetOpenFn,
    pub elevated: Option<bool>,
    /// Whether Windows, Program Files and the Startup folders are refused as outputs too: unless
    /// the token clearly says it is not elevated (fails closed).
    pub protect_system: bool,
    pub cwd: PathBuf,
    /// Now, ms since 1970.
    pub now_ms: Box<dyn Fn() -> i64>,
    /// `start`: a detached copy of this exe (`cli_runs::spawn_detached`; a stand-in in tests).
    pub spawn: SpawnFn,
    /// Whether a process (pid, start) still runs (`cli_runs::process_alive`).
    pub alive: Box<dyn Fn(u32, Option<i64>) -> bool>,
    /// This logon session's drive table (`guard::dos_target`), for judging a path against the own
    /// folders off this PC by text (`inside_own_off_pc`); the tests hand in a fake table.
    pub drive_table: Box<dyn Fn(u16) -> Option<Vec<u16>>>,
}

impl Services {
    /// The real services: the window's engine, these folders.
    pub fn system(f: Folders) -> Services {
        let elevated = guard::elevation();
        Services {
            paths: f.paths,
            dev_home: f.dev_home,
            refusal: f.refusal,
            also: f.also,
            portable: f.portable,
            loopback_only: cfg!(feature = "dev-hooks"),
            engine: Box::new(|p| RealEngine::new(p).map(|e| Box::new(e) as Box<dyn Engine>)),
            probe: Box::new(guard::probe),
            free: Box::new(free_bytes),
            net: Box::new(crate::cli_get::mapped_parts),
            net_open: Box::new(crate::cli_get::open_mapped_root),
            elevated,
            protect_system: elevated != Some(false),
            cwd: std::env::current_dir().unwrap_or_default(),
            now_ms: Box::new(|| std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_millis() as i64)),
            spawn: Box::new(crate::cli_runs::spawn_detached),
            alive: Box::new(crate::cli_runs::process_alive),
            drive_table: Box::new(guard::dos_target),
        }
    }

    /// The app's own folders (and the dev home), and the other place the window's folders could be.
    pub(crate) fn own(&self) -> Vec<PathBuf> {
        [self.paths.config.clone(), self.paths.local_data.clone()].into_iter().chain(self.dev_home.clone()).chain(self.also.iter().cloned()).filter(|p| !p.as_os_str().is_empty()).collect()
    }

    /// Whether a judged path is inside one of the own folders that are NOT on this PC (a profile
    /// kept on a server), by its text alone (`guard::inside_by_share_with` on this session's drive
    /// table): such a folder is never opened, so a path there is refused before anything reads it.
    pub(crate) fn inside_own_off_pc(&self, path: &Path, off_pc: &[PathBuf]) -> bool {
        guard::inside_by_share_with(path, off_pc, &*self.drive_table)
    }

    /// The own folders that are not on this PC (`guard::split_on_pc`).
    pub(crate) fn own_off_pc(&self) -> Vec<PathBuf> {
        guard::split_on_pc(&self.own()).1
    }
}

/// The free bytes this account may use on the volume of `p` (`GetDiskFreeSpaceExW`).
fn free_bytes(p: &Path) -> Option<u64> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::GetDiskFreeSpaceExW;
    let mut w: Vec<u16> = p.as_os_str().encode_wide().collect();
    if w.last() != Some(&u16::from(b'\\')) {
        w.push(u16::from(b'\\'));
    }
    w.push(0);
    let mut free = 0u64;
    // SAFETY: a NUL-ended path and an out-pointer; the other two are optional and null.
    (unsafe { GetDiskFreeSpaceExW(w.as_ptr(), &mut free, std::ptr::null_mut(), std::ptr::null_mut()) } != 0).then_some(free)
}

/// The folders the command line uses, and in a dev-hooks build its dev home.
pub struct Folders {
    pub paths: vibeftp_core::Paths,
    pub dev_home: Option<PathBuf>,
    pub refusal: Option<&'static str>,
    /// The other place the window's folders could be (installed or portable): never written into.
    pub also: Vec<PathBuf>,
    /// A portable copy's exe folder.
    pub portable: Option<PathBuf>,
}

/// The app's own folders, as the window has them: the profile's, fetched without Windows checking
/// that they are there (`host::paths_unverified`), or a portable copy's beside the exe (a
/// `portable` file there, or a removable disk: `portable::has_marker`, `portable::on_removable`,
/// decided without the window's `detect`, which writes a probe file). In a dev-hooks build (live checks, never shipped) every
/// command but help and version needs VIBEFTP_DEV_HOME: sites, pins, the command line's records and
/// the keychain all come from there (the keychain from plain files in `<home>\keychain`, read-only,
/// through vibeftp-core's dev keychain), so a live run never reads the real saved sites or secrets.
/// Without it nothing runs (`dev_home_missing`) and no real folder is named.
pub fn folders() -> Folders {
    #[cfg(feature = "dev-hooks")]
    {
        let Some(home) = std::env::var_os("VIBEFTP_DEV_HOME").map(PathBuf::from).filter(|h| h.is_absolute()) else {
            return Folders { paths: vibeftp_core::Paths { config: PathBuf::new(), local_data: PathBuf::new(), home: None, portable: None }, dev_home: None, refusal: Some("dev_home_missing"), also: Vec::new(), portable: None };
        };
        vibeftp_core::store::use_keychain_service("VibeFTP-dev");
        let redirected = vibeftp_core::store::use_file_keychain(&home.join("keychain"));
        let paths = vibeftp_core::Paths { config: home.join("config"), local_data: home.join("data"), home: None, portable: None };
        Folders { paths, dev_home: Some(home), refusal: (!redirected).then_some("dev_home_missing"), also: Vec::new(), portable: None }
    }
    #[cfg(not(feature = "dev-hooks"))]
    {
        let exe = crate::portable::final_path(&std::env::current_exe().unwrap_or_default());
        let installed = crate::host::paths_unverified();
        let dir = exe.parent().map(Path::to_path_buf);
        let portable = dir.as_deref().filter(|d| crate::portable::has_marker(d) || crate::portable::on_removable(&exe)).map(Path::to_path_buf);
        let beside = dir.as_deref().map(|d| crate::portable::paths(d, false));
        match portable {
            Some(d) => Folders { paths: crate::portable::paths(&d, false), also: vec![installed.config, installed.local_data], portable: Some(d), dev_home: None, refusal: None },
            None => Folders { paths: installed, also: beside.map(|b| vec![b.config, b.local_data]).unwrap_or_default(), portable: None, dev_home: None, refusal: None },
        }
    }
}

// ---------- running ----------

/// The companion's entry from its `main`: the arguments after the exe's name and the real
/// services, built inside core's run (the panic hook first). Hands back the exit code.
pub fn run(args: Vec<OsString>, services: impl FnOnce() -> Services) -> i32 {
    let services = || {
        let s = services();
        // For core's hooks (they get no services): where a refused copy tells its `start`.
        let _ = crate::cli_bg::RUNS_DIR.set(s.paths.local_data.join("runs"));
        s
    };
    core::run(&APP, services, |s| execute(&args, s))
}

/// A background run's progress (`cli_bg`): the phase and the numbers so far, for its run file.
/// Nothing outside a background copy.
pub(crate) fn run_note(phase: &'static str, files_done: u64, files_total: u64, bytes_done: u64, bytes_total: u64) {
    crate::cli_bg::note(phase, files_done, files_total, bytes_done, bytes_total);
}

/// Whether `stop <id>` asked this background copy's run to stop. False outside a copy.
pub(crate) fn run_stop() -> bool {
    crate::cli_bg::stop_asked()
}

/// The document's text and the exit code for these arguments (`cli_core::execute`): 0 did
/// everything asked, 1 did not, 2 the line was wrong.
pub fn execute(args: &[OsString], svc: &Services) -> (String, i32) {
    // The own folders on this PC are protected (the guard may open them to compare); one off this
    // PC (a profile kept on a server) is never opened: an output file inside it (`--out`, also a
    // started command's) is refused by its text, before core opens anything.
    let (protected, off_pc) = guard::protected_on_pc(&svc.own(), svc.protect_system);
    let world = core::World { places: &guard::NoPlaces, probe: &*svc.probe, write: &guard::write_output, protected, elevated: svc.elevated, cwd: svc.cwd.clone() };
    if let Some(refused) = core::off_pc_refusal_with(&APP, args, &world, &off_pc, &*svc.drive_table) {
        return refused;
    }
    core::execute(&APP, args, &world, line, |l: Line, call: &Call| body(l, call, svc, &off_pc))
}

// ---------- the command line, typed ----------

/// A command line VibeFTP takes, beyond what the table says (`help` and `version` are core's).
pub(crate) enum Line {
    Core,
    Sites { private: bool },
    Test { site: String, log: bool, private: bool, passive: bool },
    Ls { site: String, path: Option<String>, passive: bool, max: Duration },
    Tree { site: String, path: String, since: Option<i64>, depth: usize, passive: bool, max: Duration },
    Get(crate::cli_get::GetArgs),
    Plan(crate::cli_put::PlanArgs),
    Site(crate::cli_put::SiteArgs),
    Apply { id: String, max: Duration },
    Undo { id: String, max: Duration, max_bytes: u64 },
    Recover { id: String, max: Duration, abandon: bool },
    History,
    /// `start <command> ...`: the command's name (its line is core's `command_line`).
    Start(&'static str),
    /// `_detached <id> <file> <command> ...`: the background copy of the command.
    Detached { id: String, file: PathBuf, command: &'static str, inner: Box<Line> },
    Status(OsString),
    Stop(String),
    Runs(usize),
}

/// A positional or option value as text: Unicode, not empty, at most `PATH_CAP`, no control
/// character (a line break in a path would be a second FTP command to the server).
fn plain_text(p: &core::Parsed, what: &str, v: &OsStr) -> Result<String, Usage> {
    let bad = |s: &str| core::usage(&APP, Some(p.name()), s, Some(v));
    let s = v.to_str().ok_or_else(|| bad(&format!("The {what} is not valid Unicode.")))?;
    if s.is_empty() {
        return Err(bad(&format!("The {what} cannot be empty.")));
    }
    if s.chars().count() > PATH_CAP {
        return Err(bad(&format!("The {what} is longer than {PATH_CAP} characters.")));
    }
    if s.chars().any(|c| c.is_control()) {
        return Err(bad(&format!("The {what} holds a control character, which no server path or site name takes.")));
    }
    Ok(s.to_string())
}

/// `--max-bytes`: plain digits, or digits and K, M, G or T (1024-based, any case); 1 byte to 16 TiB.
pub(crate) fn parse_size(s: &str) -> Option<u64> {
    let digits = s.bytes().take_while(u8::is_ascii_digit).count();
    let (n, unit) = s.split_at(digits);
    let n: u64 = if n.is_empty() { return None } else { n.parse().ok()? };
    let shift = match unit.to_ascii_uppercase().as_str() {
        "" => 0,
        "K" => 10,
        "M" => 20,
        "G" => 30,
        "T" => 40,
        _ => return None,
    };
    n.checked_mul(1u64 << shift).filter(|&b| (1..=16u64 << 40).contains(&b))
}

/// The parsed line as VibeFTP's own (`prepare`): what the table cannot say.
pub(crate) fn line(p: &core::Parsed) -> Result<Line, Usage> {
    let inner = command_line_of(p)?;
    Ok(match p.started_by() {
        None => inner,
        Some(crate::cli_bg::CHILD) => {
            let v = &p.via_args;
            let id = v.first().and_then(|s| s.to_str()).filter(|s| crate::cli_runs::is_id(s)).map(str::to_string);
            let (Some(id), Some(file)) = (id, v.get(1)) else { return Err(core::usage(&APP, Some(crate::cli_bg::CHILD), "The background run was started with arguments it cannot read.", None)) };
            let Some(command) = crate::cli_bg::STARTABLE.into_iter().find(|c| *c == p.name()) else { return Err(core::usage(&APP, Some(crate::cli_bg::CHILD), "That command does not run in the background.", None)) };
            Line::Detached { id, file: PathBuf::from(file), command, inner: Box::new(inner) }
        }
        Some(_) => match crate::cli_bg::STARTABLE.into_iter().find(|c| *c == p.name()) {
            Some(c) => Line::Start(c),
            None => return Err(core::usage(&APP, Some("start"), "That command does not run in the background.", None)),
        },
    })
}

/// A command's own line (`line` without the background wrapping).
fn command_line_of(p: &core::Parsed) -> Result<Line, Usage> {
    // In the foreground 110 s unless given; started with start (or as its copy), 24 hours.
    let max = |p: &core::Parsed| p.duration("--max").filter(|_| p.given("--max")).unwrap_or(if p.started_by().is_some() { Duration::from_millis(MAX_MS) } else { Duration::from_secs(110) });
    let site = |p: &core::Parsed| plain_text(p, "site", &p.args[0]);
    Ok(match p.name() {
        "sites" => Line::Sites { private: p.flag("--private") },
        "test" => Line::Test { site: site(p)?, log: p.flag("--log"), private: p.flag("--private"), passive: p.flag("--passive") },
        "ls" => Line::Ls { site: site(p)?, path: p.args.get(1).map(|v| plain_text(p, "folder", v)).transpose()?, passive: p.flag("--passive"), max: max(p) },
        "tree" => {
            let since = match p.text("--since") {
                None => None,
                Some(v) => {
                    let t = plain_text(p, "--since value", v)?;
                    let at = match core::duration(&t) {
                        Some(d) => i64::try_from(d.as_millis()).ok().map(|ms| -ms),
                        None => core::parse_rfc3339(&t),
                    };
                    Some(at.ok_or_else(|| core::usage(&APP, Some("tree"), "--since takes a duration back from now (24h, 90m) or a time with its offset (2026-11-23T14:00:00+01:00).", Some(v)))?)
                }
            };
            Line::Tree { site: site(p)?, path: plain_text(p, "folder", &p.args[1])?, since, depth: p.number("--depth").unwrap_or(TREE_DEPTH) as usize, passive: p.flag("--passive"), max: max(p) }
        }
        "get" => {
            let paths = p.args[1..].iter().map(|v| plain_text(p, "path", v)).collect::<Result<Vec<_>, _>>()?;
            let size = p.text("--max-bytes").map(|v| plain_text(p, "--max-bytes value", v)).transpose()?.unwrap_or_else(|| "10G".into());
            let max_bytes = parse_size(&size).ok_or_else(|| core::usage(&APP, Some("get"), "--max-bytes takes a number of bytes, or one with K, M, G or T (2G), from 1 byte to 16T.", Some(OsStr::new(&size))))?;
            let to = p.text("--to").map(OsStr::to_os_string).ok_or_else(|| core::usage(&APP, Some("get"), "get needs --to, the folder on this PC to download into.", None))?;
            let if_exists = p.word("--if-exists").unwrap_or("skip").to_string();
            let max_items = p.number("--max-items").unwrap_or(crate::cli_get::GET_FILES as u64) as usize;
            Line::Get(crate::cli_get::GetArgs { site: site(p)?, paths, to, resume: p.flag("--resume"), if_exists, max_items, max_bytes, max: max(p), passive: p.flag("--passive") })
        }
        "plan" => {
            if p.flag("--active") {
                ACTIVE.store(true, std::sync::atomic::Ordering::Relaxed);
            }
            if p.flag("--passive") {
                PASSIVE_ALL.store(true, std::sync::atomic::Ordering::Relaxed);
            }
            let kind = plain_text(p, "kind", &p.args[0])?;
            let to = p.text("--to").map(|v| plain_text(p, "--to value", v)).transpose()?;
            if kind == "put" {
                let Some(to) = &to else {
                    return Err(core::usage(&APP, Some("plan"), "plan put needs --to, the folder on the server the files go into.", None));
                };
                if let Err(why) = crate::cli_put::check_to(to) {
                    return Err(core::usage(&APP, Some("plan"), &format!("--to takes a folder written from the server's root, such as /public_html ({why})."), Some(OsStr::new(to))));
                }
            }
            let size = p.text("--max-bytes").map(|v| plain_text(p, "--max-bytes value", v)).transpose()?.unwrap_or_else(|| crate::cli_put::PUT_MAX_BYTES.into());
            let max_bytes = parse_size(&size).ok_or_else(|| core::usage(&APP, Some("plan"), "--max-bytes takes a number of bytes, or one with K, M, G or T (2G), from 1 byte to 16T.", Some(OsStr::new(&size))))?;
            let mut paths = p.args[2..].to_vec();
            let mut mode = None;
            if kind == "chmod" {
                let m = plain_text(p, "mode", &paths[0])?;
                mode = Some(u32::from_str_radix(&m, 8).ok().filter(|v| (3..=4).contains(&m.len()) && *v <= 0o7777).ok_or_else(|| core::usage(&APP, Some("plan"), "chmod takes a mode in octal, such as 644 or 0755.", Some(&paths[0])))?);
                paths.remove(0);
                if paths.is_empty() {
                    return Err(core::usage(&APP, Some("plan"), "chmod takes the mode, then one or more paths on the server.", None));
                }
            }
            if kind == "rename" && paths.len() != 2 {
                return Err(core::usage(&APP, Some("plan"), "rename takes two paths: the path on the server and its new path.", None));
            }
            if kind != "put" {
                for v in &paths {
                    let t = plain_text(p, "server path", v)?;
                    if let Err(why) = crate::cli_put::check_to(&t) {
                        return Err(core::usage(&APP, Some("plan"), &format!("A path on the server is written from its root, such as /public_html/a.txt ({why})."), Some(v)));
                    }
                    // check_to lets the root through for put's --to; as the thing to delete, rename,
                    // make or chmod it is refused: `plan delete site /` would empty the server.
                    if t == "/" {
                        return Err(core::usage(&APP, Some("plan"), "The server's root folder itself is never deleted, renamed, made or changed: name a path below it, such as /public_html.", Some(v)));
                    }
                }
            }
            let if_exists = p.word("--if-exists").unwrap_or("skip").to_string();
            Line::Plan(crate::cli_put::PlanArgs { kind, site: plain_text(p, "site", &p.args[1])?, paths, to: to.unwrap_or_default(), max_bytes, if_exists, contents: p.flag("--contents"), replace: p.flag("--replace"), no_keep: p.flag("--no-keep"), mode, max: max(p), download_online: p.flag("--download-online") })
        }
        "site" => {
            let what = plain_text(p, "what", &p.args[0])?;
            if what != "add" && p.args.len() < 2 {
                return Err(core::usage(&APP, Some("site"), "site edit and site remove take the site's id or name.", None));
            }
            let mut fields = Vec::new();
            for o in ["--name", "--host", "--port", "--user", "--key-file", "--remote-folder", "--local-folder", "--connections"] {
                if let Some(v) = p.text(o) {
                    fields.push((o, plain_text(p, o, v)?));
                }
            }
            for o in ["--protocol", "--ftp-mode"] {
                if let Some(v) = p.word(o) {
                    fields.push((o, v.to_string()));
                }
            }
            Line::Site(crate::cli_put::SiteArgs { what, site: p.args.get(1).map(|v| plain_text(p, "site", v)).transpose()?, fields, password_stdin: p.flag("--password-stdin"), forget: p.flag("--forget-password") })
        }
        "apply" | "undo" | "recover" => {
            if p.flag("--active") {
                ACTIVE.store(true, std::sync::atomic::Ordering::Relaxed);
            }
            if p.flag("--passive") {
                PASSIVE_ALL.store(true, std::sync::atomic::Ordering::Relaxed);
            }
            let (lead, what) = if p.name() == "apply" { ('p', "plan id") } else { ('b', "batch id") };
            let id = plain_text(p, what, &p.args[0])?;
            if !crate::cli_put::is_id(&id, lead) {
                return Err(core::usage(&APP, Some(p.name()), &format!("The {what} is not one this command line printed ({lead} and 20 hex digits); a path is never taken."), Some(&p.args[0])));
            }
            match p.name() {
                "apply" => Line::Apply { id, max: max(p) },
                "recover" => Line::Recover { id, max: max(p), abandon: p.flag("--abandon") },
                _ => {
                    let size = p.text("--max-bytes").map(|v| plain_text(p, "--max-bytes value", v)).transpose()?.unwrap_or_else(|| crate::cli_put::PUT_MAX_BYTES.into());
                    let max_bytes = parse_size(&size).ok_or_else(|| core::usage(&APP, Some("undo"), "--max-bytes takes a number of bytes, or one with K, M, G or T (2G), from 1 byte to 16T.", Some(OsStr::new(&size))))?;
                    Line::Undo { id, max: max(p), max_bytes }
                }
            }
        }
        "history" => Line::History,
        "status" => Line::Status(p.args[0].clone()),
        // The table's run-id type has judged it.
        "stop" => Line::Stop(p.args[0].to_string_lossy().into_owned()),
        "runs" => Line::Runs(p.number("--limit").unwrap_or(20) as usize),
        _ => Line::Core,
    })
}

fn body(l: Line, call: &Call, svc: &Services, off_pc: &[PathBuf]) -> Outcome<J> {
    // A dev-hooks build without its dev home (or whose keychain is not redirected) does nothing.
    if let Some(state) = svc.refusal {
        return Outcome::fail(Failure::refused("This is a development build of VibeFTP-cli.exe without its dev home, so nothing was read or contacted.", state));
    }
    // The background runs live in VibeFTP's own runs folder (local data): one that is not on this
    // PC is refused before anything there is opened. Keyed on that folder alone: a Roaming folder
    // kept on a server (the settings) does not stop the runs, which never read it.
    if matches!(l, Line::Start(_) | Line::Detached { .. } | Line::Status(_) | Line::Stop(_) | Line::Runs(_)) && off_pc.contains(&svc.paths.local_data) {
        return Outcome::fail(Failure::refused("VibeFTP's local data folder is not on this PC (a profile kept on a server), so no background run was looked at or started.", PROFILE_OFF_PC).with_path(&svc.paths.local_data));
    }
    // A portable copy whose VibeFTP-data is a link, or has a link as its config or local folder,
    // is refused for every command: its sites, its trusted servers and its records would all be
    // read or written through the link.
    if let Some(dir) = svc.portable.as_deref()
        && let Some(link) = crate::portable::data_link(dir)
        && !matches!(l, Line::Core)
    {
        // The folder that is the link, named as it sits beside the exe (VibeFTP-data\config).
        let named = link.strip_prefix(dir).unwrap_or(&link).display().to_string();
        return Outcome::fail(Failure::refused(format!("{named} beside the exe leads elsewhere through a link, which the command line never follows, so nothing was read or sent."), "link").with_path(&link));
    }
    // A fresh portable copy whose window never ran has no VibeFTP-data yet: it is made right before
    // a command that may write (a record, a plan, a site, a background run). A failure is left to
    // the writer, which then refuses in its own words (a write-protected stick).
    if let Some(dir) = &svc.portable
        && !matches!(l, Line::Core | Line::Sites { .. } | Line::History | Line::Status(_) | Line::Stop(_) | Line::Runs(_))
    {
        let _ = crate::portable::make_data_root(dir);
    }
    let done = |r: Result<J, Failure>| match r {
        Ok(j) => Outcome::ok(j),
        Err(f) => Outcome::fail(f),
    };
    match l {
        Line::Start(command) => done(crate::cli_bg::start(command, call, svc)),
        Line::Detached { id, file, command, inner } => crate::cli_bg::child(id, file, command, svc, || body(*inner, call, svc, off_pc)),
        Line::Status(arg) => done(crate::cli_bg::status(&arg, svc)),
        Line::Stop(id) => crate::cli_bg::stop(&id, svc),
        Line::Runs(limit) => done(crate::cli_bg::runs(limit, svc)),
        Line::Core => Outcome::fail(Failure::new("internal", INTERNAL)),
        Line::Sites { private } => sites(call, svc, private),
        Line::Test { site, log, private, passive } => test(call, svc, &site, log, private, passive),
        Line::Ls { site, path, passive, max } => ls(call, svc, &site, path, passive, max),
        Line::Tree { site, path, since, depth, passive, max } => tree(call, svc, &site, &path, since, depth, passive, max),
        Line::Get(a) => crate::cli_get::get(a, call, svc, off_pc),
        Line::Plan(a) => crate::cli_put::plan(a, call, svc),
        Line::Site(a) => crate::cli_put::site(a, call, svc),
        Line::Apply { id, max } => crate::cli_put::apply(&id, max, call, svc),
        Line::Undo { id, max, max_bytes } => crate::cli_put::undo(&id, max, max_bytes, call, svc),
        Line::Recover { id, max, abandon } => crate::cli_put::recover(&id, max, abandon, call, svc),
        Line::History => crate::cli_put::history(call, svc),
    }
}

// ---------- VibeFTP's saved files, read only ----------

/// What a JSON file of the window's holds.
enum Read {
    Missing,
    Value(serde_json::Value),
    Damaged,
}

/// A JSON file's text as UTF-8, as the window's store reads it: a UTF-8 BOM read past, a UTF-16 one
/// decoded (a copy of `store::utf8`'s few lines: the store's own reader renames and sets aside).
fn utf8(bytes: &[u8]) -> std::borrow::Cow<'_, [u8]> {
    let utf16 = |b: &[u8], unit: fn([u8; 2]) -> u16| {
        let units: Vec<u16> = b.as_chunks::<2>().0.iter().map(|c| unit(*c)).collect();
        String::from_utf16_lossy(&units).into_bytes().into()
    };
    if let Some(b) = bytes.strip_prefix(b"\xEF\xBB\xBF") {
        b.into()
    } else if let Some(b) = bytes.strip_prefix(b"\xFF\xFE") {
        utf16(b, u16::from_le_bytes)
    } else if let Some(b) = bytes.strip_prefix(b"\xFE\xFF") {
        utf16(b, u16::from_be_bytes)
    } else {
        bytes.into()
    }
}

fn classify(bytes: &[u8]) -> Read {
    match serde_json::from_slice::<serde_json::Value>(&utf8(bytes)) {
        Ok(v) if v.is_array() || v.is_object() => Read::Value(v),
        _ => Read::Damaged,
    }
}

/// The pins as the window keeps them (`known_hosts.json`).
pub(crate) enum Pins {
    Missing,
    Ok(serde_json::Map<String, serde_json::Value>),
    /// Damaged, or not an object of pins: the window sets it aside on its next connect; the command
    /// line never connects past it.
    Broken,
}

/// The saved sites as the window would read them, read-only.
pub(crate) struct Saved {
    pub sites: Vec<Site>,
    pub unreadable: usize,
    pub kept: Vec<String>,
    pub pins: Pins,
    /// The config folder, as its walk found it.
    pub folder: Option<PathBuf>,
}

impl Saved {
    /// The pin the window trusted for this site: the key (`host:port`, `ftps:host:port`) the
    /// store uses, its value when it is one this build reads (a string).
    pub(crate) fn pin(&self, site: &Site) -> Option<String> {
        let key = match site.protocol {
            Protocol::Sftp => format!("{}:{}", site.host, site.port),
            Protocol::Ftps => format!("ftps:{}:{}", site.host, site.port),
            Protocol::Ftp => return None,
        };
        match &self.pins {
            Pins::Ok(m) => m.get(&key).and_then(|v| v.as_str()).map(str::to_string),
            _ => None,
        }
    }
}

/// The refusal of a command that needs one of VibeFTP's own folders that is not on this PC (or
/// cannot be walked to as itself); nothing there is opened.
pub(crate) fn own_refusal(what: &str, r: guard::WalkRefusal, p: &Path) -> Failure {
    match r {
        guard::WalkRefusal::Network | guard::WalkRefusal::Device => Failure::refused(format!("VibeFTP's {what} folder is not on this PC (a profile kept on a server), so it was not opened."), PROFILE_OFF_PC).with_path(p),
        other => Failure::refused(format!("VibeFTP's {what} folder could not be walked to as itself, so it was not opened."), other.word()).with_path(p),
    }
}

/// How long a write of the command line's own record waits out another program's hold on the file
/// (an antivirus scan or the indexer opening a file that was written a moment ago, without delete
/// sharing): the guard's own writer tries again for about 400 ms, which a PC under load outlasts
/// (two writer tests failed once that way: "The batch's last state could not be written").
const PATIENCE: Duration = Duration::from_secs(5);

/// `OwnFolder::write`, tried again across a passing hold until `PATIENCE` is spent: a replace the
/// guard answers `Busy` (the file there held without delete sharing), or Windows' own sharing
/// violation, lock violation or delete pending. Every other answer (a link, a folder, an existing
/// name for a no-replace write, a real denial) is given at once.
pub(crate) fn patient_write(own: &guard::OwnFolder, name: &str, body: &[u8], replace: bool) -> Result<(), guard::AtError> {
    let end = Instant::now() + PATIENCE;
    let mut pause = Duration::from_millis(20);
    loop {
        match own.write(name, body, replace) {
            Err(guard::AtError::Busy) if Instant::now() < end => {}
            Err(guard::AtError::Io(e)) if matches!(e.raw_os_error(), Some(32 | 33 | 303)) && Instant::now() < end => {}
            r => return r,
        }
        std::thread::sleep(pause);
        pause = (pause * 2).min(Duration::from_millis(400));
    }
}

/// sites.json, known_hosts.json and the kept copies' names, read from the config folder held as
/// itself (`guard::own_folder`, nothing made), each capped. Nothing is renamed, set aside or
/// written: the window's own loaders do those. A portable copy's sites come with their local paths
/// resolved, as the window's store gives them.
pub(crate) fn load(svc: &Services) -> Result<Saved, Failure> {
    let config = &svc.paths.config;
    let own = match guard::own_folder(config, &[], false) {
        Ok(o) => o,
        Err(guard::WalkRefusal::Missing { .. }) => return Ok(Saved { sites: Vec::new(), unreadable: 0, kept: Vec::new(), pins: Pins::Missing, folder: None }),
        Err(r) => return Err(own_refusal("settings", r, config)),
    };
    let read = |name: &str| -> Result<Read, Failure> {
        match own.read_capped(name, SAVED_CAP) {
            Ok(b) => Ok(classify(&b)),
            Err(guard::ReadRefusal::Missing) => Ok(Read::Missing),
            Err(guard::ReadRefusal::TooBig) => Ok(Read::Damaged),
            Err(e) => Err(Failure::new("io", format!("VibeFTP's {name} could not be read, so nothing was done.")).with_state_opt(read_word(&e)).with_detail(read_detail(&e))),
        }
    };
    let (sites, unreadable) = match read("sites.json")? {
        Read::Missing => (Vec::new(), 0),
        Read::Value(serde_json::Value::Array(items)) => {
            let mut sites = Vec::new();
            let mut bad = 0;
            for item in items {
                match serde::Deserialize::deserialize(&item) {
                    Ok(s) => sites.push(s),
                    Err(_) => bad += 1,
                }
            }
            // A portable copy keeps the paths on its own drive as `?:\rest`: read as the window
            // reads them, on the letter the stick has now (a key file there is then judged by
            // the guard like any other).
            if let Some(p) = &svc.paths.portable {
                for s in &mut sites {
                    vibeftp_core::Portable::site_paths(s, |x| p.resolve(x));
                }
            }
            (sites, bad)
        }
        Read::Value(_) => return Err(Failure::refused("VibeFTP's sites.json is not in a form this VibeFTP reads; VibeFTP's window says what to do.", "needs_window").with_detail("sites_unreadable")),
        Read::Damaged => return Err(Failure::refused("VibeFTP's sites.json is damaged; VibeFTP's window keeps it aside and says what to do.", "needs_window").with_detail("sites_damaged")),
    };
    let pins = match read("known_hosts.json")? {
        Read::Missing => Pins::Missing,
        Read::Value(serde_json::Value::Object(m)) => Pins::Ok(m),
        _ => Pins::Broken,
    };
    let kept = match own.list(10_000) {
        Ok(l) => {
            let ours = |n: &str, stem: &str| n.strip_prefix(stem).is_some_and(|rest| rest.is_empty() || rest.strip_prefix('-').is_some_and(|d| !d.is_empty() && d.bytes().all(|b| b.is_ascii_digit())));
            let mut v: Vec<String> = l.entries.iter().filter(|e| e.is_plain_file()).map(|e| e.name.to_string_lossy().into_owned()).filter(|n| ours(n, "sites.json.broken") || ours(n, "known_hosts.json.broken")).collect();
            v.sort();
            v
        }
        Err(_) => Vec::new(),
    };
    Ok(Saved { sites, unreadable, kept, pins, folder: Some(own.path().to_path_buf()) })
}

/// A read refusal's state word, where it has one beside core's codes.
fn read_word(e: &guard::ReadRefusal) -> Option<&'static str> {
    match e {
        guard::ReadRefusal::Link => Some("link"),
        guard::ReadRefusal::NotAFile | guard::ReadRefusal::Device => Some("not_a_file"),
        _ => None,
    }
}

fn read_detail(e: &guard::ReadRefusal) -> String {
    match e {
        guard::ReadRefusal::Io(io) => core::os_words(io),
        other => other.word().to_string(),
    }
}

/// `Failure::with_state` for a state that may be missing.
trait StateOpt {
    fn with_state_opt(self, s: Option<&'static str>) -> Self;
}

impl StateOpt for Failure {
    fn with_state_opt(mut self, s: Option<&'static str>) -> Failure {
        self.state = s.or(self.state);
        self
    }
}

/// The site asked for: by its id exactly, else by its whole name in any case. None: not_found;
/// several by that name: a usage error naming their ids.
pub(crate) fn pick<'a>(sites: &'a [Site], asked: &str, command: &str) -> Result<&'a Site, Failure> {
    if let Some(s) = sites.iter().find(|s| s.id == asked) {
        return Ok(s);
    }
    let low = asked.to_lowercase();
    let named: Vec<&Site> = sites.iter().filter(|s| s.name.to_lowercase() == low).collect();
    match named.as_slice() {
        [one] => Ok(one),
        [] => Err(Failure::new("not_found", "VibeFTP has no saved site of that id or name.").with_state("no_such_site").with_value(OsStr::new(asked))),
        more => Err(Failure::from(core::usage(&APP, Some(command), "Several saved sites have that name: give the site's id instead.", Some(OsStr::new(asked)))).with_items(more.iter().map(|s| J::from(s.id.as_str())).collect())),
    }
}

/// Whether a host is a loopback address written as one (`127.0.0.0/8`, `::1`), its EXACT text
/// parsed as an address (no trimming, no brackets taken off: the engine dials the text as saved,
/// and anything that is not an address there is a name its resolver looks up).
pub(crate) fn loopback_literal(host: &str) -> bool {
    host.parse::<std::net::IpAddr>().is_ok_and(|a| a.is_loopback())
}

/// The site, judged before anything is sent: opened to agents, a loopback host in a dev-hooks
/// build, not in active mode (unless `passive`), its key file a plain local file judged by the
/// guard, its pins readable. The companion's copy of it for the engine: passive when asked, the
/// key file's path as the guard judged it (the real engine's connect reads exactly that, by
/// handle, and hands the engine its text: `read_key`).
pub(crate) fn open_site(svc: &Services, saved: &Saved, asked: &str, command: &str, passive: bool) -> Result<Site, Failure> {
    open_site_keyed(svc, saved, asked, command, passive).map(|(s, _)| s)
}

/// `open_site`, with the key file's `Checked` as judged (None: no key file), for `read_key`.
pub(crate) fn open_site_keyed(svc: &Services, saved: &Saved, asked: &str, command: &str, passive: bool) -> Result<(Site, Option<Checked>), Failure> {
    let site = pick(&saved.sites, asked, command)?;
    let v = OsStr::new(asked);
    if site.agents() == "off" {
        return Err(Failure::refused("The person has not opened this site to scripts and agents (its Agents switch in VibeFTP's site manager is off), so nothing was sent.", "needs_window").with_detail("agents_off").with_value(v));
    }
    if svc.loopback_only && !loopback_literal(&site.host) {
        return Err(Failure::refused("A development build of the command line only contacts sites on this PC's loopback address, so nothing was sent.", dev_state_not_loopback()).with_value(v));
    }
    let mut s = site.clone();
    let mut key = None;
    // The host goes to the engine as saved, an address too: the window trusts a server's key or
    // certificate under that very text, so the same text finds the pin (an address written
    // another way, as upper-case IPv6, is parsed as an address by the engine's dial either way).
    if s.protocol != Protocol::Sftp && s.ftp_mode == "active" && !ACTIVE.load(std::sync::atomic::Ordering::Relaxed) {
        if !passive && !PASSIVE_ALL.load(std::sync::atomic::Ordering::Relaxed) {
            return Err(Failure::refused("The site is saved in active FTP mode, which listens for the server's connection; give --passive to connect passively for this command, so nothing was sent.", "active_mode").with_value(v));
        }
        s.ftp_mode = "passive".into();
    }
    if s.protocol == Protocol::Sftp && !s.key_path.is_empty() {
        // A path read from a file: the path rule (a drive path, a mapped drive's included; a share
        // written as \\server\share only on a server this logon session has a drive letter mapped
        // to), then the file itself looked at as itself (no link, a regular file on a disk, not off
        // the drive or server its text names); the real engine's connect then reads exactly the
        // verbatim path judged, by handle through the guard, and hands the engine the text
        // (`read_key`): the engine never opens the path.
        let refused = || Failure::refused("The site's SSH key file is not a plain file on this PC or a mapped drive that the command line may hand to the engine, so nothing was sent.", "needs_window").with_detail("key_file").with_value(v);
        let c = guard::check_path(Path::new(&s.key_path), Path::new(""), &guard::NoPlaces).map_err(|_| refused())?;
        // Inside one of VibeFTP's own folders that is not on this PC: never opened.
        if svc.inside_own_off_pc(c.as_path(), &svc.own_off_pc()) {
            return Err(Failure::refused("The site's SSH key file is inside VibeFTP's own folders, which are not on this PC (a profile kept on a server), so it was not opened and nothing was sent.", "own_folder").with_detail("key_file").with_value(v));
        }
        // A dev-hooks build reads no file of the person's: its key file lies inside the dev home.
        if let Some(home) = &svc.dev_home
            && !guard::inside_by_text(c.as_path(), std::slice::from_ref(home))
        {
            return Err(Failure::refused("A development build of the command line only hands the engine a key file inside its dev home, so nothing was sent.", dev_state_not_dev_path()).with_value(v));
        }
        guard::check_input(&c).map_err(|_| refused())?;
        s.key_path = c.as_path().to_str().ok_or_else(refused)?.to_string();
        key = Some(c);
    }
    if s.protocol != Protocol::Ftp && matches!(saved.pins, Pins::Broken) {
        return Err(Failure::refused("VibeFTP's known_hosts.json is damaged or not in a form this VibeFTP reads; VibeFTP's window sets it aside and asks again, so nothing was sent.", "needs_window").with_detail("known_hosts_damaged").with_value(v));
    }
    Ok((s, key))
}

/// The dev-hooks build's words (its table declares them); a shipped build never fences to loopback
/// nor has a dev home, and says `needs_window` should it ever get there.
#[cfg(feature = "dev-hooks")]
fn dev_state_not_loopback() -> &'static str {
    "not_loopback"
}
#[cfg(not(feature = "dev-hooks"))]
fn dev_state_not_loopback() -> &'static str {
    "needs_window"
}
#[cfg(feature = "dev-hooks")]
fn dev_state_not_dev_path() -> &'static str {
    "not_dev_path"
}
#[cfg(not(feature = "dev-hooks"))]
fn dev_state_not_dev_path() -> &'static str {
    "needs_window"
}

// ---------- the cool-down after a refused login ----------

/// The cool-down folder, made when missing, before anything is sent: a refused folder means nothing
/// is sent (a mark that could not be written would let a loop go on).
pub(crate) fn cooldown_folder(svc: &Services) -> Result<guard::OwnFolder, Failure> {
    guard::own_folder(&svc.paths.local_data, &["cli", "cooldown"], true).map_err(|r| own_refusal("local data", r, &svc.paths.local_data))
}

/// A site's cool-down file name: its id in hex (the id is VibeFTP's own, but read from a file).
fn cooldown_name(site: &Site) -> Option<String> {
    let id = site.id.as_bytes();
    (!id.is_empty() && id.len() <= 100).then(|| format!("site-{}.json", id.iter().map(|b| format!("{b:02x}")).collect::<String>()))
}

/// A SHA-256 (Windows' own, BCrypt's pseudo-handle) of the login details in the site's saved
/// entry: where it logs in and as whom (protocol, host, port, user, key file) and its secret (saved
/// or not, as what, and how many times it was changed or forgotten: the secret itself is not in the
/// entry). The cool-down mark says which login it was set for without holding it (its user name).
/// Nothing else is in it: a rest ends when the person saves a changed login, never on a save of
/// another field or on the window's own save of the last folders visited.
fn entry_hash(site: &Site) -> String {
    use windows_sys::Win32::Security::Cryptography::{BCRYPT_SHA256_ALG_HANDLE, BCryptHash};
    let login = serde_json::json!([site.protocol, site.host, site.port, site.username, site.key_path, site.has_password, site.secret_for, site.secret_saves()]);
    let text = serde_json::to_vec(&login).unwrap_or_default();
    let mut out = [0u8; 32];
    // SAFETY: the pseudo-handle needs no provider; input and output buffers of the lengths given.
    let ok = unsafe { BCryptHash(BCRYPT_SHA256_ALG_HANDLE, std::ptr::null(), 0, text.as_ptr(), text.len() as u32, out.as_mut_ptr(), 32) } >= 0;
    if ok { out.iter().map(|b| format!("{b:02x}")).collect() } else { String::new() }
}

/// Refused while the site rests: a mark less than 30 minutes old for the site's saved entry as it
/// is now. A mark that cannot be read or parsed, or that says a time ahead of now, counts as
/// resting until 30 minutes after the file's own last write (never a lock-out for ever).
pub(crate) fn check_cooldown(svc: &Services, folder: &guard::OwnFolder, site: &Site, asked: &str) -> Result<(), Failure> {
    let refused = || Failure::refused("The server turned this site's login down a short while ago; the command line does not try it again for 30 minutes or until the site is saved with changed login details (in VibeFTP's window or with site edit), so nothing was sent.", "needs_window").with_detail("cooldown").with_value(OsStr::new(asked));
    let Some(name) = cooldown_name(site) else { return Err(refused()) };
    let now = (svc.now_ms)();
    match rest_of(folder, &name, &entry_hash(site), now) {
        Rest::Free => Ok(()),
        Rest::Since(_) => Err(refused()),
        // Set to now once, so it lasts 30 minutes from here and no longer.
        Rest::Ahead => {
            let body = serde_json::json!({ "at": now, "entry": entry_hash(site) }).to_string();
            let _ = folder.write(&name, body.as_bytes(), true);
            Err(refused())
        }
    }
}

/// What a site's mark (`name`) says for the saved entry whose hash is `hash`, at `now`.
enum Rest {
    /// No mark, a mark for another saved entry, or one 30 minutes old.
    Free,
    /// Resting since this time (ms since 1970), until 30 minutes after it.
    Since(i64),
    /// Resting on a mark dated ahead of now (a clock set back, a planted mark): it counts as now.
    Ahead,
}

fn rest_of(folder: &guard::OwnFolder, name: &str, hash: &str, now: i64) -> Rest {
    let bytes = match folder.read_capped(name, 64 << 10) {
        Ok(b) => Some(b),
        Err(guard::ReadRefusal::Missing) => return Rest::Free,
        Err(_) => None,
    };
    let v = bytes.and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok());
    let at = v.as_ref().and_then(|v| v.get("at")).and_then(|x| x.as_i64());
    // A time ahead of now (a clock set back, a planted mark) counts as now: at most 30 minutes.
    let written = || guard::stat_at(folder.held(), OsStr::new(name)).ok().and_then(|e| e.modified).and_then(|m| m.duration_since(std::time::UNIX_EPOCH).ok()).map(|d| (d.as_millis() as i64).min(now));
    let marked = v.as_ref().and_then(|v| v.get("entry")).and_then(|x| x.as_str());
    let file_ahead = || guard::stat_at(folder.held(), OsStr::new(name)).ok().and_then(|e| e.modified).and_then(|m| m.duration_since(std::time::UNIX_EPOCH).ok()).is_some_and(|d| d.as_millis() as i64 > now);
    match (at, marked) {
        // A mark for another login: the site was saved with changed login details since (in
        // the window or by `site edit`), which lifts it.
        (_, Some(h)) if h != hash => Rest::Free,
        (Some(at), Some(_)) if at > now => Rest::Ahead,
        (Some(at), Some(_)) => {
            if now - at < COOLDOWN_MS { Rest::Since(at) } else { Rest::Free }
        }
        // Unreadable or unparsed: its file's own time decides (one ahead of now: renewed).
        _ if file_ahead() => Rest::Ahead,
        _ => match written() {
            Some(w) if now - w >= COOLDOWN_MS => Rest::Free,
            Some(w) => Rest::Since(w),
            // No time to be had: resting (counted from now where a mark is carried over).
            None => Rest::Since(now),
        },
    }
}

/// A site's cool-down held across a save made by the command line itself (`site edit`): the save
/// lifts it only when it changes the login details, as a save in the window does. Taken before the save
/// (`hold_cooldown`), ended after it (`HeldRest::saved`); the site's login lock is held throughout, so
/// no login can pass the cool-down or set a mark in between.
pub(crate) struct HeldRest {
    folder: guard::OwnFolder,
    name: String,
    /// Since when the site rests, when it does.
    since: Option<i64>,
    /// The login the site rests for (`entry_hash` of the entry before the save).
    login: String,
    _lock: guard::Lock,
}

/// Before the command line saves `site` (the entry as it is stored now): its login lock taken and,
/// when it rests, its mark rewritten as one for no entry in particular, which rests the site by
/// the mark file's own time (now, so 30 minutes from now at most): a save that lands while the
/// rewrite after it does not (a kill, a full disk, a save that timed out but landed) leaves the
/// site resting, never free. A mark that cannot be written: nothing is saved. None for a site
/// whose id names no mark (it rests whatever is saved: `check_cooldown`).
pub(crate) fn hold_cooldown(svc: &Services, site: &Site, asked: &str) -> Result<Option<HeldRest>, Failure> {
    let Some(name) = cooldown_name(site) else { return Ok(None) };
    let folder = cooldown_folder(svc)?;
    let lock = folder.lock(&name.replace(".json", ".lock")).map_err(|_| Failure::new("busy", "Another command line is logging in to this site right now, so the site was not saved.").with_state("login_busy").with_value(OsStr::new(asked)))?;
    let now = (svc.now_ms)();
    let login = entry_hash(site);
    let since = match rest_of(&folder, &name, &login, now) {
        Rest::Free => None,
        Rest::Since(at) => Some(at),
        Rest::Ahead => Some(now),
    };
    if let Some(at) = since {
        let body = serde_json::json!({ "at": at }).to_string();
        folder.write(&name, body.as_bytes(), true).map_err(|_| Failure::new("io", "The site's cool-down mark could not be kept, so the site was not saved.").with_value(OsStr::new(asked)))?;
    }
    Ok(Some(HeldRest { folder, name, since, login, _lock: lock }))
}

impl HeldRest {
    /// After a save that landed: the mark set again for the login it was set for, with its first
    /// time (the rest neither restarted nor shortened), so the site rests on unless the save
    /// changed the login details. After a failed save the mark for no entry stays (a save that
    /// timed out may still have landed): the site rests by its file's time.
    pub(crate) fn saved(self) {
        if let Some(at) = self.since {
            let body = serde_json::json!({ "at": at, "entry": self.login }).to_string();
            let _ = self.folder.write(&self.name, body.as_bytes(), true);
        }
    }
}

/// The mark set: made new (never written over another process's), an old one deleted by its handle
/// first.
fn set_cooldown(svc: &Services, folder: &guard::OwnFolder, site: &Site) {
    let Some(name) = cooldown_name(site) else { return };
    let body = serde_json::json!({ "at": (svc.now_ms)(), "entry": entry_hash(site) }).to_string();
    if let Err(guard::AtError::Exists) = folder.write(&name, body.as_bytes(), false) {
        let _ = guard::delete_at(folder.held(), OsStr::new(&name));
        // One that took the name meanwhile is another process's mark: the site rests either way.
        let _ = folder.write(&name, body.as_bytes(), false);
    }
}

/// Logins that ended without a real refusal, at most this many per site in `FAIL_WINDOW_MS`.
const FAIL_LIMIT: usize = 5;
const FAIL_WINDOW_MS: i64 = 10 * 60_000;

/// A site's count of logins the server ended without a real refusal (`<site>.fails`: the times,
/// ms since 1970): this one added; the fifth within 10 minutes sets the cool-down and clears the
/// count. True when the site rests now. A time ahead of now or older than the window is dropped (a
/// planted file can only make the site rest, never keep it from resting).
fn note_failed_login(svc: &Services, folder: &guard::OwnFolder, site: &Site) -> bool {
    let Some(name) = cooldown_name(site).map(|n| n.replace(".json", ".fails")) else { return false };
    let now = (svc.now_ms)();
    let mut times: Vec<i64> = folder.read_capped(&name, 4096).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
    times.retain(|t| *t <= now && now - t < FAIL_WINDOW_MS);
    times.push(now);
    if times.len() >= FAIL_LIMIT {
        set_cooldown(svc, folder, site);
        let _ = guard::delete_at(folder.held(), OsStr::new(&name));
        return true;
    }
    let _ = patient_write(folder, &name, &serde_json::to_vec(&times).unwrap_or_default(), true);
    false
}

/// One login at a time per site across processes (held while the login runs): two command lines
/// can never both pass the cool-down and both send the secret.
pub(crate) fn login_lock(folder: &guard::OwnFolder, site: &Site, asked: &str) -> Result<guard::Lock, Failure> {
    let name = cooldown_name(site).map(|n| n.replace(".json", ".lock")).ok_or_else(|| Failure::new("internal", INTERNAL))?;
    folder.lock(&name).map_err(|_| Failure::new("busy", "Another command line is logging in to this site right now, so nothing was sent.").with_state("login_busy").with_value(OsStr::new(asked)))
}

// ---------- connecting ----------

/// An engine's or server's words for `detail`: the login name masked (unless `private`), the key
/// file's path never, at most `DETAIL_CAP` characters. Never an error's Debug form.
pub(crate) fn outside(text: &str, site: &Site, private: bool) -> String {
    let mut t = text.to_string();
    if !site.key_path.is_empty() {
        t = t.replace(&site.key_path, "<key file>");
    }
    if !private && site.username.chars().count() >= 2 {
        t = t.replace(&site.username, "***");
    }
    cap(&t, DETAIL_CAP)
}

/// At most `n` characters (an ellipsis when cut).
pub(crate) fn cap(s: &str, n: usize) -> String {
    if s.chars().count() <= n { s.to_string() } else { s.chars().take(n.saturating_sub(1)).chain(std::iter::once('\u{2026}')).collect() }
}

/// A failed login or connect in the command line's words: `needs_window` with a code word for
/// everything a person must answer in the window (the secrets' errors never with the engine's
/// words); anything else `io` with the engine's words (masked, capped) in detail. A login the
/// server turned down sets the cool-down.
pub(crate) fn connect_failure(e: Fail, svc: &Services, cool: &guard::OwnFolder, saved: &Site, asked: &str) -> Failure {
    let v = OsStr::new(asked);
    let window = |m: &str, d: &str| Failure::refused(m, "needs_window").with_detail(d).with_value(v);
    let e = match e {
        Fail::Deadline | Fail::Stopped => return Failure::new("partial", "The login did not finish within --max, so nothing was read.").with_state("deadline").with_value(v),
        Fail::App(e) => e,
    };
    // Only a REAL refusal of the saved login rests the site (AuthFailed, a wrong passphrase, FTP's
    // 530 without a word about capacity): a loop must not lock the person's own address out. A
    // server that ends the login another way (a 421 "too many connections", an SSH disconnect, a
    // dropped link) is a plain `io` with its kind, and the next command may try again at once (the
    // owner's direction, 2026-11-25: busy servers and the window's own connections holding slots
    // must not rest a site for 30 minutes). A host key or certificate refused never got that far.
    match &e {
        // A portable copy saves no password at all: its window asks at each connect.
        AppError::SecretUnavailable(_) if svc.portable.is_some() => window("A portable copy of VibeFTP does not save passwords; VibeFTP's window asks for it, so nothing was sent.", "secret_missing"),
        AppError::SecretUnavailable(_) | AppError::Keyring(_) => window("The site's saved password or passphrase is not in Windows' Credential Manager (or could not be read); VibeFTP's window asks for it, so nothing was sent.", "secret_missing"),
        AppError::Key(_) if !saved.has_password => window("The site's SSH key could not be opened without a passphrase, and none is saved; VibeFTP's window asks for it.", "passphrase_missing"),
        AppError::HostKeyUnknown { fingerprint, .. } => window("The server's SSH host key is not one VibeFTP's window trusted; the window shows it to the person, so nothing was sent.", "host_key_unknown").with_items(vec![obj! { "offered" => fingerprint.as_str() }]),
        AppError::HostKeyChanged { expected, actual, .. } => window("The server's SSH host key is not the one VibeFTP's window trusted for it; the window shows both to the person, so nothing was sent.", "host_key_changed").with_items(vec![obj! { "pinned" => expected.as_str(), "offered" => actual.as_str() }]),
        AppError::HostKeyTypeChanged { old, fingerprint, .. } => window("The server's SSH host key is not the one VibeFTP's window trusted for it; the window shows both to the person, so nothing was sent.", "host_key_changed").with_items(vec![obj! { "pinned" => old.as_str(), "offered" => fingerprint.as_str() }]),
        AppError::CertUnknown { fingerprint, reason, .. } => window("The server's FTPS certificate is not vouched for by a public authority nor trusted in VibeFTP's window; the window shows it to the person, so nothing was sent.", "certificate_unknown").with_items(vec![obj! { "offered" => fingerprint.as_str(), "why" => cap(reason, DETAIL_CAP) }]),
        AppError::CertChanged { expected, actual, .. } => window("The server's FTPS certificate is not the one VibeFTP's window trusted for it; the window shows both to the person, so nothing was sent.", "certificate_changed").with_items(vec![obj! { "pinned" => expected.as_str(), "offered" => actual.as_str() }]),
        AppError::AuthFailed | AppError::WrongPassphrase => {
            set_cooldown(svc, cool, saved);
            window("The server turned the saved login down; VibeFTP's window asks the person. The site is not tried again for 30 minutes or until it is saved with changed login details (in VibeFTP's window or with site edit).", "login_refused")
        }
        AppError::Key(_) => window("The site's SSH key file could not be used; VibeFTP's window says why.", "key_file"),
        e if e.is_auth_failure() => {
            // FTP's 530 (not "too many connections"): a refused login.
            set_cooldown(svc, cool, saved);
            window("The server turned the saved login down; VibeFTP's window asks the person. The site is not tried again for 30 minutes or until it is saved with changed login details (in VibeFTP's window or with site edit).", "login_refused")
        }
        // Counted: five such ends of a login within 10 minutes rest the site as a real refusal
        // does (a 530 worded like "too many" and a hang-up after the secret are not told apart
        // from a refused password by every server: a loop must not lock the person's account).
        e if e.kind().starts_with("ftp_reply ") || (matches!(e, AppError::Ssh(_)) && e.is_refusal()) => {
            if note_failed_login(svc, cool, saved) {
                Failure::new("io", "The server ended the login again (five times within 10 minutes); the site is not tried again for 30 minutes or until it is saved with changed login details (in VibeFTP's window or with site edit).").with_detail(e.kind()).with_value(v)
            } else {
                Failure::new("io", "The server ended the login without turning the saved login down (busy, too many connections, or it hung up), so nothing was read.").with_detail(e.kind()).with_value(v)
            }
        }
        // Never the server's words (they could carry anything it was sent): the kind and code only.
        e => Failure::new("io", "VibeFTP could not connect to the site.").with_detail(e.kind()).with_value(v),
    }
}

/// A connected site and what the commands need of it beside the engine.
pub(crate) struct Open {
    pub engine: Box<dyn Engine>,
    pub site: Site,
    pub start: String,
    pub saved: Saved,
}

/// The site's login details looked at again under its login lock: an entry saved with another
/// login since it was read would be tried as it was, and a refusal marked for the old login, which
/// would rest nothing. The Agents switch too: a site switched to Off in the window since it was
/// read is not logged in to. Nothing is sent then. (The cool-down's own compare is the login only.)
pub(crate) fn still_saved_as(svc: &Services, read: &Site, asked: &str, command: &str) -> Result<(), Failure> {
    if pick(&load(svc)?.sites, asked, command).ok().map(|s| (entry_hash(s), s.agents())) == Some((entry_hash(read), read.agents())) {
        return Ok(());
    }
    Err(Failure::new("busy", "The site was saved again while this command was starting, so nothing was sent; run it again.").with_state("login_busy").with_value(OsStr::new(asked)))
}

/// The site judged, its cool-down looked at, the engine made and logged in: or the refusal, with
/// nothing sent when the refusal came before the login.
pub(crate) fn connect(svc: &Services, asked: &str, command: &str, passive: bool, deadline: Instant) -> Result<Open, Failure> {
    let saved = load(svc)?;
    let (site, key) = open_site_keyed(svc, &saved, asked, command, passive)?;
    let original = pick(&saved.sites, asked, command)?.clone();
    let cool = cooldown_folder(svc)?;
    let _login = login_lock(&cool, &original, asked)?;
    still_saved_as(svc, &original, asked, command)?;
    check_cooldown(svc, &cool, &original, asked)?;
    let engine = (svc.engine)(&svc.paths).ok_or_else(|| Failure::new("internal", INTERNAL))?;
    // The key file read here, by handle from the very path judged, and handed to the engine.
    if let Some(c) = &key {
        match read_key(c) {
            Ok(text) => engine.hand_key(&site.key_path, text),
            Err(_) => return Err(Failure::refused("The site's SSH key file could not be read, so nothing was sent.", "needs_window").with_detail("key_file").with_value(OsStr::new(asked))),
        }
    }
    match engine.connect(&site, deadline) {
        Ok(start) => {
            // A login that worked clears the count of logins the server ended.
            if let Some(n) = cooldown_name(&original).map(|n| n.replace(".json", ".fails")) {
                let _ = guard::delete_at(cool.held(), OsStr::new(&n));
            }
            Ok(Open { engine, site, start, saved })
        }
        Err(e) => Err(connect_failure(e, svc, &cool, &original, asked)),
    }
}

/// A remote path asked for: as given when it starts with `/`, else below the folder the login
/// started in.
pub(crate) fn remote_path(start: &str, asked: &str) -> String {
    if asked.starts_with('/') { asked.to_string() } else { vibeftp_core::types::join_remote(start, asked) }
}

/// A remote time (ms since 1970, 0 unknown) as RFC 3339 in UTC.
pub(crate) fn utc(ms: u64) -> J {
    if ms == 0 {
        return J::Null;
    }
    J::from(i64::try_from(ms / 1000).ok().and_then(|s| core::rfc3339_at(s, 0)))
}

fn kind_of(e: &Entry) -> &'static str {
    if e.is_link {
        "link"
    } else if e.is_dir {
        "folder"
    } else {
        "file"
    }
}

/// Bytes in words for a `summary` (`3.4 MB`).
pub(crate) fn size_words(n: u64) -> String {
    const UNITS: [&str; 5] = ["KB", "MB", "GB", "TB", "PB"];
    if n < 1024 {
        return format!("{n} bytes");
    }
    let mut v = n as f64 / 1024.0;
    let mut u = 0;
    while v >= 1024.0 && u < UNITS.len() - 1 {
        v /= 1024.0;
        u += 1;
    }
    format!("{v:.1} {}", UNITS[u])
}

/// The person's own label of a site, fit for a `summary`.
pub(crate) fn label(site: &Site) -> String {
    core::clean_name(&site.name, SUMMARY_NAME)
}

fn protocol_word(p: &Protocol) -> &'static str {
    match p {
        Protocol::Sftp => "sftp",
        Protocol::Ftps => "ftps",
        Protocol::Ftp => "ftp",
    }
}

/// An engine failure on a read after the login: the deadline as partial, else `io` with the
/// server's words (masked, capped) in detail.
pub(crate) fn read_failure(e: Fail, what: &str) -> Failure {
    match e {
        Fail::Stopped if run_stop() => Failure::new("partial", format!("The {what} was asked to stop (stop).")).with_state("stopped"),
        Fail::Deadline | Fail::Stopped => Failure::new("partial", format!("The {what} did not finish within --max.")).with_state("deadline"),
        Fail::App(e) if e.kind() == "too_many" => Failure::refused("A folder's listing is larger than the command line takes at once (64 MB of names and paths), so it stopped there.", "too_many"),
        // The kind and code only, never the server's words.
        Fail::App(e) => Failure::new("io", format!("The server did not answer the {what}.")).with_detail(e.kind()),
    }
}

// ---------- sites ----------

fn sites(call: &Call, svc: &Services, private: bool) -> Outcome<J> {
    let saved = match load(svc) {
        Ok(s) => s,
        Err(f) => return Outcome::fail(f),
    };
    let rows: Vec<J> = saved.sites.iter().map(|s| site_row(s, &saved, private)).collect();
    let open = saved.sites.iter().filter(|s| s.agents() != "off").count();
    let summary = match (saved.sites.len(), open) {
        (0, _) => "VibeFTP has no saved sites.".to_string(),
        (n, 0) => format!("{n} saved site{}; none is open to scripts and agents (each site's Agents switch in VibeFTP's site manager).", if n == 1 { "" } else { "s" }),
        (n, k) => format!("{n} saved site{}; {k} open to scripts and agents.", if n == 1 { "" } else { "s" }),
    };
    let mut r = J::result(summary, vec![]);
    core::put_list(&mut r, call.parsed(), "sites", rows);
    r.set("unreadable", saved.unreadable);
    r.set("kept", J::Arr(saved.kept.iter().map(|k| J::from(k.as_str())).collect()));
    if private {
        r.set("folder", J::from(saved.folder.as_ref().map(|f| guard::check_path(f, Path::new(""), &guard::NoPlaces).map(|c| c.shown()).unwrap_or_else(|_| f.clone()).to_string_lossy().into_owned())));
    }
    r.set("withheld", core::withheld(private, &["user", "local_folder", "last_local", "bookmarks.local", "folder"]));
    Outcome::ok(r)
}

fn site_row(s: &Site, saved: &Saved, private: bool) -> J {
    let key_site = s.protocol == Protocol::Sftp && !s.key_path.is_empty();
    let pin = saved.pin(s);
    let mut row = obj! {
        "id" => s.id.as_str(),
        "name" => s.name.as_str(),
        "protocol" => protocol_word(&s.protocol),
        "host" => s.host.as_str(),
        "port" => u64::from(s.port),
        "agents" => s.agents(),
        "usable" => s.agents() != "off",
        "user_saved" => !s.username.is_empty(),
    };
    if private {
        row.set("user", s.username.as_str());
    }
    row.set("secret", obj! { "saved" => s.has_password, "for" => s.stored_secret() });
    row.set("key", obj! { "set" => key_site, "passphrase_saved" => key_site && s.has_password });
    row.set("remote_folder", s.remote_path.as_str());
    row.set("last_remote", s.last_remote.as_str());
    if private {
        row.set("local_folder", s.local_path.as_str());
        row.set("last_local", s.last_local.as_str());
    }
    row.set("connections", s.max_connections());
    row.set("ftp_mode", J::from((s.protocol != Protocol::Sftp).then_some(if s.ftp_mode == "active" { "active" } else { "passive" })));
    let marks: Vec<J> = s
        .bookmarks
        .iter()
        .take(200)
        .map(|b| {
            let mut m = obj! { "name" => b.name.as_str(), "remote" => b.remote.as_str() };
            if private {
                m.set("local", b.local.as_str());
            }
            m
        })
        .collect();
    row.set("bookmarks", J::Arr(marks));
    row.set("bookmarks_total", s.bookmarks.len());
    let kind = match s.protocol {
        Protocol::Sftp => "ssh",
        Protocol::Ftps => "tls",
        Protocol::Ftp => "none",
    };
    row.set("trust", obj! { "kind" => kind, "pinned" => pin.is_some(), "fingerprint" => pin });
    row
}

// ---------- test ----------

/// The protocol lines `test --log` gives: FTP's command lines (the login name masked unless
/// `private`; the engine already masks PASS) and the server's replies (masked, capped), and the
/// SFTP steps of an allowlist (never the key file's path, the login name only with `private`).
/// Every other line is counted, not given. Until the login has succeeded (FTP's 230, SFTP's
/// subsystem ready) a server line is its three-digit code only: a server can repeat in its banner
/// or its replies anything it was sent, the secret among it (the engine masks the secret too).
pub(crate) fn log_lines(raw: &[String], site: &Site, private: bool) -> (Vec<String>, usize) {
    let mut kept = Vec::new();
    let mut left = 0;
    let mut logged_in = false;
    let user = |t: &str| outside(t, site, private);
    for l in raw {
        let reply = l.strip_prefix("< ");
        let shaped = if let Some(r) = reply.filter(|_| !logged_in) {
            let code: String = r.chars().take_while(char::is_ascii_digit).take(3).collect();
            if code == "230" {
                logged_in = true;
            }
            Some(if code.len() == 3 { format!("< {code}") } else { "< (no code)".to_string() })
        } else if let Some(cmd) = l.strip_prefix("> ") {
            let verb = cmd.split_whitespace().next().unwrap_or("").to_ascii_uppercase();
            match verb.as_str() {
                "USER" if !private => Some("> USER ***".to_string()),
                "PASS" => Some("> PASS ****".to_string()),
                "USER" | "AUTH" | "PBSZ" | "PROT" | "PWD" | "TYPE" | "FEAT" | "OPTS" | "SYST" | "QUIT" | "EPSV" | "PASV" | "CWD" | "MLSD" | "MLST" | "LIST" | "NOOP" | "SIZE" | "MDTM" | "RETR" | "REST" | "CDUP" => Some(user(l)),
                _ => None,
            }
        } else if reply.is_some() ||
            l.starts_with("SSH connecting to ") || l.starts_with("SSH host key ") || l == "SFTP subsystem ready" || l.starts_with("Connecting to ") || l == "FTP active mode" || l.starts_with("The server requires TLS 1.3") || l.starts_with("SFTP ls ") || l.starts_with("SFTP get ") {
            Some(user(l))
        } else if l.starts_with("SSH auth: public key") {
            Some("SSH auth: public key".to_string())
        } else {
            ["SSH auth: password", "SSH auth: keyboard-interactive"].iter().find(|p| l.starts_with(**p)).map(|how| if private { user(l) } else { how.to_string() })
        };
        if l == "SFTP subsystem ready" {
            logged_in = true;
        }
        match shaped {
            Some(s) => kept.push(cap(&s, LOG_LINE_CAP)),
            None => left += 1,
        }
    }
    (kept, left)
}

fn test(call: &Call, svc: &Services, asked: &str, log: bool, private: bool, passive: bool) -> Outcome<J> {
    let deadline = Instant::now() + Duration::from_secs(75);
    let open = match connect(svc, asked, "test", passive, deadline) {
        Ok(o) => o,
        Err(f) => return Outcome::fail(f),
    };
    let site = &open.site;
    let pin = open.saved.pin(site);
    let old_pin = site.protocol == Protocol::Sftp && pin.as_deref().is_some_and(|p| !p.contains(' '));
    let raw = open.engine.log();
    // Whether the writer could change this server: SFTP that offers a link that never replaces.
    let writes = site.protocol == Protocol::Sftp && open.engine.can_link(deadline).unwrap_or(false);
    open.engine.disconnect();
    let kind = match site.protocol {
        Protocol::Sftp => "ssh",
        Protocol::Ftps => "tls",
        Protocol::Ftp => "none",
    };
    let trust_words = match (kind, pin.is_some()) {
        ("ssh", _) => "host key trusted in the window",
        ("tls", true) => "certificate trusted in the window",
        ("tls", false) => "certificate vouched for by a public authority",
        _ => "plain FTP, no encryption",
    };
    let summary = format!("Logged in to {} over {} and out again; {trust_words}.", label(site), protocol_word(&site.protocol).to_uppercase());
    let mut r = J::result(summary, vec![]);
    r.set("site", obj! { "id" => site.id.as_str(), "name" => site.name.as_str(), "protocol" => protocol_word(&site.protocol), "host" => site.host.as_str(), "port" => u64::from(site.port) });
    if private {
        r.set("user", site.username.as_str());
    }
    r.set("connected", true);
    r.set("start_folder", outside(&open.start, site, private));
    r.set("connections", site.max_connections());
    r.set("safe_writes", writes);
    r.set("trust", obj! { "kind" => kind, "pinned" => pin.is_some(), "fingerprint" => pin, "old_pin" => old_pin });
    if log {
        let (lines, left) = log_lines(&raw, site, private);
        let (kept, total, cut) = core::cap_list(lines, LOG_LINES);
        r.set("log", J::Arr(kept.into_iter().map(J::from).collect()));
        r.set("log_total", total);
        r.set("more", cut);
        r.set("log_left_out", left);
    }
    r.set("withheld", core::withheld(private, &["user"]));
    let _ = call;
    Outcome::ok(r)
}

// ---------- ls ----------

fn entry_row(e: &Entry) -> J {
    obj! {
        "name" => e.name.as_str(),
        "path" => e.path.as_str(),
        "type" => kind_of(e),
        "size" => e.size,
        "modified" => utc(e.modified),
        "mode" => e.mode.map(|m| format!("{:o}", m & 0o7777)),
    }
}

fn ls(call: &Call, svc: &Services, asked: &str, path: Option<String>, passive: bool, max: Duration) -> Outcome<J> {
    let deadline = Instant::now() + max;
    let open = match connect(svc, asked, "ls", passive, deadline) {
        Ok(o) => o,
        Err(f) => return Outcome::fail(f),
    };
    let dir = path.map(|p| remote_path(&open.start, &p)).unwrap_or_else(|| open.start.clone());
    let listed = open.engine.list(&dir, deadline);
    open.engine.disconnect();
    let entries = match listed {
        Ok(e) => e,
        Err(e) => return Outcome::fail(read_failure(e, "listing").with_items(vec![J::from(dir.as_str())])),
    };
    let (folders, files) = entries.iter().fold((0usize, 0usize), |(d, f), e| if e.is_dir { (d + 1, f) } else { (d, f + 1) });
    let summary = format!("{} items in the folder on {}: {folders} folder{}, {files} file{} or link{}.", entries.len(), label(&open.site), if folders == 1 { "" } else { "s" }, if files == 1 { "" } else { "s" }, if files == 1 { "" } else { "s" });
    let mut r = J::result(summary, vec![("path", J::from(dir.as_str()))]);
    core::put_list(&mut r, call.parsed(), "items", entries.iter().map(entry_row).collect());
    Outcome::ok(r)
}

// ---------- tree ----------

#[allow(clippy::too_many_arguments)]
fn tree(call: &Call, svc: &Services, asked: &str, path: &str, since: Option<i64>, depth: usize, passive: bool, max: Duration) -> Outcome<J> {
    let started = Instant::now();
    let deadline = started + max;
    let now = (svc.now_ms)();
    let since_ms = since.map(|s| if s < 0 { now.saturating_add(s) } else { s });
    let open = match connect(svc, asked, "tree", passive, deadline) {
        Ok(o) => o,
        Err(f) => return Outcome::fail(f),
    };
    let root = remote_path(&open.start, path);
    let limit = call.parsed().number("--limit").unwrap_or(TREE_LIMIT) as usize;
    let mut matched = 0usize;
    let mut queued_bytes = root.len();
    let mut queue: std::collections::VecDeque<(String, usize)> = std::collections::VecDeque::from([(root.clone(), 0)]);
    let (mut files, mut folders, mut links, mut bytes) = (0u64, 0u64, 0u64, 0u64);
    let (mut items, mut unread): (Vec<J>, Vec<J>) = (Vec::new(), Vec::new());
    let (mut seen, mut depth_cut, mut truncated, mut stopped, mut unread_total, mut too_big) = (0usize, 0u64, false, false, 0usize, false);
    // A long walk (a background one) still answers stop and the site's Agents switch, read again
    // every 5 seconds, between folders.
    let mut halted: Option<&'static str> = None;
    let mut last_check = Instant::now();
    let mut too_long = 0u64;
    // The kind of the error a dead link ended the walk with.
    let mut dropped: Option<String> = None;
    while let Some((dir, level)) = queue.pop_front() {
        run_note("walking", folders, 0, bytes, 0);
        if Instant::now() >= deadline {
            stopped = true;
            break;
        }
        if run_stop() {
            halted = Some("stopped");
            break;
        }
        if last_check.elapsed() >= Duration::from_secs(5) {
            last_check = Instant::now();
            if !load(svc).ok().is_some_and(|s| s.sites.iter().any(|x| x.id == open.site.id && x.agents() != "off")) {
                halted = Some("site_closed");
                break;
            }
        }
        let entries = match open.engine.list(&dir, deadline) {
            Ok(e) => e,
            Err(Fail::Deadline | Fail::Stopped) => {
                stopped = true;
                break;
            }
            Err(Fail::App(e)) if e.kind() == "too_many" => {
                too_big = true;
                break;
            }
            // The folder asked for itself could not be listed (a mistyped path, a dead link):
            // nothing was walked, so the answer is `ls`'s error, never "0 files".
            Err(Fail::App(e)) if level == 0 => {
                open.engine.disconnect();
                return Outcome::fail(read_failure(Fail::App(e), "listing").with_items(vec![J::from(dir.as_str())]));
            }
            Err(Fail::App(e)) => {
                if unread.len() < UNREAD_LISTED {
                    unread.push(obj! { "path" => dir.as_str(), "detail" => e.kind() });
                }
                unread_total += 1;
                // A dead link ends the walk: every further listing would fail the same way. The
                // folders still waiting were not read either, and are counted as such.
                if e.is_connection_error() {
                    unread_total += queue.len();
                    dropped = Some(e.kind());
                    break;
                }
                continue;
            }
        };
        for e in &entries {
            seen += 1;
            if seen > WALK_ITEMS {
                truncated = true;
                break;
            }
            if seen.is_multiple_of(1000) && Instant::now() >= deadline {
                stopped = true;
                break;
            }
            match kind_of(e) {
                "link" => links += 1,
                "folder" => folders += 1,
                _ => {
                    files += 1;
                    bytes = bytes.saturating_add(e.size);
                }
            }
            let fresh = since_ms.is_none_or(|s| e.modified > 0 && i64::try_from(e.modified).is_ok_and(|m| m >= s));
            if fresh {
                matched += 1;
                // A server path longer than a run file's reader takes is counted, never listed.
                if e.path.chars().count() > ITEM_PATH_CHARS {
                    too_long += 1;
                } else if items.len() < limit {
                    items.push(obj! { "path" => e.path.as_str(), "type" => kind_of(e), "size" => e.size, "modified" => utc(e.modified) });
                }
            }
            if e.is_dir && !e.is_link {
                if e.name.chars().any(|c| c.is_control()) {
                    if unread.len() < UNREAD_LISTED {
                        unread.push(obj! { "path" => e.path.as_str(), "detail" => "odd_name" });
                    }
                    unread_total += 1;
                } else if level + 1 > depth {
                    depth_cut += 1;
                } else if queued_bytes + e.path.len() > WALK_PATH_BYTES {
                    truncated = true;
                } else {
                    queued_bytes += e.path.len();
                    queue.push_back((e.path.clone(), level + 1));
                }
            }
        }
        if truncated || stopped {
            break;
        }
    }
    open.engine.disconnect();
    let what = if since_ms.is_some() { format!("{matched} changed since then, {} of them listed", items.len()) } else { format!("{} listed", items.len()) };
    let head = match (stopped, halted) {
        (true, _) => "The walk stopped at --max: ",
        (_, Some("stopped")) => "The walk was stopped: ",
        (_, Some(_)) => "The walk stopped, the site was closed to agents: ",
        _ if dropped.is_some() => "The connection dropped, so the walk stopped: ",
        _ => "",
    };
    let not_read = match unread_total {
        0 => String::new(),
        1 => "; 1 folder could not be read".to_string(),
        n => format!("; {n} folders could not be read"),
    };
    let summary = format!("{head}{files} files in {folders} folders ({}) below the folder on {}; {what}{not_read}.", size_words(bytes), label(&open.site));
    let mut r = J::result(summary, vec![("root", J::from(root.as_str()))]);
    // Kept only up to --limit as the walk went (all counted): the put_list shape.
    r.set("items", J::Arr(items));
    r.set("items_total", matched);
    r.set("more", matched > limit);
    r.set("counts", obj! { "files" => files, "folders" => folders, "links" => links, "bytes" => bytes });
    r.set("since", J::from(since_ms.and_then(|s| core::rfc3339_ms_at(s, 0))));
    r.set("depth_cut", depth_cut);
    r.set("truncated", truncated);
    r.set("unread", J::Arr(unread));
    r.set("unread_total", unread_total);
    r.set("items_too_long", too_long);
    if too_big {
        return Outcome { result: Some(r), error: Some(read_failure(Fail::App(AppError::ListTooBig(String::new())), "walk")) };
    }
    if stopped {
        return Outcome { result: Some(r), error: Some(Failure::new("partial", "The walk did not finish within --max; the result is as far as it got.").with_state("deadline")) };
    }
    if let Some(kind) = dropped {
        // A state as well as the kind: a background run's status keeps only declared words.
        return Outcome { result: Some(r), error: Some(Failure::new("partial", "The connection dropped, so the walk stopped; the result is as far as it got.").with_state("network").with_detail(kind)) };
    }
    match halted {
        Some("stopped") => Outcome { result: Some(r), error: Some(Failure::new("partial", "The walk was asked to stop (stop); the result is as far as it got.").with_state("stopped")) },
        Some(_) => Outcome { result: Some(r), error: Some(Failure::refused("The site was closed to scripts and agents in VibeFTP's window while the walk ran, so it stopped; the result is as far as it got.", "needs_window").with_detail("agents_off")) },
        None => Outcome::ok(r),
    }
}
