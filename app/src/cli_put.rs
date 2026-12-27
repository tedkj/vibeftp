//! VibeFTP-cli.exe's writer (contract 2): `plan put|delete|mkdir|rename|
//! chmod`, `apply`, `undo`, `recover` and `history`, on sites whose Agents switch says `change`
//! (the person's own gate, never set here); and `site add|edit|remove`, which contact no server
//! and so do not read the switch: they act on any saved site, carry its switch through unchanged,
//! and a new site starts Off.
//!
//! WINDOW PARITY (the owner's direction, 2026-11-25: "we should not be the agent's safety net").
//! What the person can do in the window, the command line can be asked for, the way the window
//! does it, on FTP, FTPS and SFTP alike: upload files and whole folders (folders made as needed;
//! an existing file skipped or overwritten, as the window's question); delete files and folders
//! (with everything in them); make folders; rename and move; set permissions; add, edit and
//! remove saved sites. Each step runs the window's own engine operation (`ops::upload_from`, the
//! body of the window's upload, from the command line's held handle; `remote_mkdir`,
//! `remote_delete`, `remote_rename`, `remote_chmod`, `site_save`, `site_delete`). Where the server
//! advertises `hardlink@openssh.com`, a NEW file still goes to a random temp name and gets its name
//! by a link that never replaces (built, and better than the window). The window's look-then-act
//! gap is accepted and said once in help: a file that appears between the engine's look and its
//! write, rename or delete can be replaced or removed, as in the window.
//!
//! WHAT DOES NOT LOOSEN (a third party must not steer the tool). Plans are re-derived at apply by
//! the same functions from the same inputs and compared row by row (a row that differs is
//! `changed`); local files are read by the handle the derivation opened (id, size, last write
//! proved before the first byte and after the last), walked folder by folder with no link
//! followed; VibeFTP's own folders are never uploaded; remote names come only from the plan; the
//! batch is bound to its plan (the applied mark names the batch; each change that landed is
//! written as a no-replace `<plan>.placed.<n>` record with what it placed, and undo reverses only
//! what those records say); server text is data; kills are settled by `recover` from the live
//! server. Someone who can already write VibeFTP's own data folder as this user can forge the
//! plan, its mark and its records together (the family's residual).
//!
//! UNDO where the window could put it back: a new file is removed while it still hashes to what
//! was sent; an overwritten file gets its old bytes back from the copy kept before the overwrite;
//! a made folder is removed while empty; a rename is renamed back; permissions are set back. A
//! delete is final, as in the window.

// Core's `Failure` is the error of every step here, handed straight on to the document.
#![allow(clippy::result_large_err)]

use crate::cli::{self as cli, Engine, Fail, Services, obj};
use crate::cli_core::{self as core, Call, Failure, J, Outcome};
use crate::cli_get::{id_text, identity, random_hex};
use crate::cli_guard as guard;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::ffi::{OsStr, OsString};
use std::io::{Read, Seek, SeekFrom};
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};
use vibeftp_core::error::AppError;
use vibeftp_core::types::{AGENTS_FIELD, Entry, Protocol, Site, join_remote, split_remote};
use windows_sys::Win32::Foundation::HANDLE;

/// The most files and folders one plan holds: get's walk bound (a hostile tree stays bounded; a
/// real deploy does not reach it).
pub const PUT_FILES: usize = 100_000;
/// How deep a local folder is walked for put.
const TREE_DEPTH: usize = 64;
/// `--max-bytes` for `plan put` by default.
pub const PUT_MAX_BYTES: &str = "2G";
/// How long a plan may wait for its `apply`.
const PLAN_AGE_MS: i64 = 24 * 3_600_000;
/// Own files kept: plans 30 days (longer while a batch on record refers to them), batches 90.
const PLAN_KEEP: Duration = Duration::from_secs(30 * 86_400);
const BATCH_KEEP: Duration = Duration::from_secs(90 * 86_400);
/// The most bytes of a plan file, a batch record, a mark and a placed record read.
const PLAN_CAP: u64 = 64 << 20;
const BATCH_CAP: u64 = 64 << 20;
const MARK_CAP: u64 = 4096;
const PLACED_CAP: u64 = 8192;
/// Batches `history` lists by default.
pub const HISTORY_LIMIT: u64 = 20;
const PLAN_FORMAT: u32 = 3;
const BATCH_FORMAT: u32 = 3;
/// `--to` and server paths: at most this many bytes and parts.
const TO_CAP: usize = 1024;
const TO_PARTS: usize = 64;
/// How often the site's switch is read again while files go up.
const RECHECK: Duration = Duration::from_secs(5);
/// The most bytes `recover` downloads again to prove that a name holds what a batch sent.
const RECOVER_PROVE_BYTES: u64 = 2 << 30;
/// A row's steps that are not settled yet: the batch stays open for `recover`.
const OPEN_STATES: [&str; 12] = ["uploading", "uploaded", "linking", "placed", "replacing", "rolling_back", "making", "deleting", "renaming", "chmodding", "undoing", "restoring"];
/// The part read and hashed at a time.
const PART: usize = 4 << 20;
const PERSON: guard::WalkRules = guard::WalkRules { junctions: true, placeholder_folders: false };

// ---------- SHA-256 (Windows' own) ----------

/// BCrypt's SHA-256 on its pseudo-handle.
struct Sha256(windows_sys::Win32::Security::Cryptography::BCRYPT_HASH_HANDLE);

impl Sha256 {
    fn new() -> Option<Sha256> {
        use windows_sys::Win32::Security::Cryptography::{BCRYPT_SHA256_ALG_HANDLE, BCryptCreateHash};
        let mut h = std::ptr::null_mut();
        // SAFETY: an out pointer for the handle; BCrypt allocates the hash object itself.
        let s = unsafe { BCryptCreateHash(BCRYPT_SHA256_ALG_HANDLE, &mut h, std::ptr::null_mut(), 0, std::ptr::null(), 0, 0) };
        (s >= 0 && !h.is_null()).then_some(Sha256(h))
    }
    fn update(&mut self, data: &[u8]) -> bool {
        use windows_sys::Win32::Security::Cryptography::BCryptHashData;
        // SAFETY: a live hash handle and a buffer of the length given (at most `PART`).
        unsafe { BCryptHashData(self.0, data.as_ptr(), data.len() as u32, 0) >= 0 }
    }
    fn finish(self) -> Option<String> {
        use windows_sys::Win32::Security::Cryptography::BCryptFinishHash;
        let mut out = [0u8; 32];
        // SAFETY: a live hash handle and a 32-byte buffer, SHA-256's size.
        let ok = unsafe { BCryptFinishHash(self.0, out.as_mut_ptr(), 32, 0) } >= 0;
        ok.then(|| out.iter().map(|b| format!("{b:02x}")).collect())
    }
}

impl Drop for Sha256 {
    fn drop(&mut self) {
        use windows_sys::Win32::Security::Cryptography::BCryptDestroyHash;
        // SAFETY: the hash handle made in `new`, destroyed once.
        unsafe { BCryptDestroyHash(self.0) };
    }
}

pub(crate) fn sha256_of(data: &[u8]) -> String {
    let mut h = Sha256::new().expect("Windows' SHA-256");
    h.update(data);
    h.finish().unwrap_or_default()
}

// ---------- the files ----------

/// What a server item was when it was looked at (servers have no stable ids).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Seen {
    pub is_dir: bool,
    pub is_link: bool,
    pub size: u64,
    pub mtime: u64,
    pub mode: Option<u32>,
}

impl Seen {
    fn of(e: &Entry) -> Seen {
        Seen { is_dir: e.is_dir, is_link: e.is_link, size: if e.is_dir { 0 } else { e.size }, mtime: if e.is_dir { 0 } else { e.modified }, mode: e.mode }
    }
    fn entry(&self, path: &str) -> Entry {
        Entry { name: split_remote(path).1, path: path.to_string(), is_dir: self.is_dir, is_link: self.is_link, size: self.size, modified: self.mtime, mode: self.mode }
    }
    /// Whether `e` is still this (the kind; a file's size and time).
    fn still(&self, e: &Entry) -> bool {
        e.is_dir == self.is_dir && e.is_link == self.is_link && (self.is_dir || (e.size == self.size && e.modified == self.mtime))
    }
}

/// A plan: what `plan` saw and decided. Every row is derived again by `apply`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct PlanFile {
    pub format: u32,
    pub app: String,
    pub id: String,
    pub made: i64,
    pub site: String,
    /// SHA-256 of the site's protocol, host, port and user at plan time.
    pub server: String,
    /// `put`, `delete`, `mkdir`, `rename`, `chmod`.
    pub kind: String,
    /// put: the remote folder (`--to`).
    pub folder: String,
    pub if_exists: String,
    pub contents: bool,
    pub replace: bool,
    /// rename --replace --no-keep: the replaced file is not kept (undo cannot bring it back).
    pub no_keep: bool,
    pub mode: Option<u32>,
    pub max_bytes: u64,
    /// put: the local paths as plan judged them (absolute); the rest: the server paths.
    pub inputs: Vec<String>,
    pub rows: Vec<PlanRow>,
    /// SHA-256 of the fields above (canonical JSON): a careless edit is refused.
    pub digest: String,
    /// put `--download-online`: online-only files are read as the window reads them (the sync
    /// client fetches them). In the digest only when set, so plans made before it still match.
    #[serde(default)]
    pub download_online: bool,
}

/// One row of a plan.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct PlanRow {
    /// put: the local folder that holds the item (verbatim); else empty.
    pub folder: String,
    /// put: the item's path below `--to` (`css/site.css`); else the server path.
    pub name: String,
    /// put: the local file's `<volume serial>:<file id>` (`dir` for a folder), size, last write.
    pub id: String,
    pub size: u64,
    pub mtime: u64,
    /// The action, or why not.
    pub action: String,
    /// What the server had there when the plan looked (a replace's, a delete's, a rename's source).
    pub seen: Option<Seen>,
    /// rename: the new path, and what it held when `--replace` agreed to replace it.
    pub to: String,
    pub to_seen: Option<Seen>,
}

/// A plan's applied mark: which batch took it.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct Mark {
    plan: String,
    plan_digest: String,
    batch: String,
}

/// What one change of a batch placed, written no-replace beside the plan (`<plan>.placed.<n>`) the
/// moment it landed: undo reverses only what these say.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Placed {
    batch: String,
    plan: String,
    k: usize,
    action: String,
    path: String,
    to: String,
    hash: String,
    size: u64,
    kept_hash: String,
    mode_old: Option<u32>,
}

/// A batch record: what one `apply` did, step by step.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub(crate) struct Batch {
    pub format: u32,
    pub id: String,
    pub plan: String,
    pub plan_digest: String,
    pub mark: String,
    pub kind: String,
    pub site: String,
    pub server: String,
    pub folder: String,
    pub made: i64,
    pub pid: u32,
    pub started: Option<i64>,
    /// `open`, `done`, `undone`, `abandoned`.
    pub state: String,
    pub items: Vec<BatchItem>,
}

/// One change of a batch.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub(crate) struct BatchItem {
    pub action: String,
    pub path: String,
    pub to: String,
    pub temp: String,
    pub size: u64,
    pub hash: String,
    pub state: String,
    pub reason: Option<String>,
    /// The bytes sent (a partial file is removed only when it is no larger).
    pub sent: u64,
    /// The new name was free when apply looked (a partial under it is this batch's).
    pub fresh: bool,
    pub temp_mtime: u64,
    pub final_size: u64,
    pub final_mtime: u64,
    /// A replace: the kept copy's name in the own folder, and the old file's hash and facts.
    pub kept: String,
    pub old_hash: String,
    pub old_size: u64,
    pub old_mtime: u64,
    pub mode_old: Option<u32>,
    pub mode_new: Option<u32>,
    pub seen: Option<Seen>,
    pub to_seen: Option<Seen>,
    /// A folder delete: the items it held when the delete began (recover compares what is left).
    pub planned_items: u64,
}

// ---------- names and ids ----------

/// A plan id: `p` and 20 hex digits (time and randomness); a batch id: `b` and 20.
pub(crate) fn is_id(s: &str, lead: char) -> bool {
    s.len() == 21 && s.starts_with(lead) && s[1..].bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn new_id(lead: char, now_ms: i64) -> String {
    format!("{lead}{:011x}{}", now_ms.max(0) as u64 & 0xFFF_FFFF_FFFF, &random_hex()[..9])
}

fn is_hex(s: &str, n: usize) -> bool {
    s.len() == n && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// The temp name of a new file: `.vf-` and 128 random bits, then the file's own name (its
/// extension last). None when that would pass 255 characters.
fn temp_name(name: &str) -> Option<String> {
    let t = format!(".vf-{}{}.{name}", random_hex(), random_hex());
    (t.chars().count() <= 255).then_some(t)
}

/// Whether `t` is a temp name this writer makes for `name`.
pub(crate) fn is_temp_of(t: &str, name: &str) -> bool {
    t.strip_prefix(".vf-").and_then(|r| r.strip_suffix(name)).and_then(|h| h.strip_suffix('.')).is_some_and(|h| is_hex(h, 32))
}

/// A kept copy's name in the own folder: `<batch>-<n>.kept`.
fn kept_name(batch: &str, k: usize) -> String {
    format!("{batch}-{k}.kept")
}

/// A name this writer puts on a server from a local file: what Windows allows as a name (it came
/// from this PC), not one of its own temp names. Dot-files and `web.config` are ordinary files.
fn remote_name_refused(name: &str) -> Option<&'static str> {
    if name.starts_with(".vf-") && name.len() > 37 {
        return Some("odd_name");
    }
    match guard::check_new_name(OsStr::new(name)) {
        Ok(()) | Err(guard::Refusal::ShellFile) => None,
        Err(_) => Some("odd_name"),
    }
}

/// A server path as the writer takes it: from the root, forward slashes, no empty, `.` or `..`
/// part, no control character, at most 1024 bytes and 64 parts. Why not, in a few words.
pub(crate) fn check_to(to: &str) -> Result<(), &'static str> {
    if to.len() > TO_CAP {
        return Err("over 1024 bytes");
    }
    if to.chars().any(char::is_control) {
        return Err("a control character");
    }
    if to.contains('\\') {
        return Err("a backslash");
    }
    if !to.starts_with('/') {
        return Err("not written from the root");
    }
    if to == "/" {
        return Ok(());
    }
    let parts: Vec<&str> = to[1..].split('/').collect();
    if parts.len() > TO_PARTS {
        return Err("more than 64 parts");
    }
    for p in parts {
        if p.is_empty() {
            return Err("an empty part");
        }
        if p == "." || p == ".." {
            return Err("a . or .. part");
        }
    }
    Ok(())
}

/// SHA-256 of what binds a site to its server: protocol, host, port and user.
fn server_hash(s: &Site) -> String {
    sha256_of(format!("{:?}\u{0}{}\u{0}{}\u{0}{}", s.protocol, s.host, s.port, s.username).as_bytes())
}

fn plan_digest(p: &PlanFile) -> String {
    let mut v = serde_json::json!({ "format": p.format, "app": p.app, "id": p.id, "made": p.made, "site": p.site, "server": p.server, "kind": p.kind, "folder": p.folder, "if_exists": p.if_exists, "contents": p.contents, "replace": p.replace, "no_keep": p.no_keep, "mode": p.mode, "max_bytes": p.max_bytes, "inputs": p.inputs, "rows": p.rows });
    if p.download_online {
        v["download_online"] = true.into();
    }
    sha256_of(&serde_json::to_vec(&v).unwrap_or_default())
}

/// A file's last write as FILETIME ticks, from its handle.
fn mtime_ticks(f: &std::fs::File) -> Option<u64> {
    use std::os::windows::fs::MetadataExt;
    f.metadata().ok().map(|m| m.last_write_time())
}

/// The facts a plan binds of an open local file: id, size, last write.
fn local_facts(f: &std::fs::File) -> Option<(String, u64, u64)> {
    let id = identity(f.as_raw_handle() as HANDLE)?;
    Some((id_text(id), f.metadata().ok()?.len(), mtime_ticks(f)?))
}

/// A row's server path: put rows are below `--to`.
fn row_path(p: &PlanFile, r: &PlanRow) -> String {
    if p.kind == "put" { join_remote(&p.folder, &r.name) } else { r.name.clone() }
}

// ---------- the own folders ----------

fn own(svc: &Services, part: &str) -> Result<guard::OwnFolder, Failure> {
    guard::own_folder(&svc.paths.local_data, &["cli", part], true).map_err(|r| cli::own_refusal("local data", r, &svc.paths.local_data))
}

fn write_batch(f: &guard::OwnFolder, b: &Batch) -> bool {
    write_batch_said(f, b).is_ok()
}

/// The batch record rewritten whole, across a moment's hold of it by another program (an
/// antivirus scan or the indexer opening the file just written: `cli::patient_write`); the
/// guard's word when it still could not be.
fn write_batch_said(f: &guard::OwnFolder, b: &Batch) -> Result<(), &'static str> {
    let bytes = serde_json::to_vec(b).map_err(|_| "json")?;
    cli::patient_write(f, &format!("{}.json", b.id), &bytes, true).map_err(|e| e.word())
}

/// A batch record read back, sound in every field it uses (anything else is refused, never acted
/// on). Shape only: `bound_plan` binds it to the plan it applied.
fn read_batch(f: &guard::OwnFolder, id: &str) -> Result<Batch, Failure> {
    let bytes = f.read_capped(&format!("{id}.json"), BATCH_CAP).map_err(|e| match e {
        guard::ReadRefusal::Missing => Failure::new("not_found", "There is no batch of that id.").with_value(OsStr::new(id)),
        _ => Failure::new("io", "The batch record could not be read.").with_detail(e.word()),
    })?;
    let bad = || Failure::refused("The batch record is not one this command line wrote, so nothing was done.", "batch_bad");
    let b: Batch = serde_json::from_slice(&bytes).map_err(|_| bad())?;
    let sound = b.format == BATCH_FORMAT
        && b.id == id
        && is_id(&b.plan, 'p')
        && b.items.len() <= PUT_FILES
        && b.items.iter().all(|i| {
            check_to(&i.path).is_ok()
                && (i.to.is_empty() || check_to(&i.to).is_ok())
                && (i.temp.is_empty() || is_temp_of(&i.temp, &split_remote(&i.path).1))
                && (i.hash.is_empty() || is_hex(&i.hash, 64))
                && (i.kept.is_empty() || i.kept.strip_suffix(".kept").and_then(|s| s.split_once('-')).is_some_and(|(b2, n)| b2 == b.id && n.parse::<usize>().is_ok()))
        })
        && (b.folder.is_empty() || check_to(&b.folder).is_ok());
    if !sound {
        return Err(bad());
    }
    Ok(b)
}

/// The plan file of `id`, read and checked (format, digest, caps, inputs); not its age.
fn read_plan_file(plans: &guard::OwnFolder, id: &str) -> Result<Option<PlanFile>, Failure> {
    let bytes = match plans.read_capped(&format!("{id}.json"), PLAN_CAP) {
        Ok(b) => b,
        Err(guard::ReadRefusal::Missing) => return Ok(None),
        Err(e) => return Err(Failure::new("io", "The plan could not be read.").with_detail(e.word())),
    };
    let p: Option<PlanFile> = serde_json::from_slice(&bytes).ok();
    Ok(p.filter(|p| {
        p.format == PLAN_FORMAT
            && p.app == "vibeftp-cli"
            && p.id == id
            && p.digest == plan_digest(p)
            && p.rows.len() <= PUT_FILES
            && !p.inputs.is_empty()
            && p.inputs.len() <= PUT_FILES
            && ["put", "delete", "mkdir", "rename", "chmod"].contains(&p.kind.as_str())
            && (p.kind != "put" || check_to(&p.folder).is_ok())
            // The root itself is no row of a change: `plan delete site /` would empty the server.
            && (p.kind == "put" || p.inputs.iter().all(|t| check_to(t).is_ok() && t != "/"))
    }))
}

fn damaged() -> Failure {
    Failure::refused("The batch is not bound to the plan it applied (the plan file, its applied mark naming this batch, the records of what it placed, the same site, server and rows), so nothing was contacted.", "damaged")
}

/// The plan a batch applied, proving the batch bound to it: the plan file there with a sound
/// digest; its applied mark naming this plan, its digest and THIS batch; the mark's SHA-256 as the
/// record carries it; the same site, server and folder; every row of the batch a row of the plan
/// with the same path, action and size (each once). Anything else: `damaged`.
fn bound_plan(svc: &Services, b: &Batch) -> Result<PlanFile, Failure> {
    let plans = own(svc, "plans")?;
    let p = read_plan_file(&plans, &b.plan)?.ok_or_else(damaged)?;
    let mark_bytes = plans.read_capped(&format!("{}.applied", p.id), MARK_CAP).map_err(|_| damaged())?;
    let m: Mark = serde_json::from_slice(&mark_bytes).map_err(|_| damaged())?;
    let bound = m.plan == p.id && m.batch == b.id && m.plan_digest == p.digest && b.plan_digest == p.digest && sha256_of(&mark_bytes) == b.mark && p.site == b.site && p.server == b.server && p.folder == b.folder && p.kind == b.kind;
    if !bound {
        return Err(damaged());
    }
    let rows: HashMap<String, &PlanRow> = p.rows.iter().map(|r| (row_path(&p, r), r)).collect();
    let mut seen = HashSet::new();
    let fits = |i: &BatchItem| rows.get(&i.path).is_some_and(|r| r.action == i.action && r.to == i.to && (!matches!(i.action.as_str(), "put" | "replace" | "resume") || r.size == i.size));
    if !b.items.iter().all(|i| fits(i) && seen.insert(i.path.clone())) {
        return Err(damaged());
    }
    Ok(p)
}

/// Writes what item `k` placed (no-replace): Err when it could not be written.
fn write_placed(svc: &Services, b: &Batch, k: usize) -> bool {
    let i = &b.items[k];
    let rec = Placed { batch: b.id.clone(), plan: b.plan.clone(), k, action: i.action.clone(), path: i.path.clone(), to: i.to.clone(), hash: i.hash.clone(), size: i.size, kept_hash: i.old_hash.clone(), mode_old: i.mode_old };
    let Ok(plans) = own(svc, "plans") else { return false };
    serde_json::to_vec(&rec).is_ok_and(|bytes| cli::patient_write(&plans, &format!("{}.placed.{k}", b.plan), &bytes, false).is_ok())
}

/// What item `k` placed, as its record says, when that record names this batch, plan and item.
fn read_placed(svc: &Services, b: &Batch, k: usize) -> Option<Placed> {
    let plans = own(svc, "plans").ok()?;
    let bytes = plans.read_capped(&format!("{}.placed.{k}", b.plan), PLACED_CAP).ok()?;
    let p: Placed = serde_json::from_slice(&bytes).ok()?;
    let i = &b.items[k];
    (p.batch == b.id && p.plan == b.plan && p.k == k && p.action == i.action && p.path == i.path && p.to == i.to && p.size == i.size).then_some(p)
}

/// The plan ids the batches on record refer to: those plans (and their marks) are kept.
fn referenced_plans(svc: &Services) -> HashSet<String> {
    let Ok(f) = own(svc, "batches") else { return HashSet::new() };
    let Ok(list) = f.list(100_000) else { return HashSet::new() };
    list.entries.iter().filter_map(|e| e.name.to_str()?.strip_suffix(".json").filter(|s| is_id(s, 'b')).map(str::to_string)).filter_map(|id| read_batch(&f, &id).ok()).map(|b| b.plan).collect()
}

/// This process's id (the batch record's owner; the command line names no process module).
fn own_pid() -> u32 {
    // SAFETY: a plain query of the calling process.
    unsafe { windows_sys::Win32::System::Threading::GetCurrentProcessId() }
}

/// Whether the batch's owner (pid and start) still runs.
fn owner_alive(b: &Batch) -> bool {
    b.started.is_some_and(|t| core::same_process(b.pid, t) == Some(true))
}

/// The site as `apply`, `undo` and `recover` need it: still `change`, the same server.
fn writer_site(svc: &Services, site_id: &str, server: &str, command: &str) -> Result<Site, Failure> {
    let saved = cli::load(svc)?;
    let s = cli::pick(&saved.sites, site_id, command)?.clone();
    check_writer_site(&s)?;
    if server_hash(&s) != server {
        return Err(Failure::new("changed", "The site now names another server or user than when this was planned, so nothing was sent.").with_state("changed"));
    }
    Ok(s)
}

/// A site the writer may change: its switch says `change`.
fn check_writer_site(s: &Site) -> Result<(), Failure> {
    match s.agents() {
        "change" => Ok(()),
        "look" => Err(Failure::refused("The person opened this site to scripts and agents for looking only (Look in VibeFTP's site manager), so nothing was sent.", "needs_window").with_detail("look_only")),
        _ => Err(Failure::refused("The person has not opened this site to scripts and agents (its Agents switch in VibeFTP's site manager is off), so nothing was sent.", "needs_window").with_detail("agents_off")),
    }
}

/// One writer per site at a time (across processes).
fn writer_lock(svc: &Services, site: &Site) -> Result<guard::Lock, Failure> {
    let f = own(svc, "writers")?;
    let name = format!("site-{}.lock", site.id.bytes().take(100).map(|b| format!("{b:02x}")).collect::<String>());
    f.lock(&name).map_err(|_| Failure::new("busy", "Another command line is writing to this site right now, so nothing was done.").with_state("writer_busy"))
}

/// The connected engine for a writer command (the phase 1 gate: cool-down, login lock).
fn connect_writer(svc: &Services, site: &Site, command: &str, deadline: Instant) -> Result<cli::Open, Failure> {
    cli::connect(svc, &site.id, command, false, deadline)
}

/// What is at `path` itself (LSTAT), every part above it a folder reached through no link.
/// Ok(Err(word)) when a part above is a link (`link`) or not a folder there (`no_folder`).
fn look(engine: &dyn Engine, path: &str, deadline: Instant) -> Result<Result<Option<Entry>, &'static str>, Failure> {
    let mut at = String::new();
    let parts: Vec<&str> = path.split('/').filter(|p| !p.is_empty()).collect();
    for (n, part) in parts.iter().enumerate() {
        at.push('/');
        at.push_str(part);
        let e = engine.lstat(&at, deadline).map_err(|e| cli::read_failure(e, "look at a path"))?;
        if n + 1 == parts.len() {
            return Ok(Ok(e));
        }
        match e {
            Some(e) if e.is_link => return Ok(Err("link")),
            Some(e) if e.is_dir => {}
            _ => return Ok(Err("no_folder")),
        }
    }
    Ok(Ok(Some(Entry { name: String::new(), path: "/".into(), is_dir: true, is_link: false, size: 0, modified: 0, mode: None })))
}

/// The remote folder's rules for put: there, a folder, reached through no link; its listing.
fn remote_folder(engine: &dyn Engine, folder: &str, deadline: Instant) -> Result<Vec<Entry>, Failure> {
    if check_to(folder).is_err() {
        return Err(damaged());
    }
    match look(engine, folder, deadline)? {
        Ok(Some(e)) if e.is_dir && !e.is_link => {}
        Ok(Some(e)) if e.is_link => return Err(Failure::refused("The remote folder is a link, and the command line writes through no link, so nothing was done.", "link").with_value(OsStr::new(folder))),
        Err("link") => return Err(Failure::refused("A part of the remote folder is a link, and the command line writes through no link, so nothing was done.", "link").with_value(OsStr::new(folder))),
        _ => return Err(Failure::refused("The remote folder is not there (or not a folder), so nothing was done.", "no_folder").with_value(OsStr::new(folder))),
    }
    engine.list(folder, deadline).map_err(|e| cli::read_failure(e, "listing"))
}

// ---------- the local side of put (one derivation, plan and apply) ----------

/// The arguments of `plan`.
pub struct PlanArgs {
    pub kind: String,
    pub site: String,
    pub paths: Vec<OsString>,
    pub to: String,
    pub max_bytes: u64,
    pub if_exists: String,
    pub contents: bool,
    pub replace: bool,
    pub no_keep: bool,
    pub mode: Option<u32>,
    pub max: Duration,
    /// put: read online-only files (`--download-online`).
    pub download_online: bool,
}

/// One local item found for put, with its facts and its open handle (or why it is left out).
struct Found {
    folder: PathBuf,
    shown: String,
    /// The item's path below `--to`.
    rel: String,
    is_dir: bool,
    facts: Option<(String, u64, u64)>,
    file: Option<std::fs::File>,
    reason: Option<&'static str>,
}

fn shown_of(p: &Path) -> String {
    guard::check_path(p, Path::new(""), &guard::NoPlaces).map(|x| x.shown()).unwrap_or_else(|_| p.to_path_buf()).to_string_lossy().into_owned()
}

/// A local folder put walks: one the guard's walk holds (this PC's own disks), or one on a mapped
/// drive reached by handle (`cli_get::reach_mapped`, `open_dir`).
#[derive(Clone, Copy)]
enum Dir<'a> {
    Held(&'a guard::Held),
    Raw(HANDLE),
}

impl Dir<'_> {
    fn raw(&self) -> HANDLE {
        match self {
            Dir::Held(h) => h.as_raw_handle() as HANDLE,
            Dir::Raw(h) => *h,
        }
    }
}

/// One entry of a folder put walks: its name, and whether it is a link, a placeholder, a folder.
struct Ent {
    name: OsString,
    link: bool,
    placeholder: bool,
    folder: bool,
}

/// A folder's entries through its handle, at most `cap` (`cut` when there were more).
fn list_dir(d: Dir, cap: usize) -> Result<(Vec<Ent>, bool), String> {
    match d {
        Dir::Held(h) => guard::list_at(h, cap).map(|l| (l.entries.iter().map(|e| Ent { name: e.name.clone(), link: e.is_link(), placeholder: e.is_placeholder(), folder: e.is_folder() }).collect(), l.cut)).map_err(|e| e.word().to_string()),
        Dir::Raw(h) => crate::cli_get::list_raw(h, cap).map(|(v, cut)| (v.into_iter().map(|e| Ent { name: e.name, link: e.link, placeholder: e.placeholder, folder: e.folder }).collect(), cut)).map_err(|e| core::os_words(&e)),
    }
}

/// A plain file of the folder opened to read as itself (`guard::open_at`'s rule); an online-only
/// one only with `online` (`cli_get::open_online`: the sync client fetches it when it is read).
fn open_file(d: Dir, name: &OsStr, placeholder: bool, online: bool) -> Option<std::fs::File> {
    match (placeholder, d) {
        (true, _) if !online => None,
        (true, d) => crate::cli_get::open_online(d.raw(), name.to_str()?),
        (false, Dir::Held(h)) => guard::open_at(h, name).ok(),
        (false, Dir::Raw(h)) => crate::cli_get::open_file_raw(h, name.to_str()?),
    }
}

/// One local folder's items, by its held handle; subfolders walked again from the root by handle
/// (no link followed anywhere), to `TREE_DEPTH`; on a mapped drive each subfolder opened as itself
/// relative to its parent's handle (a link of any kind refused).
fn walk_tree(dir: &Path, held: Dir, rel: &str, depth: usize, online: bool, protected: &guard::Protected, found: &mut Vec<Found>) -> Result<(), Failure> {
    let (entries, cut) = list_dir(held, PUT_FILES + 1).map_err(|w| Failure::new("io", "A local folder could not be listed.").with_detail(w).with_path(dir))?;
    if cut || found.len() + entries.len() > PUT_FILES {
        return Err(Failure::refused("The local paths hold more than 100000 files and folders, more than one plan holds, so nothing was planned.", "too_many").with_path(dir));
    }
    if cli::run_stop() {
        return Err(plan_stopped());
    }
    for e in &entries {
        let name = e.name.to_string_lossy().into_owned();
        let child_rel = if rel.is_empty() { name.clone() } else { format!("{rel}/{name}") };
        let shown = shown_of(&dir.join(&name));
        let mut item = Found { folder: dir.to_path_buf(), shown, rel: child_rel.clone(), is_dir: e.folder, facts: None, file: None, reason: None };
        if e.link {
            item.reason = Some("link");
        } else if e.placeholder && (e.folder || !online) {
            item.reason = Some("placeholder");
        } else if let Some(r) = remote_name_refused(&name) {
            item.reason = Some(r);
        }
        if item.reason.is_some() {
            found.push(item);
            continue;
        }
        if e.folder {
            if depth >= TREE_DEPTH {
                item.reason = Some("too_deep");
                found.push(item);
                continue;
            }
            let sub = dir.join(&name);
            // VibeFTP's own folders (its sites, pins, keychain) and protected folders, at any depth:
            // never walked, never sent; listed as skipped.
            let checked = guard::check_path(&sub, Path::new(""), &guard::NoPlaces).ok();
            if checked.as_ref().is_none_or(|c| guard::inside(c, protected.own()).unwrap_or(true) || protected.refuses(c).is_some()) {
                item.reason = Some("own_folder");
                found.push(item);
                continue;
            }
            match held {
                Dir::Held(_) => {
                    let walked = checked.and_then(|c| guard::walk(&c, PERSON).ok());
                    match walked.as_ref().and_then(|w| w.folder().filter(|_| w.is_folder()).map(|h| (w, h))) {
                        Some((w, h)) => {
                            found.push(item);
                            walk_tree(w.as_path(), Dir::Held(h), &child_rel, depth + 1, online, protected, found)?;
                        }
                        None => {
                            item.reason = Some("link");
                            found.push(item);
                        }
                    }
                }
                // On a mapped drive: the subfolder opened as itself relative to this one's handle.
                Dir::Raw(h) => match crate::cli_get::open_dir(h, &name, false) {
                    Ok(sub_h) => {
                        found.push(item);
                        walk_tree(&sub, Dir::Raw(sub_h.as_raw_handle() as HANDLE), &child_rel, depth + 1, online, protected, found)?;
                    }
                    Err(e) => {
                        item.reason = Some(match e {
                            crate::cli_get::DirErr::Link => "link",
                            crate::cli_get::DirErr::ShortName => "odd_name",
                            _ => "not_a_file",
                        });
                        found.push(item);
                    }
                },
            }
            continue;
        }
        item.file = open_file(held, &e.name, e.placeholder, online);
        item.facts = item.file.as_ref().and_then(local_facts);
        if item.facts.is_none() {
            item.reason = Some("not_a_file");
            item.file = None;
        }
        found.push(item);
    }
    Ok(())
}

/// The items one input names. The path rule first, then VibeFTP's own folders (by text) and the
/// protected folders (by identity and text), then the walk.
/// Where one input was reached: by the guard's walk on this PC's own disks; by handle from a mapped
/// drive's root (`cli_get::reach_mapped`); or, for an online-only FILE with `--download-online`,
/// its folder walked and the file opened by name relative to it.
enum Reached {
    Walk(guard::Walked),
    Mapped(crate::cli_get::Mapped, PathBuf),
    OnlineFile(guard::Walked, PathBuf),
}

/// The items one input names. The path rule first, then VibeFTP's own folders (by text) and the
/// protected folders (by identity and text), then the walk (or, on a drive letter mapped to a
/// server, the reach by handle; a share written as \\server\share stays the walk's refusal).
fn local_items(given: &OsStr, contents: bool, online: bool, svc: &Services, protected: &guard::Protected, found: &mut Vec<Found>) -> Result<String, Failure> {
    let path = Path::new(given);
    let c = guard::check_path(path, &svc.cwd, &guard::NoPlaces).map_err(|r| core::path_refusal(&cli::APP, "local path", path, r))?;
    let own_refused = || Failure::refused("The local path is inside VibeFTP's own folders or a protected folder, so nothing was planned.", "own_folder").with_path(path);
    if guard::inside(&c, protected.own()).unwrap_or(true) {
        return Err(own_refused());
    }
    let refused = |r: guard::WalkRefusal| Failure::refused("The local path could not be walked to as itself (a link, a share written as \\\\server\\share, an odd name, an online-only file without --download-online), so nothing was planned.", r.word()).with_path(path);
    let reached = match (svc.net)(&c) {
        Some((root, parts)) => Reached::Mapped(crate::cli_get::reach_mapped(&*svc.net_open, &root, &parts).map_err(refused)?, c.as_path().to_path_buf()),
        None => match guard::walk(&c, PERSON) {
            Ok(w) => Reached::Walk(w),
            // An online-only file (the walk refuses a placeholder file): its folder walked, the
            // file opened relative to it, as the window reads one.
            Err(guard::WalkRefusal::Placeholder) if online => {
                let Some(parent) = c.parent().filter(|_| c.as_path().file_name().is_some()) else { return Err(refused(guard::WalkRefusal::Placeholder)) };
                let w = guard::walk(&parent, PERSON).map_err(refused)?;
                if !w.is_folder() {
                    return Err(refused(guard::WalkRefusal::NotAFolder));
                }
                Reached::OnlineFile(w, c.as_path().to_path_buf())
            }
            Err(r) => return Err(refused(r)),
        },
    };
    let (dir, is_folder, full): (Dir, bool, PathBuf) = match &reached {
        Reached::Walk(w) => (Dir::Held(w.folder().ok_or_else(|| refused(guard::WalkRefusal::NotAFolder))?), w.is_folder(), w.as_path().to_path_buf()),
        Reached::Mapped(m, p) => (Dir::Raw(m.folder.as_raw_handle() as HANDLE), m.is_folder, p.clone()),
        Reached::OnlineFile(w, p) => (Dir::Held(w.folder().ok_or_else(|| refused(guard::WalkRefusal::NotAFolder))?), false, p.clone()),
    };
    let holder = if is_folder { Some(c.clone()) } else { full.parent().and_then(|p| guard::check_path(p, Path::new(""), &guard::NoPlaces).ok()) };
    match holder {
        Some(h) if protected.refuses(&h).is_none() && !guard::inside(&h, protected.own()).unwrap_or(true) => {}
        _ => return Err(own_refused()),
    }
    let name = match &reached {
        Reached::Walk(w) => w.names().last().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default(),
        Reached::Mapped(..) | Reached::OnlineFile(..) => full.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default(),
    };
    if is_folder {
        let rel = if contents {
            String::new()
        } else {
            let parent = full.parent().map(Path::to_path_buf).unwrap_or_default();
            let reason = remote_name_refused(&name);
            found.push(Found { folder: parent, shown: shown_of(&full), rel: name.clone(), is_dir: true, facts: None, file: None, reason });
            if reason.is_some() {
                return Ok(full.to_string_lossy().into_owned());
            }
            name
        };
        walk_tree(&full, dir, &rel, 0, online, protected, found)?;
    } else {
        let folder = full.parent().map(Path::to_path_buf).unwrap_or_default();
        let placeholder = matches!(reached, Reached::OnlineFile(..));
        let file = open_file(dir, OsStr::new(&name), placeholder, online);
        let facts = file.as_ref().and_then(local_facts);
        // The name from the caller's text must be the one the volume stores (not another file's
        // short name, which would also go up under that short name).
        let aliased = file.as_ref().is_some_and(|f| !crate::cli_get::stored_matches(f.as_raw_handle() as HANDLE, &name));
        let reason = remote_name_refused(&name).or(if aliased { Some("short_name") } else if facts.is_none() { Some("not_a_file") } else { None });
        found.push(Found { folder, shown: shown_of(&full), rel: name, is_dir: false, file: if reason.is_none() { file } else { None }, facts, reason });
    }
    Ok(full.to_string_lossy().into_owned())
}

/// Every local rule of put, from its inputs; plan and apply both call this, and only this.
fn derive_local(inputs: &[OsString], contents: bool, online: bool, svc: &Services, protected: &guard::Protected) -> Result<(Vec<String>, Vec<Found>), Failure> {
    let mut found = Vec::new();
    let mut absolute = Vec::new();
    for p in inputs {
        absolute.push(local_items(p, contents, online, svc, protected, &mut found)?);
    }
    let mut names = HashSet::new();
    for f in found.iter_mut() {
        if !names.insert(f.rel.to_lowercase()) && f.reason.is_none() {
            f.reason = Some("case_twin");
            f.file = None;
        }
    }
    Ok((absolute, found))
}

/// The local walk already marked case twins. Keep just the first server match for each
/// remaining name, so no folder's listing has to live through the rest of the walk.
fn match_put_listing(entries: Vec<Entry>, wanted: Option<Vec<(usize, &str)>>, rows: &mut [PlanRow], mut stopped: impl FnMut() -> bool) -> Result<(), Failure> {
    let Some(wanted) = wanted else { return Ok(()) };
    if entries.is_empty() {
        return Ok(());
    }
    let mut names = HashMap::with_capacity(wanted.len());
    for (n, (i, name)) in wanted.into_iter().enumerate() {
        if n.is_multiple_of(1024) && stopped() {
            return Err(plan_stopped());
        }
        names.insert(name.to_lowercase(), i);
    }
    for (n, e) in entries.into_iter().enumerate() {
        if n.is_multiple_of(1024) && stopped() {
            return Err(plan_stopped());
        }
        if let Some(i) = names.remove(&e.name.to_lowercase()) {
            rows[i].seen = Some(Seen::of(&e));
            if names.is_empty() {
                break;
            }
        }
    }
    Ok(())
}

/// Every remote rule of put, against the server now: per item its action and what the server had
/// there. Folders before what is in them (the walk's order).
fn derive_put_remote(engine: &dyn Engine, folder: &str, found: &[Found], if_exists: &str, deadline: Instant) -> Result<Vec<PlanRow>, Failure> {
    let root = remote_folder(engine, folder, deadline)?;
    let mut children: HashMap<&str, Vec<(usize, &str)>> = HashMap::new();
    for (i, f) in found.iter().enumerate() {
        if i.is_multiple_of(1024) && cli::run_stop() {
            return Err(plan_stopped());
        }
        if f.reason.is_none() {
            let (parent, name) = f.rel.rsplit_once('/').unwrap_or(("", &f.rel));
            children.entry(parent).or_default().push((i, name));
        }
    }
    let mut rows = vec![PlanRow::default(); found.len()];
    match_put_listing(root, children.remove(""), &mut rows, cli::run_stop)?;
    let mut blocked = HashSet::new();
    for (i, f) in found.iter().enumerate() {
        if cli::run_stop() {
            return Err(plan_stopped());
        }
        let parent = f.rel.rsplit_once('/').map_or("", |(p, _)| p);
        let (id, size, mtime) = if f.is_dir { ("dir".to_string(), 0, 0) } else { f.facts.clone().unwrap_or_default() };
        let mut row = PlanRow { folder: f.folder.to_string_lossy().into_owned(), name: f.rel.clone(), id, size, mtime, ..PlanRow::default() };
        if blocked.contains(parent) || f.reason.is_some() {
            row.action = f.reason.unwrap_or("in_way").to_string();
            if f.is_dir {
                blocked.insert(f.rel.as_str());
            }
            rows[i] = row;
            continue;
        }
        row.seen = rows[i].seen.take();
        row.action = match (&row.seen, f.is_dir) {
            (None, true) => "mkdir",
            (Some(e), true) if e.is_dir && !e.is_link => {
                let path = join_remote(folder, &f.rel);
                let l = engine.list(&path, deadline).map_err(|e| cli::read_failure(e, "listing"))?;
                match_put_listing(l, children.remove(f.rel.as_str()), &mut rows, cli::run_stop)?;
                "dir"
            }
            (Some(e), true) => {
                blocked.insert(f.rel.as_str());
                if e.is_link { "link" } else { "in_way" }
            }
            (None, false) => "put",
            (Some(e), false) if e.is_dir || e.is_link => "in_way",
            (Some(_), false) if if_exists == "overwrite" => "replace",
            // newer: only when the server gave a time and the local file's last write is later.
            (Some(e), false) if if_exists == "newer" => {
                let local_ms = row.mtime.saturating_sub(116_444_736_000_000_000) / 10_000;
                if e.mtime != 0 && local_ms > e.mtime { "replace" } else { "not_newer" }
            }
            // resume, the window's Resume: a shorter server file goes on from its length (an
            // empty one is replaced whole, one as long or longer is left).
            (Some(e), false) if if_exists == "resume" && e.size == 0 => "replace",
            (Some(e), false) if if_exists == "resume" && e.size < row.size => "resume",
            (Some(_), false) => "skip",
        }
        .to_string();
        rows[i] = row;
    }
    Ok(rows)
}

/// The remote kinds' rows (delete, mkdir, rename, chmod), against the server now: plan and apply
/// both call this, and only this.
fn derive_remote(engine: &dyn Engine, p: &PlanFile, deadline: Instant) -> Result<Vec<PlanRow>, Failure> {
    let mut rows = Vec::new();
    let paths: Vec<&String> = if p.kind == "rename" { p.inputs.iter().take(1).collect() } else { p.inputs.iter().collect() };
    for t in paths {
        if cli::run_stop() {
            return Err(plan_stopped());
        }
        let mut row = PlanRow { name: t.clone(), ..PlanRow::default() };
        let here = look(engine, t, deadline)?;
        row.seen = here.as_ref().ok().and_then(|e| e.as_ref()).map(Seen::of);
        row.action = match (p.kind.as_str(), here) {
            (_, Err(w)) => w.to_string(),
            ("delete", Ok(Some(_))) => "delete".into(),
            ("delete" | "rename" | "chmod", Ok(None)) => "gone".into(),
            ("mkdir", Ok(None)) => "mkdir".into(),
            ("mkdir", Ok(Some(e))) => if e.is_dir && !e.is_link { "exists" } else { "in_way" }.into(),
            ("chmod", Ok(Some(e))) => if e.is_link { "link" } else { "chmod" }.into(),
            ("rename", Ok(Some(e))) => {
                let to = p.inputs.get(1).cloned().unwrap_or_default();
                row.to = to.clone();
                match look(engine, &to, deadline)? {
                    Err(w) => w.to_string(),
                    Ok(None) => "rename".into(),
                    Ok(Some(t2)) if p.replace && !t2.is_dir && !t2.is_link && !e.is_dir => {
                        row.to_seen = Some(Seen::of(&t2));
                        "rename".into()
                    }
                    Ok(Some(_)) => "exists".into(),
                }
            }
            _ => "odd_name".into(),
        };
        rows.push(row);
    }
    Ok(rows)
}

// ---------- plan ----------

pub(crate) fn plan(a: PlanArgs, call: &Call, svc: &Services) -> Outcome<J> {
    match plan_inner(a, call, svc) {
        Ok(o) => o,
        Err(f) => Outcome::fail(f),
    }
}

fn plan_inner(a: PlanArgs, call: &Call, svc: &Services) -> Result<Outcome<J>, Failure> {
    let deadline = Instant::now() + a.max;
    cli::run_note("planning", 0, 0, 0, 0);
    // The site first: nothing is read or sent for a site the writer may not change.
    let saved = cli::load(svc)?;
    let site = cli::pick(&saved.sites, &a.site, "plan")?.clone();
    check_writer_site(&site)?;
    cli::open_site(svc, &saved, &a.site, "plan", false)?;
    let now = (svc.now_ms)();
    let mut plan = PlanFile { format: PLAN_FORMAT, app: "vibeftp-cli".into(), id: new_id('p', now), made: now, site: site.id.clone(), server: server_hash(&site), kind: a.kind.clone(), folder: String::new(), if_exists: a.if_exists.clone(), contents: a.contents, replace: a.replace, no_keep: a.no_keep, mode: a.mode, max_bytes: a.max_bytes, inputs: Vec::new(), rows: Vec::new(), digest: String::new(), download_online: a.kind == "put" && a.download_online };
    let mut out = Vec::new();
    let mut bytes = 0u64;
    if a.kind == "put" {
        if check_to(&a.to).is_err() {
            return Err(Failure::refused("--to must name a folder from the server's root, so nothing was planned.", "no_folder"));
        }
        let (inputs, found) = derive_local(&a.paths, a.contents, a.download_online, svc, &call.world.protected)?;
        let open = connect_writer(svc, &site, "plan", deadline)?;
        let rows = derive_put_remote(open.engine.as_ref(), &a.to, &found, &a.if_exists, deadline);
        open.engine.disconnect();
        let rows = rows?;
        for (f, r) in found.iter().zip(&rows) {
            if matches!(r.action.as_str(), "put" | "replace" | "resume") {
                bytes = bytes.saturating_add(r.size);
            }
            out.push(obj! { "local" => f.shown.as_str(), "remote" => join_remote(&a.to, &r.name), "size" => r.size, "action" => r.action.as_str() });
        }
        plan.folder = a.to.clone();
        plan.inputs = inputs;
        plan.rows = rows;
        if bytes > a.max_bytes {
            return Err(Failure::refused("The files to upload add up to more than --max-bytes, so nothing was planned.", "max_bytes").with_items(vec![obj! { "needed" => bytes, "max_bytes" => a.max_bytes }]));
        }
    } else {
        plan.inputs = a.paths.iter().map(|p| p.to_string_lossy().into_owned()).collect();
        let open = connect_writer(svc, &site, "plan", deadline)?;
        let rows = derive_remote(open.engine.as_ref(), &plan, deadline);
        open.engine.disconnect();
        plan.rows = rows?;
        for r in &plan.rows {
            out.push(obj! { "remote" => r.name.as_str(), "to" => (!r.to.is_empty()).then_some(r.to.as_str()), "size" => r.seen.as_ref().map(|s| s.size), "action" => r.action.as_str() });
        }
    }
    plan.digest = plan_digest(&plan);
    let plans = own(svc, "plans")?;
    let keep = referenced_plans(svc);
    let _ = plans.prune(&|n| n.to_string_lossy().starts_with('p') && n.to_string_lossy().get(..21).is_none_or(|id| !keep.contains(id)), PLAN_KEEP);
    let body = serde_json::to_vec(&plan).map_err(|_| Failure::new("internal", cli::INTERNAL))?;
    plans.write(&format!("{}.json", plan.id), &body, false).map_err(|e| Failure::new("io", "The plan could not be saved, so nothing was planned.").with_detail(e.word()))?;
    let acts = plan.rows.iter().filter(|r| is_change(&r.action)).count();
    let summary = format!("Planned {acts} change{} ({}) on {}; {} row{} left as {}. Nothing was changed: apply {} carries it out.", if acts == 1 { "" } else { "s" }, plan.kind, cli::label(&site), plan.rows.len() - acts, if plan.rows.len() - acts == 1 { "" } else { "s" }, "they are", plan.id);
    let mut r = J::result(summary, vec![("plan", J::from(plan.id.as_str())), ("kind", J::from(plan.kind.as_str())), ("expires_in_ms", J::from(PLAN_AGE_MS))]);
    core::put_list(&mut r, call.parsed(), "rows", out);
    r.set("bytes", bytes);
    r.set("own_folders_skipped", plan.rows.iter().filter(|r| r.action == "own_folder").count());
    r.set("ready", acts > 0);
    Ok(Outcome::ok(r))
}

/// Whether a row's action changes the server.
fn is_change(action: &str) -> bool {
    matches!(action, "put" | "replace" | "resume" | "mkdir" | "delete" | "rename" | "chmod")
}

// ---------- apply ----------

/// What a step of `apply` waits on in a dev-hooks build's live checks (`VIBEFTP_DEV_PAUSE`): the
/// stage named, 30 seconds, so a check can kill the process there. Nothing in any other build.
fn dev_pause(stage: &str) {
    #[cfg(feature = "dev-hooks")]
    if std::env::var("VIBEFTP_DEV_PAUSE").is_ok_and(|v| v == stage) {
        std::thread::sleep(Duration::from_secs(30));
    }
    let _ = stage;
}

pub(crate) fn apply(id: &str, max: Duration, call: &Call, svc: &Services) -> Outcome<J> {
    match apply_inner(id, max, call, svc) {
        Ok(o) => o,
        Err(f) => Outcome::fail(f),
    }
}

/// The plan of `id` for `apply`: read and checked, and not older than 24 hours.
fn read_plan(svc: &Services, id: &str) -> Result<(guard::OwnFolder, PlanFile), Failure> {
    let plans = own(svc, "plans")?;
    let p = match read_plan_file(&plans, id)? {
        Some(p) => p,
        None if plans.read_capped(&format!("{id}.json"), 1).is_err_and(|e| matches!(e, guard::ReadRefusal::Missing)) => {
            return Err(Failure::new("not_found", "There is no plan of that id.").with_value(OsStr::new(id)));
        }
        None => return Err(Failure::refused("The plan file is not one plan wrote (or was edited), so nothing was done.", "plan_bad")),
    };
    let age = (svc.now_ms)() - p.made;
    if !(0..PLAN_AGE_MS).contains(&age) {
        return Err(Failure::refused("The plan is older than 24 hours (or dated ahead), so it is not applied; plan again.", "plan_expired"));
    }
    Ok((plans, p))
}

/// One row to carry out: its item, the local handle (put), the local facts the plan bound.
type Work = (usize, Option<std::fs::File>, Option<(String, u64, u64)>);

/// What every row of one `apply` shares.
struct Job<'a> {
    engine: &'a dyn Engine,
    batches: &'a guard::OwnFolder,
    sent: &'a Arc<AtomicU64>,
    max_bytes: u64,
    deadline: Instant,
    keep: &'a dyn Fn() -> bool,
    svc: &'a Services,
    /// SFTP that advertised `hardlink@openssh.com`: new files by temp and link.
    link: bool,
    /// rename --replace --no-keep.
    no_keep: bool,
}

fn apply_inner(id: &str, max: Duration, call: &Call, svc: &Services) -> Result<Outcome<J>, Failure> {
    let deadline = Instant::now() + max;
    let (plans, plan) = read_plan(svc, id)?;
    let site = writer_site(svc, &plan.site, &plan.server, "apply")?;
    let batches = own(svc, "batches")?;
    if let Some(open) = open_batches(&batches).into_iter().find(|b| b.site == site.id && !owner_alive(b)) {
        return Err(Failure::refused("An earlier batch on this site was interrupted; recover it first (or recover --abandon), so nothing was done.", "batch_open").with_items(vec![J::from(open.id.as_str())]));
    }
    // put: the local side derived again from the plan's own inputs, by the same rules as plan.
    let mut found = Vec::new();
    if plan.kind == "put" {
        let inputs: Vec<OsString> = plan.inputs.iter().map(OsString::from).collect();
        found = derive_local(&inputs, plan.contents, plan.download_online, svc, &call.world.protected)
            .map_err(|f| if f.state == Some("stopped") { Failure::new("partial", "apply was asked to stop (stop) before it changed anything; the plan can still be applied.").with_state("stopped") } else { Failure::refused("The plan's local paths no longer pass plan's rules, so nothing was done.", "damaged").with_detail(f.state.unwrap_or(f.code)) })?
            .1;
    }
    let _writer = writer_lock(svc, &site)?;
    let batch_id = new_id('b', (svc.now_ms)());
    let used = || Failure::refused("The plan was applied already, so nothing was done.", "plan_used");
    // A plan applied already is refused before the server is contacted.
    if !plans.read_capped(&format!("{id}.applied"), 1).is_err_and(|e| matches!(e, guard::ReadRefusal::Missing)) {
        return Err(used());
    }
    let mark = serde_json::to_vec(&Mark { plan: plan.id.clone(), plan_digest: plan.digest.clone(), batch: batch_id.clone() }).map_err(|_| Failure::new("internal", cli::INTERNAL))?;
    // The login first: one that is refused (active mode, a cool-down, a busy or unreachable
    // server, --max) changed nothing and leaves the plan to be applied.
    let open = connect_writer(svc, &site, "apply", deadline)?;
    let engine = open.engine.as_ref();
    // Applied once: the mark, naming this batch, is made new before anything is looked at or
    // changed on the server.
    if let Err(e) = plans.write(&format!("{id}.applied"), &mark, false) {
        engine.disconnect();
        return Err(match e {
            guard::AtError::Exists => used(),
            e => Failure::new("io", "The plan's mark could not be written, so nothing was done.").with_detail(e.word()),
        });
    }
    // The rows derived again against the server now, by the same functions as plan.
    let derived = if plan.kind == "put" { derive_put_remote(engine, &plan.folder, &found, &plan.if_exists, deadline) } else { derive_remote(engine, &plan, deadline) };
    let derived = match derived {
        Ok(d) => d,
        // Cut off while looking at the server again (stop, --max, a dropped link): nothing was
        // changed, but the plan's applied mark is written, so the plan is used up.
        Err(f) if matches!(f.state, Some("stopped" | "deadline")) || f.code == "io" => {
            engine.disconnect();
            let mut g = Failure::new("partial", "apply stopped while it looked at the server again (stop, --max or a dropped link), before it changed anything; this plan is used up, so plan again.");
            g.state = f.state;
            g.detail = f.detail;
            return Err(g);
        }
        Err(f) => {
            engine.disconnect();
            return Err(f);
        }
    };
    let link = site.protocol == Protocol::Sftp && engine.can_link(deadline).unwrap_or(false);
    let mut by_key: HashMap<(String, String), (PlanRow, Option<Found>)> = HashMap::new();
    let mut found_iter = found.into_iter();
    for r in derived {
        let f = if plan.kind == "put" { found_iter.next() } else { None };
        by_key.insert((r.folder.clone(), r.name.clone()), (r, f));
    }
    let mut rows_out: Vec<J> = Vec::new();
    let mut work: Vec<Work> = Vec::new();
    let mut batch = Batch { format: BATCH_FORMAT, id: batch_id, plan: plan.id.clone(), plan_digest: plan.digest.clone(), mark: sha256_of(&mark), kind: plan.kind.clone(), site: site.id.clone(), server: plan.server.clone(), folder: plan.folder.clone(), made: (svc.now_ms)(), pid: own_pid(), started: core::process_started(own_pid()), state: "open".into(), items: Vec::new() };
    let mut sum = 0u64;
    // Rows the plan itself said needed nothing.
    let mut left = 0usize;
    for row in &plan.rows {
        let path = row_path(&plan, row);
        let not = |state: &str, reason: &str| obj! { "remote" => path.as_str(), "state" => state, "reason" => reason };
        if !is_change(&row.action) {
            // Nothing to do, as the plan said (a folder or file already there, a path to delete
            // already gone): not a row that failed, so it is told apart and never makes the
            // answer partial. Only while the second look still says so: a folder or file gone
            // since the plan is not done. A rename's or chmod's gone is a missing source, not done.
            let there = matches!((plan.kind.as_str(), row.action.as_str()), ("put", "dir" | "skip" | "not_newer") | ("mkdir", "exists") | ("delete", "gone"));
            if !there {
                rows_out.push(not("not_done", &row.action));
            } else if by_key.get(&(row.folder.clone(), row.name.clone())).is_some_and(|(now, _)| now == row) {
                left += 1;
                rows_out.push(not("exists", &row.action));
            } else {
                rows_out.push(not("not_done", "changed"));
            }
            continue;
        }
        let Some((now, f)) = by_key.get_mut(&(row.folder.clone(), row.name.clone())) else {
            rows_out.push(not("not_done", "changed"));
            continue;
        };
        if now != row {
            let why = match (row.action.as_str(), now.action.as_str()) {
                ("mkdir", "dir" | "exists") | ("put", "skip" | "replace" | "resume" | "not_newer") => "exists",
                _ => "changed",
            };
            rows_out.push(not("not_done", why));
            continue;
        }
        let (file, facts) = match f.as_mut() {
            Some(f) if !f.is_dir => (f.file.take(), f.facts.clone()),
            _ => (None, None),
        };
        if matches!(row.action.as_str(), "put" | "replace" | "resume") {
            if file.is_none() || facts.is_none() {
                rows_out.push(not("not_done", "changed"));
                continue;
            }
            sum = sum.saturating_add(row.size);
        }
        let temp = if row.action == "put" && link { temp_name(&split_remote(&path).1).unwrap_or_default() } else { String::new() };
        work.push((batch.items.len(), file, facts));
        batch.items.push(BatchItem { action: row.action.clone(), path, to: row.to.clone(), temp, size: row.size, state: "pending".into(), seen: row.seen.clone(), to_seen: row.to_seen.clone(), mode_old: row.seen.as_ref().and_then(|s| s.mode), mode_new: plan.mode, ..BatchItem::default() });
    }
    if sum > plan.max_bytes {
        engine.disconnect();
        return Err(Failure::refused("The files now add up to more than the plan's --max-bytes, so nothing was uploaded.", "max_bytes"));
    }
    // The hashes, from the derived handles, before the record (the record holds what will be sent).
    for (k, f, _) in work.iter_mut() {
        if let Some(f) = f {
            match hash_file(f, batch.items[*k].size) {
                Some(h) => batch.items[*k].hash = h,
                None => batch.items[*k].state = "failed".into(),
            }
        }
    }
    if !write_batch(&batches, &batch) {
        engine.disconnect();
        return Err(Failure::new("io", "The batch record could not be written, so nothing was changed.").with_state("record"));
    }
    dev_pause("after_record");
    // A background run's stop ends it between steps, and sets the engine's cancel flag mid-file.
    let check = Check::new();
    let keep = || still_open(svc, &site.id, &check);
    let sent = Arc::new(AtomicU64::new(0));
    let job = Job { engine, batches: &batches, sent: &sent, max_bytes: plan.max_bytes, deadline, keep: &keep, svc, link, no_keep: plan.no_keep };
    let mut stop: Option<Failure> = None;
    let total = work.len() as u64;
    for (n, (k, file, facts)) in work.into_iter().enumerate() {
        cli::run_note("uploading", n as u64, total, sent.load(Ordering::Relaxed), sum);
        if stop.is_some() || batch.items[k].state == "failed" {
            if batch.items[k].state == "pending" {
                batch.items[k].state = "not_done".into();
                batch.items[k].reason = Some(if stop.is_some() { "stopped" } else { "local_error" }.into());
            }
            continue;
        }
        if Instant::now() >= deadline {
            stop = Some(Failure::new("partial", "apply did not finish within --max; what is done is kept (plan again for the rest).").with_state("deadline"));
            batch.items[k].state = "not_done".into();
            batch.items[k].reason = Some("deadline".into());
            continue;
        }
        if !keep() {
            stop = Some(if cli::run_stop() { stopped() } else { Failure::refused("The site was no longer open for changes, so apply stopped.", "needs_window").with_detail("agents_off") });
            if batch.items[k].state == "pending" {
                batch.items[k].state = "not_done".into();
                batch.items[k].reason = Some("stopped".into());
            }
            continue;
        }
        let r = match batch.items[k].action.as_str() {
            "put" if job.link => put_linked(&mut batch, k, file.expect("checked"), facts.as_ref().expect("checked"), &job),
            "put" => put_window(&mut batch, k, file.expect("checked"), facts.as_ref().expect("checked"), &job),
            "replace" | "resume" => put_replace(&mut batch, k, file.expect("checked"), facts.as_ref().expect("checked"), &job),
            _ => remote_step(&mut batch, k, &job),
        };
        if let Err(f) = r {
            stop = Some(f);
        }
    }
    let unsettled = batch.items.iter().filter(|i| OPEN_STATES.contains(&i.state.as_str())).count();
    batch.state = if unsettled > 0 { "open" } else { "done" }.into();
    let recorded = write_batch_said(&batches, &batch);
    engine.disconnect();
    let _ = batches.prune(&|n| n.to_string_lossy().starts_with('b'), BATCH_KEEP);
    for i in &batch.items {
        let state = match i.state.as_str() {
            "done" => "done",
            "left_alone" => "left_alone",
            s if OPEN_STATES.contains(&s) => "unknown",
            _ => "not_done",
        };
        let temp = (!i.temp.is_empty() && (state == "unknown" || state == "left_alone")).then(|| join_remote(&split_remote(&i.path).0, &i.temp));
        rows_out.push(obj! { "remote" => i.path.as_str(), "action" => i.action.as_str(), "state" => state, "reason" => i.reason.clone(), "size" => i.size, "temp" => temp });
    }
    let done = batch.items.iter().filter(|i| i.state == "done").count();
    let not = rows_out.len() - done - left;
    let summary = format!("{}Did {done} change{} on {}; {not} not done{}.", if stop.is_some() { "apply stopped: " } else { "" }, if done == 1 { "" } else { "s" }, cli::label(&site), if left > 0 { format!("; {left} needed nothing, as planned") } else { String::new() });
    let mut r = J::result(summary, vec![("batch", J::from(batch.id.as_str())), ("plan", J::from(plan.id.as_str())), ("kind", J::from(plan.kind.as_str()))]);
    core::put_list(&mut r, call.parsed(), "rows", rows_out);
    r.set("counts", obj! { "done" => done, "not_done" => not, "exists" => left });
    r.set("sent", sent.load(Ordering::Relaxed));
    let error = if let Err(word) = recorded {
        Some(Failure::new("io", "The batch's last state could not be written; recover it.").with_state("record").with_detail(word))
    } else if let Some(f) = stop {
        Some(f)
    } else if unsettled > 0 {
        Some(Failure::new("partial", "Some changes could not be settled (rows unknown); recover the batch to settle them by the server's listing.").with_state("batch_open"))
    } else if not > 0 {
        Some(Failure::new("partial", "Some rows were not done; the rows say why."))
    } else {
        None
    };
    Ok(Outcome { result: Some(r), error })
}

/// SHA-256 of the file's first `size` bytes through its handle; the handle back at its start.
fn hash_file(f: &mut std::fs::File, size: u64) -> Option<String> {
    let mut h = Sha256::new()?;
    f.seek(SeekFrom::Start(0)).ok()?;
    let mut buf = vec![0u8; PART];
    let mut left = size;
    while left > 0 {
        let want = left.min(PART as u64) as usize;
        let n = f.read(&mut buf[..want]).ok()?;
        if n == 0 || !h.update(&buf[..n]) {
            return None;
        }
        left -= n as u64;
    }
    f.seek(SeekFrom::Start(0)).ok()?;
    h.finish()
}

fn set(b: &mut Batch, k: usize, state: &str, reason: Option<&str>) {
    b.items[k].state = state.into();
    b.items[k].reason = reason.map(str::to_string);
}

/// The writer's live check, as apply, undo and recover share it: a background run's stop at once,
/// and the site's Agents switch read again every `RECHECK` (still Change).
/// Once it has said stop it keeps saying so (`Check::closed`).
fn still_open(svc: &Services, site_id: &str, c: &Check) -> bool {
    if cli::run_stop() || c.closed.get() {
        return false;
    }
    if c.last.get().elapsed() < RECHECK {
        return true;
    }
    c.last.set(Instant::now());
    let open = cli::load(svc).ok().is_some_and(|s| s.sites.iter().any(|x| x.id == site_id && x.agents() == "change"));
    c.closed.set(!open);
    open
}

/// `still_open`'s memory: when it last read the switch, and whether it found it closed.
struct Check {
    last: std::cell::Cell<Instant>,
    closed: std::cell::Cell<bool>,
}

impl Check {
    fn new() -> Check {
        Check { last: std::cell::Cell::new(Instant::now()), closed: std::cell::Cell::new(false) }
    }
}

/// Why a writer's live check said stop: `stop <id>`, or the site closed to changes.
fn halted(what: &str) -> Failure {
    if cli::run_stop() {
        Failure::new("partial", format!("{what} was asked to stop (stop), so it stopped between two steps; what is done is recorded (recover settles anything left open).")).with_state("stopped")
    } else {
        Failure::refused(format!("The site was no longer open for changes, so {what} stopped between two steps."), "needs_window").with_detail("agents_off")
    }
}

/// `stop <id>` asked a background plan to end: nothing was planned.
fn plan_stopped() -> Failure {
    Failure::new("partial", "plan was asked to stop (stop), so nothing was planned.").with_state("stopped")
}

/// `stop <id>` asked a background apply to end: what is done is kept and recorded.
fn stopped() -> Failure {
    Failure::new("partial", "apply was asked to stop (stop), so it stopped before the next change; what is done is kept (plan again for the rest).").with_state("stopped")
}

/// A look at the server, or a kept copy's upload, that failed is no answer about row `path`, which
/// stays open: the row's reason, why `what` (undo, recover) says so, and whether it goes on with the
/// other rows (the server refused this one only).
fn unanswered(e: &Fail, what: &str, path: &str, keep: &dyn Fn() -> bool) -> (&'static str, Failure, bool) {
    match e {
        _ if matches!(e, Fail::Stopped) || !keep() => ("stopped", halted(what), false),
        Fail::App(a) if a.is_connection_error() => ("connection", Failure::new("partial", format!("The connection dropped, so {what} stopped; recover settles what is still open.")).with_detail(a.kind()), false),
        Fail::App(a) => ("server_error", Failure::new("partial", format!("The server refused a step for {path}, so it stays open: recover tries it again (recover --abandon gives the batch up).")).with_detail(a.kind()), true),
        _ => ("deadline", Failure::new("partial", format!("{what} did not finish within --max; recover settles what is still open (give it a longer --max).")).with_state("deadline"), false),
    }
}

fn record_stop() -> Failure {
    Failure::new("io", "The batch record could not be written, so apply stopped before the next change.").with_state("record")
}

/// A step's record before it runs: Err stops the batch.
fn step(b: &mut Batch, k: usize, state: &str, job: &Job) -> Result<(), Failure> {
    set(b, k, state, None);
    if write_batch(job.batches, b) { Ok(()) } else { Err(record_stop()) }
}

/// A change landed: its placed record (no-replace), then the row done.
fn landed(b: &mut Batch, k: usize, reason: Option<&str>, job: &Job) -> Result<(), Failure> {
    if !write_placed(job.svc, b, k) {
        return Err(Failure::new("io", "The record of what was placed could not be written, so apply stopped; recover the batch.").with_state("record"));
    }
    set(b, k, "done", reason);
    if write_batch(job.batches, b) { Ok(()) } else { Err(record_stop()) }
}

/// What a failed engine call means for the batch: the row's reason, and whether the batch stops.
fn failed(e: &Fail, still: bool) -> (&'static str, Option<Failure>) {
    match e {
        Fail::Deadline => ("deadline", Some(Failure::new("partial", "apply did not finish within --max; what is done is kept.").with_state("deadline"))),
        Fail::Stopped if cli::run_stop() => ("stopped", Some(stopped())),
        Fail::Stopped => ("site_closed", Some(Failure::refused("The site was no longer open for changes, so apply stopped.", "needs_window").with_detail("agents_off"))),
        Fail::App(AppError::NameTaken { .. }) => ("exists", None),
        Fail::App(_) if !still => ("changed", None),
        Fail::App(a) if a.is_connection_error() => ("connection", Some(Failure::new("partial", "The connection dropped, so apply stopped; recover settles what was left.").with_detail(a.kind()))),
        Fail::App(_) => ("server_error", None),
    }
}

/// The report hook of an upload: the batch's bytes and this file's.
fn reporter(job: &Job) -> (cli::Report, Arc<AtomicU64>, Arc<AtomicBool>, Arc<AtomicBool>) {
    let cancel = Arc::new(AtomicBool::new(false));
    let over = Arc::new(AtomicBool::new(false));
    let mine = Arc::new(AtomicU64::new(0));
    let base = job.sent.load(Ordering::Relaxed);
    let max = job.max_bytes;
    let report: cli::Report = {
        let (cancel, over, sent, mine) = (cancel.clone(), over.clone(), job.sent.clone(), mine.clone());
        Arc::new(move |done: u64| {
            mine.store(done, Ordering::Relaxed);
            sent.store(base + done, Ordering::Relaxed);
            if base + done > max {
                over.store(true, Ordering::Relaxed);
                cancel.store(true, Ordering::Relaxed);
            }
        })
    };
    (report, mine, cancel, over)
}

/// A NEW file the window's way (FTP, FTPS, SFTP without the link): `upload_from` under the final
/// name with `fresh` (SFTP creates exclusively, FTP looks right before STOR). A partial file under
/// the name is this batch's (the name was free and the create was its own) while it is no larger
/// than the bytes sent.
fn put_window(b: &mut Batch, k: usize, file: std::fs::File, planned: &(String, u64, u64), job: &Job) -> Result<(), Failure> {
    b.items[k].fresh = true;
    step(b, k, "uploading", job)?;
    let (report, mine, cancel, over) = reporter(job);
    let Ok(clone) = file.try_clone() else {
        set(b, k, "not_done", Some("local_error"));
        return if write_batch(job.batches, b) { Ok(()) } else { Err(record_stop()) };
    };
    let path = b.items[k].path.clone();
    let r = job.engine.upload(&path, clone, true, cancel, report, job.deadline, job.keep);
    b.items[k].sent = mine.load(Ordering::Relaxed);
    let still = local_facts(&file).as_ref() == Some(planned);
    let now = job.engine.stat(&path, job.deadline);
    match (&r, &now) {
        (Ok(()), Ok(Some(e))) if still && !e.is_dir && e.size == b.items[k].size => {
            b.items[k].final_size = e.size;
            b.items[k].final_mtime = e.modified;
            landed(b, k, None, job)
        }
        _ => {
            let (reason, halt) = match &r {
                Err(e) if over.load(Ordering::Relaxed) => ("max_bytes", failed(e, still).1.or(Some(Failure::new("partial", "The bytes sent reached the plan's --max-bytes, so apply stopped.").with_state("max_bytes")))),
                Err(e) => failed(e, still),
                Ok(()) => (if still { "server_error" } else { "changed" }, None),
            };
            if reason == "exists" {
                set(b, k, "not_done", Some("exists"));
            } else {
                match &now {
                    Ok(None) => set(b, k, "not_done", Some(reason)),
                    Ok(Some(e)) if !e.is_dir && e.size <= b.items[k].sent.max(if r.is_ok() { e.size } else { 0 }) && job.engine.remove(&path, e, job.deadline).is_ok() => set(b, k, "not_done", Some(reason)),
                    Ok(Some(_)) => set(b, k, "left_alone", Some(reason)),
                    Err(_) => set(b, k, "uploading", Some(reason)),
                }
            }
            if !write_batch(job.batches, b) {
                return Err(record_stop());
            }
            halt.map_or(Ok(()), Err)
        }
    }
}

/// An existing file overwritten the window's way (`upload_from` without `fresh`: SFTP truncates in
/// place, FTP's STOR replaces), only while the server still shows what the plan saw, after its old
/// bytes are kept in the own folder (the undo; recover puts them back after a kill).
fn put_replace(b: &mut Batch, k: usize, file: std::fs::File, planned: &(String, u64, u64), job: &Job) -> Result<(), Failure> {
    let path = b.items[k].path.clone();
    let seen = b.items[k].seen.clone().unwrap_or_default();
    match job.engine.stat(&path, job.deadline) {
        Ok(Some(e)) if seen.still(&e) && !e.is_dir => {}
        Ok(_) => {
            set(b, k, "not_done", Some("changed"));
            return if write_batch(job.batches, b) { Ok(()) } else { Err(record_stop()) };
        }
        Err(e) => {
            let (reason, halt) = failed(&e, true);
            set(b, k, "not_done", Some(reason));
            let _ = write_batch(job.batches, b);
            return halt.map_or(Ok(()), Err);
        }
    }
    // The kept copy needs room on the drive of VibeFTP's data folder (with 512 MB to spare).
    if let Ok(f) = own(job.svc, "kept")
        && let Some(free) = (job.svc.free)(f.path())
        && free < seen.size.saturating_add(512 << 20)
    {
        set(b, k, "not_done", Some("disk_space"));
        return if write_batch(job.batches, b) { Ok(()) } else { Err(record_stop()) };
    }
    // The kept copy: the old file downloaded, bound to its size and time.
    let kept = kept_name(&b.id, k);
    let Some(old_hash) = keep_copy(job, &path, &seen, &kept) else {
        set(b, k, "not_done", Some("kept_copy"));
        return if write_batch(job.batches, b) { Ok(()) } else { Err(record_stop()) };
    };
    // resume: the server file must be the start of the local one (its kept copy against the local
    // file's first bytes, nothing sent): else appending would make a file that is neither.
    if b.items[k].action == "resume" {
        let mut local = match file.try_clone() {
            Ok(f) => f,
            Err(_) => {
                set(b, k, "not_done", Some("local_error"));
                return if write_batch(job.batches, b) { Ok(()) } else { Err(record_stop()) };
            }
        };
        if hash_file(&mut local, seen.size).as_deref() != Some(old_hash.as_str()) {
            set(b, k, "not_done", Some("not_prefix"));
            return if write_batch(job.batches, b) { Ok(()) } else { Err(record_stop()) };
        }
    }
    b.items[k].kept = kept;
    b.items[k].old_hash = old_hash;
    b.items[k].old_size = seen.size;
    b.items[k].old_mtime = seen.mtime;
    step(b, k, "replacing", job)?;
    dev_pause("after_kept");
    let (report, mine, cancel, _over) = reporter(job);
    let Ok(clone) = file.try_clone() else {
        set(b, k, "not_done", Some("local_error"));
        return if write_batch(job.batches, b) { Ok(()) } else { Err(record_stop()) };
    };
    // resume (the window's Resume): the server file goes on from the length the plan saw, only
    // while it is still that long; else the window's overwrite.
    let r = if b.items[k].action == "resume" {
        // The engine reports the position in the file (from the offset on): the bytes sent are
        // what lies past it.
        let offset = seen.size;
        let sent_only: cli::Report = Arc::new(move |at: u64| report(at.saturating_sub(offset)));
        job.engine.resume(&path, clone, offset, cancel, sent_only, job.deadline, job.keep)
    } else {
        job.engine.upload(&path, clone, false, cancel, report, job.deadline, job.keep)
    };
    b.items[k].sent = mine.load(Ordering::Relaxed);
    let still = local_facts(&file).as_ref() == Some(planned);
    let now = job.engine.stat(&path, job.deadline);
    match (&r, &now) {
        (Ok(()), Ok(Some(e))) if still && !e.is_dir && e.size == b.items[k].size => {
            b.items[k].final_size = e.size;
            b.items[k].final_mtime = e.modified;
            landed(b, k, None, job)
        }
        _ => {
            let (reason, halt) = match &r {
                Err(e) => failed(e, still),
                Ok(()) => (if still { "server_error" } else { "changed" }, None),
            };
            // Even on a live connection another writer may have replaced the failed upload.
            let restored = halt.is_none() && job.engine.lstat(&path, job.deadline).is_ok_and(|now| {
                let prefix = |n| if still { hash_file(&mut file.try_clone().ok()?, n) } else { None };
                matches!(recover_kept(job, b, k, now.as_ref(), prefix), Ok(("not_done", _)))
            });
            if restored {
                set(b, k, "not_done", Some(reason));
            } else {
                b.items[k].reason = Some(reason.into());
            }
            if !write_batch(job.batches, b) {
                return Err(record_stop());
            }
            halt.map_or(Ok(()), Err)
        }
    }
}

/// The old file at `path` downloaded into the own folder as `kept`, proved to be what `seen` says
/// while it came down; its SHA-256.
fn keep_copy(job: &Job, path: &str, seen: &Seen, kept: &str) -> Option<String> {
    let f = own(job.svc, "kept").ok()?;
    let _ = guard::delete_at(f.held(), OsStr::new(kept));
    let file = guard::create_new_at(f.held(), OsStr::new(kept)).ok()?;
    let cancel = Arc::new(AtomicBool::new(false));
    job.engine.download(path, file, 0, Some(seen.size), Some((seen.size, seen.mtime)), cancel, Arc::new(|_| {}), job.deadline, &|| true).ok()?;
    let mut file = guard::open_at(f.held(), OsStr::new(kept)).ok()?;
    hash_file(&mut file, seen.size)
}

/// The kept copy of item `k` put back over the server file (the window's overwrite), proved by its
/// hash first. Err(None): the kept copy itself is missing or damaged, nothing was sent; Err(Some):
/// its upload began and failed, so the server file may be partly the old one.
fn restore_kept(job: &Job, b: &Batch, k: usize) -> Result<(), Option<Fail>> {
    let i = &b.items[k];
    restore_kept_to(job, b, k, &i.path, false)
}

/// The kept copy of item `k` put at `target` (`fresh`: the name is free; never replaces).
fn restore_kept_to(job: &Job, b: &Batch, k: usize, target: &str, fresh: bool) -> Result<(), Option<Fail>> {
    let i = &b.items[k];
    let f = own(job.svc, "kept").map_err(|_| None)?;
    let mut file = guard::open_at(f.held(), OsStr::new(&i.kept)).map_err(|_| None)?;
    if hash_file(&mut file, i.old_size).as_deref() != Some(i.old_hash.as_str()) {
        return Err(None);
    }
    let (report, _mine, cancel, _over) = reporter(job);
    job.engine.upload(target, file, fresh, cancel, report, job.deadline, job.keep).map_err(Some)?;
    match job.engine.stat(target, job.deadline) {
        Ok(Some(e)) if e.size == i.old_size => Ok(()),
        Ok(_) => Err(Some(Fail::App(AppError::Msg("the file is not as long as what was sent".into())))),
        Err(e) => Err(Some(e)),
    }
}

/// mkdir, delete, rename, chmod: the window's engine operation for the row, its record before it.
fn remote_step(b: &mut Batch, k: usize, job: &Job) -> Result<(), Failure> {
    let i = b.items[k].clone();
    let (state, r) = match i.action.as_str() {
        "mkdir" => ("making", None),
        "delete" => ("deleting", None),
        "rename" => ("renaming", None),
        "chmod" => ("chmodding", None),
        _ => ("not_done", Some("odd_name")),
    };
    if let Some(r) = r {
        set(b, k, "not_done", Some(r));
        return if write_batch(job.batches, b) { Ok(()) } else { Err(record_stop()) };
    }
    let seen = i.seen.clone().unwrap_or_default();
    // A rename that replaces a file keeps that file first, as an overwrite does (undo puts it
    // back), unless the plan said --no-keep; a copy that cannot be made refuses the row.
    if i.action == "rename"
        && let Some(target) = i.to_seen.clone()
        && !job.no_keep
    {
        let why = if target.is_dir || target.is_link {
            Some("kept_copy_folder")
        } else if target.size > job.max_bytes {
            Some("kept_copy_too_big")
        } else {
            let kept = kept_name(&b.id, k);
            match keep_copy(job, &i.to, &target, &kept) {
                Some(h) => {
                    b.items[k].kept = kept;
                    b.items[k].old_hash = h;
                    b.items[k].old_size = target.size;
                    b.items[k].old_mtime = target.mtime;
                    None
                }
                None => Some("kept_copy"),
            }
        };
        if let Some(w) = why {
            set(b, k, "not_done", Some(w));
            return if write_batch(job.batches, b) { Ok(()) } else { Err(record_stop()) };
        }
    }
    if i.action == "delete" && seen.is_dir && !seen.is_link {
        b.items[k].planned_items = count_tree(job.engine, &i.path, job.deadline).unwrap_or(0);
    }
    step(b, k, state, job)?;
    let res = match i.action.as_str() {
        "mkdir" => job.engine.mkdir(&i.path, job.deadline),
        "delete" => job.engine.delete(&i.path, seen.is_dir && !seen.is_link, &seen.entry(&i.path), job.deadline),
        "rename" => {
            let replace = i.to_seen.as_ref().map(|s| s.entry(&i.to));
            job.engine.rename(&i.path, &i.to, replace.as_ref(), job.deadline)
        }
        _ => job.engine.chmod(&i.path, i.mode_new.unwrap_or(0o644), job.deadline),
    };
    dev_pause("after_remote_step");
    match res {
        Ok(()) => landed(b, k, if i.action == "rename" && i.to_seen.is_some() && job.no_keep { Some("replaced_gone") } else { None }, job),
        Err(e) => {
            let (reason, halt) = failed(&e, true);
            // A dropped link: the step may have landed; recover looks.
            if halt.is_none() {
                set(b, k, "not_done", Some(reason));
            } else {
                b.items[k].reason = Some(reason.into());
            }
            if !write_batch(job.batches, b) {
                return Err(record_stop());
            }
            halt.map_or(Ok(()), Err)
        }
    }
}

/// A NEW file by temp and link (SFTP that advertised `hardlink@openssh.com`): exclusive temp,
/// exactly the planned bytes, its size checked, the local file proved unchanged, the link (a lost
/// reply proved by a re-download's hash), the temp removed.
fn put_linked(b: &mut Batch, k: usize, file: std::fs::File, planned: &(String, u64, u64), job: &Job) -> Result<(), Failure> {
    let (engine, deadline) = (job.engine, job.deadline);
    let (dir, _) = split_remote(&b.items[k].path);
    let temp_path = join_remote(&dir, &b.items[k].temp);
    let final_path = b.items[k].path.clone();
    step(b, k, "uploading", job)?;
    let (report, mine, cancel, over) = reporter(job);
    let Ok(clone) = file.try_clone() else {
        set(b, k, "not_done", Some("local_error"));
        return if write_batch(job.batches, b) { Ok(()) } else { Err(record_stop()) };
    };
    let size = b.items[k].size;
    let put = engine.put_new(&temp_path, clone, size, cancel, report, deadline, job.keep);
    b.items[k].sent = match &put {
        Ok(n) => *n,
        Err(_) => mine.load(Ordering::Relaxed),
    };
    let still = local_facts(&file).as_ref() == Some(planned);
    let temp_now = engine.stat(&temp_path, deadline);
    let temp_entry = match &temp_now {
        Ok(Some(e)) if !e.is_dir && !e.is_link => Some(e.clone()),
        _ => None,
    };
    let sent_here = b.items[k].sent;
    let settle_temp = |b: &mut Batch, reason: &str| {
        let gone = match &temp_now {
            Ok(None) => Some(true),
            Ok(Some(e)) if !e.is_dir && !e.is_link && e.size <= sent_here => engine.remove(&temp_path, e, deadline).is_ok().then_some(true),
            Ok(Some(_)) => Some(false),
            Err(_) => None,
        };
        match gone {
            Some(true) => set(b, k, "not_done", Some(reason)),
            Some(false) => set(b, k, "left_alone", Some("temp_changed")),
            None => set(b, k, "uploading", Some(reason)),
        }
    };
    match put {
        Ok(n) if n == size && still && temp_entry.as_ref().is_some_and(|e| e.size == n) => {}
        Ok(_) => {
            settle_temp(b, if still { "server_error" } else { "changed" });
            let _ = write_batch(job.batches, b);
            return Ok(());
        }
        Err(e) => {
            let (reason, halt) = match &e {
                Fail::App(AppError::NotSafe(_)) => ("no_safe_write", Some(Failure::refused("This server will not make a file exclusively, so apply stopped.", "needs_window").with_detail("no_safe_write"))),
                Fail::App(_) if over.load(Ordering::Relaxed) => ("max_bytes", Some(Failure::new("partial", "The bytes sent reached the plan's --max-bytes, so apply stopped.").with_state("max_bytes"))),
                e => failed(e, still),
            };
            if reason == "exists" {
                set(b, k, "not_done", Some(reason));
            } else {
                settle_temp(b, reason);
            }
            let _ = write_batch(job.batches, b);
            return halt.map_or(Ok(()), Err);
        }
    }
    let temp_e = temp_entry.expect("checked above");
    b.items[k].temp_mtime = temp_e.modified;
    step(b, k, "uploaded", job)?;
    dev_pause("after_temp");
    step(b, k, "linking", job)?;
    let linked = engine.link(&temp_path, &final_path, deadline);
    let lost = match &linked {
        Err(Fail::App(a)) => a.is_connection_error(),
        Err(_) => true,
        Ok(_) => false,
    };
    let final_now = engine.stat(&final_path, deadline);
    let plain = |f: &Entry| !f.is_dir && !f.is_link;
    match (&linked, &final_now) {
        (Ok(true), Ok(Some(f))) if plain(f) && f.size == temp_e.size && f.modified == temp_e.modified => placed(b, k, f, &temp_path, &temp_e, job),
        (Ok(false), _) => {
            let _ = engine.remove(&temp_path, &temp_e, deadline);
            set(b, k, "not_done", Some("no_safe_rename"));
            let _ = write_batch(job.batches, b);
            Err(Failure::refused("The server stopped offering a safe rename, so apply stopped.", "needs_window").with_detail("no_safe_rename"))
        }
        (Err(_), _) if !lost => {
            let _ = engine.remove(&temp_path, &temp_e, deadline);
            match final_now {
                Ok(Some(_)) => set(b, k, "exists", Some("exists")),
                _ => set(b, k, "not_done", Some("server_error")),
            }
            let _ = write_batch(job.batches, b);
            Ok(())
        }
        // The reply was lost, or the name shows other facts: proved only by a re-download's hash.
        _ => {
            let proved = match &final_now {
                Ok(Some(f)) if plain(f) && f.size == b.items[k].size && f.size <= job.max_bytes => remote_hash(engine, &final_path, f.size, job.svc, deadline).ok().flatten().as_deref() == Some(b.items[k].hash.as_str()),
                _ => false,
            };
            if proved && let Ok(Some(f)) = &final_now {
                return placed(b, k, f, &temp_path, &temp_e, job);
            }
            set(b, k, "linking", Some("unproved"));
            if !write_batch(job.batches, b) {
                return Err(record_stop());
            }
            if lost { Err(Failure::new("partial", "The link's reply was lost, so apply stopped; recover settles the file by the server's listing.").with_state("batch_open")) } else { Ok(()) }
        }
    }
}

/// The final name proved to be this batch's file: its facts and placed record written (before the
/// temp goes), then the temp name removed while it is still this batch's file.
fn placed(b: &mut Batch, k: usize, f: &Entry, temp_path: &str, temp_e: &Entry, job: &Job) -> Result<(), Failure> {
    b.items[k].final_size = f.size;
    b.items[k].final_mtime = f.modified;
    if !write_placed(job.svc, b, k) {
        return Err(Failure::new("io", "The record of what was placed could not be written, so apply stopped; recover the batch.").with_state("record"));
    }
    step(b, k, "placed", job)?;
    dev_pause("after_link");
    let removed = job.engine.stat(temp_path, job.deadline).ok().flatten().filter(|t| t.size == temp_e.size && t.modified == temp_e.modified).map(|t| job.engine.remove(temp_path, &t, job.deadline).is_ok());
    set(b, k, "done", if removed == Some(true) { None } else { Some("temp_left") });
    if write_batch(job.batches, b) { Ok(()) } else { Err(record_stop()) }
}

/// The batches still `open`, read as records (unsound ones left out).
fn open_batches(f: &guard::OwnFolder) -> Vec<Batch> {
    let Ok(list) = f.list(100_000) else { return Vec::new() };
    list.entries
        .iter()
        .filter_map(|e| e.name.to_str()?.strip_suffix(".json").filter(|s| is_id(s, 'b')).map(str::to_string))
        .filter_map(|id| read_batch(f, &id).ok())
        .filter(|b| b.state == "open")
        .collect()
}

// ---------- recover ----------

pub(crate) fn recover(id: &str, max: Duration, abandon: bool, call: &Call, svc: &Services) -> Outcome<J> {
    let r = if abandon { abandon_inner(id, call, svc) } else { recover_inner(id, max, call, svc) };
    match r {
        Ok(o) => o,
        Err(f) => Outcome::fail(f),
    }
}

/// `recover --abandon`: contacts nothing; an open batch whose owner is gone is marked abandoned
/// (the site is free for apply again) and the temporary names it may have left are listed.
fn abandon_inner(id: &str, call: &Call, svc: &Services) -> Result<Outcome<J>, Failure> {
    let batches = own(svc, "batches")?;
    let mut b = read_batch(&batches, id)?;
    if b.state != "open" {
        let r = J::result("The batch is not open; there is nothing to abandon.", vec![("batch", J::from(b.id.as_str())), ("state", J::from(b.state.as_str()))]);
        return Ok(Outcome::ok(r));
    }
    if owner_alive(&b) {
        return Err(Failure::new("busy", "The batch's own apply or undo is still running, so it was left alone.").with_state("batch_open"));
    }
    let temps: Vec<J> = b.items.iter().filter(|i| !i.temp.is_empty() && (OPEN_STATES.contains(&i.state.as_str()) || i.state == "left_alone")).map(|i| J::from(join_remote(&split_remote(&i.path).0, &i.temp))).collect();
    let unsettled: Vec<J> = b.items.iter().filter(|i| OPEN_STATES.contains(&i.state.as_str())).map(|i| J::from(i.path.as_str())).collect();
    b.state = "abandoned".into();
    if !write_batch(&batches, &b) {
        return Err(Failure::new("io", "The batch record could not be written, so it was not abandoned.").with_state("record"));
    }
    let summary = format!("Abandoned the batch without contacting the server; {} row{} were not settled and {} temporary name{} may remain on the server.", unsettled.len(), if unsettled.len() == 1 { "" } else { "s" }, temps.len(), if temps.len() == 1 { "" } else { "s" });
    let mut r = J::result(summary, vec![("batch", J::from(b.id.as_str())), ("state", J::from("abandoned"))]);
    r.set("unsettled", J::Arr(unsettled));
    core::put_list(&mut r, call.parsed(), "temps", temps);
    Ok(Outcome::ok(r))
}

/// A partial overwrite can be proved only while the planned source is still available and intact.
fn planned_prefix(plan: &PlanFile, i: &BatchItem, size: u64, protected: &guard::Protected) -> Option<String> {
    let row = plan.rows.iter().find(|r| row_path(plan, r) == i.path)?;
    let folder = guard::check_path(Path::new(&row.folder), Path::new(""), &guard::NoPlaces).ok()?;
    if protected.refuses(&folder).is_some() || guard::inside(&folder, protected.own()).unwrap_or(true) {
        return None;
    }
    let walked = guard::walk(&folder, PERSON).ok()?;
    if !walked.is_folder() {
        return None;
    }
    let mut file = guard::open_at(walked.folder()?, OsStr::new(&split_remote(&i.path).1)).ok()?;
    if local_facts(&file)? != (row.id.clone(), row.size, row.mtime) || hash_file(&mut file, row.size)? != i.hash {
        return None;
    }
    hash_file(&mut file, size)
}

/// The kept copy proves what to send, not what is safe to replace. Check the live bytes against
/// the upload or an interrupted restore. A missing name can be filled without replacing a file.
/// An error without a transfer failure means the rollback could not be journaled.
fn recover_kept(job: &Job, b: &mut Batch, k: usize, now: Option<&Entry>, prefix: impl FnOnce(u64) -> Option<String>) -> Result<(&'static str, Option<&'static str>), Option<Fail>> {
    let i = &b.items[k];
    let target = if i.action == "rename" { &i.to } else { &i.path };
    let applying = matches!(i.state.as_str(), "replacing" | "rolling_back");
    let settled = if applying { "not_done" } else { "undone" };
    let unproved = ("left_alone", Some("unproved"));
    if !applying && !read_placed(job.svc, b, k).is_some_and(|p| p.kept_hash == i.old_hash && p.hash == i.hash) {
        return Ok(("left_alone", Some("damaged")));
    }
    if let Some(f) = now {
        if f.is_dir || f.is_link || f.size > RECOVER_PROVE_BYTES || f.size > i.size.max(i.old_size) {
            return Ok(unproved);
        }
        let Some(hash) = remote_hash(job.engine, target, f.size, job.svc, job.deadline).map_err(Some)? else { return Ok(unproved) };
        if f.size == i.old_size && hash == i.old_hash {
            return Ok((settled, Some(if applying { "unchanged" } else { "restored" })));
        }
        let sent = f.size == i.size && hash == i.hash;
        if !applying && sent {
            return Ok(("done", Some("undo_interrupted")));
        }
        let partial = || {
            let kept = own(job.svc, "kept").ok()?;
            let mut file = guard::open_at(kept.held(), OsStr::new(&i.kept)).ok()?;
            hash_file(&mut file, f.size)
        };
        // An empty file has nothing to lose: the server cleared it and the first byte never came.
        let matches = sent || f.size == 0 || (
            i.state != "replacing" && f.size < i.old_size && partial().as_ref() == Some(&hash)
            || applying && f.size < i.size && prefix(f.size).as_ref() == Some(&hash)
        );
        if !matches {
            return Ok(unproved);
        }
    }
    // A shorter edit of the previous version is not evidence of our upload.
    // Only a rollback recorded before its first byte can leave a prefix of the backup.
    if i.state == "replacing" {
        set(b, k, "rolling_back", None);
        if !write_batch(job.batches, b) {
            set(b, k, "replacing", None);
            return Err(None);
        }
    }
    let i = &b.items[k];
    let target = if i.action == "rename" { &i.to } else { &i.path };
    match restore_kept_to(job, b, k, target, now.is_none()) {
        Ok(()) => Ok((settled, Some("restored"))),
        Err(None) => Ok(("left_alone", Some("kept_copy"))),
        Err(e @ Some(_)) => Err(e),
    }
}

/// The original name is back. Save that step before uploading the file it replaced.
fn restoring_rename(b: &mut Batch, k: usize, job: &Job) -> Result<(), Failure> {
    set(b, k, "restoring", None);
    if !write_batch(job.batches, b) {
        return Err(Failure::new("io", "The name is back but the batch record could not be written. Run recover to restore the other file.").with_state("record"));
    }
    dev_pause("undo_after_rename");
    Ok(())
}

fn recover_inner(id: &str, max: Duration, call: &Call, svc: &Services) -> Result<Outcome<J>, Failure> {
    let deadline = Instant::now() + max;
    cli::run_note("recovering", 0, 0, 0, 0);
    let batches = own(svc, "batches")?;
    let mut b = read_batch(&batches, id)?;
    let plan = bound_plan(svc, &b)?;
    let sweep = |i: &BatchItem| i.state == "left_alone" && !i.temp.is_empty();
    if b.state != "open" && (b.state == "abandoned" || !b.items.iter().any(sweep)) {
        let r = J::result("The batch is settled already; nothing to recover.", vec![("batch", J::from(b.id.as_str())), ("state", J::from(b.state.as_str()))]);
        return Ok(Outcome::ok(r));
    }
    if b.state == "open" && owner_alive(&b) {
        return Err(Failure::new("busy", "The batch's own apply is still running, so it was left alone.").with_state("batch_open"));
    }
    let site = writer_site(svc, &b.site, &b.server, "recover")?;
    let _writer = writer_lock(svc, &site)?;
    let open = connect_writer(svc, &site, "recover", deadline)?;
    let engine = open.engine.as_ref();
    let sent = Arc::new(AtomicU64::new(0));
    let check = Check::new();
    let keep = || still_open(svc, &site.id, &check);
    let job = Job { engine, batches: &batches, sent: &sent, max_bytes: u64::MAX, deadline, keep: &keep, svc, link: false, no_keep: false };
    let mut rows = Vec::new();
    let mut stop: Option<Failure> = None;
    for k in 0..b.items.len() {
        let i = b.items[k].clone();
        if !sweep(&i) && !OPEN_STATES.contains(&i.state.as_str()) && i.state != "pending" {
            continue;
        }
        // Between rows: stop and the Agents switch. What is not settled yet stays as it was (the
        // batch stays open), for the next recover.
        if !keep() {
            stop = Some(halted("recover"));
            break;
        }
        let dir = split_remote(&i.path).0;
        let temp_path = join_remote(&dir, &i.temp);
        // What the row's state asks about. A look that fails is not "nothing there": the row stays.
        let st = |p: &str| engine.lstat(p, deadline);
        let pending = i.state == "pending";
        let by_temp = sweep(&i) || (matches!(i.state.as_str(), "uploading" | "uploaded") && !i.temp.is_empty());
        let looks = || -> Result<_, Fail> {
            let temp = if i.temp.is_empty() || pending { None } else { st(&temp_path)?.filter(|t| !t.is_dir && !t.is_link) };
            let fin = if by_temp || pending { None } else { st(&i.path)? };
            let to = if i.action == "rename" && !pending { st(&i.to)? } else { None };
            Ok((temp, fin, to))
        };
        let (temp, fin, to) = match looks() {
            Ok(l) => l,
            Err(e) => {
                let (_, why, on) = unanswered(&e, "recover", &i.path, &keep);
                stop.get_or_insert(why);
                if on { continue } else { break }
            }
        };
        let mut cut: Option<Fail> = None;
        let ours_temp = |t: &Entry| t.size == i.size && t.modified == i.temp_mtime;
        let mut counts: Option<(u64, u64)> = None;
        let outcome: (&str, Option<&str>) = if sweep(&i) {
            match temp {
                Some(t) if t.size <= i.sent && engine.remove(&temp_path, &t, deadline).is_ok() => ("not_done", Some("temp_removed")),
                Some(_) => continue,
                None => ("not_done", Some("temp_gone")),
            }
        } else {
            match (i.state.as_str(), i.temp.is_empty()) {
                ("pending", _) => ("not_done", Some("interrupted")),
                ("uploading" | "uploaded", false) => match temp {
                    Some(t) if t.size <= if i.state == "uploaded" || i.sent > 0 { i.sent } else { i.size } => {
                        if engine.remove(&temp_path, &t, deadline).is_ok() { ("not_done", Some("interrupted")) } else { ("left_alone", Some("temp_left")) }
                    }
                    Some(_) => ("left_alone", Some("temp_changed")),
                    None => ("not_done", Some("interrupted")),
                },
                // The window's way: a partial under the final name, this batch's while the name was
                // free when it began and the file is no larger than the planned size.
                ("uploading", true) => match fin {
                    Some(f) if i.fresh && !f.is_dir && f.size <= i.size => {
                        if engine.remove(&i.path, &f, deadline).is_ok() { ("not_done", Some("interrupted")) } else { ("left_alone", Some("partial_left")) }
                    }
                    Some(_) => ("left_alone", Some("unproved")),
                    None => ("not_done", Some("interrupted")),
                },
                ("replacing" | "rolling_back" | "undoing", _) if matches!(i.action.as_str(), "replace" | "resume") => {
                    match recover_kept(&job, &mut b, k, fin.as_ref(), |n| planned_prefix(&plan, &i, n, &call.world.protected)) {
                        Ok(outcome) => outcome,
                        Err(Some(e)) => {
                            cut = Some(e);
                            ("left_alone", None)
                        }
                        Err(None) => {
                            stop = Some(Failure::new("io", "The rollback could not be recorded, so recovery stopped before restoring the file.").with_state("record"));
                            break;
                        }
                    }
                }
                ("linking", _) => {
                    let verdict = fin.as_ref().map(|f| {
                        if f.is_dir || f.is_link || f.size != i.size {
                            Some(false)
                        } else if f.size > RECOVER_PROVE_BYTES {
                            None
                        } else {
                            let hash = remote_hash(engine, &i.path, f.size, svc, deadline).ok().flatten();
                            if hash.is_none() {
                                cut = st(&i.path).err();
                            }
                            hash.map(|h| h == i.hash)
                        }
                    });
                    match (temp, &fin, verdict) {
                        (t, Some(f), Some(Some(true))) => {
                            b.items[k].final_size = f.size;
                            b.items[k].final_mtime = f.modified;
                            if !write_placed(svc, &b, k) {
                                ("left_alone", Some("record"))
                            } else {
                                match t {
                                    Some(t) if ours_temp(&t) && engine.remove(&temp_path, &t, deadline).is_ok() => ("done", None),
                                    _ => ("done", Some("temp_left")),
                                }
                            }
                        }
                        (Some(t), Some(_), Some(Some(false))) if ours_temp(&t) => {
                            if engine.remove(&temp_path, &t, deadline).is_ok() { ("exists", Some("exists")) } else { ("left_alone", Some("temp_left")) }
                        }
                        (None, Some(_), Some(Some(false))) => ("exists", Some("exists")),
                        (_, Some(_), _) => ("left_alone", Some("unproved")),
                        (Some(t), None, _) if ours_temp(&t) => {
                            if engine.remove(&temp_path, &t, deadline).is_ok() { ("not_done", Some("interrupted")) } else { ("left_alone", Some("temp_left")) }
                        }
                        (Some(_), None, _) => ("left_alone", Some("temp_changed")),
                        (None, None, _) => ("not_done", Some("interrupted")),
                    }
                }
                ("placed", _) => {
                    let still = |f: &Entry| !f.is_dir && !f.is_link && f.size == i.final_size && f.modified == i.final_mtime;
                    match (temp, &fin) {
                        (Some(t), Some(f)) if still(f) && ours_temp(&t) => {
                            if engine.remove(&temp_path, &t, deadline).is_ok() { ("done", None) } else { ("done", Some("temp_left")) }
                        }
                        (_, Some(f)) if still(f) => ("done", None),
                        (_, Some(_)) => ("left_alone", Some("changed")),
                        (_, None) => ("not_done", Some("gone")),
                    }
                }
                ("making", _) => match &fin {
                    Some(f) if f.is_dir && !f.is_link => {
                        if write_placed(svc, &b, k) { ("done", None) } else { ("left_alone", Some("record")) }
                    }
                    _ => ("not_done", Some("interrupted")),
                },
                ("deleting", _) => match &fin {
                    None => {
                        if write_placed(svc, &b, k) { ("done", None) } else { ("left_alone", Some("record")) }
                    }
                    Some(f) if f.is_dir && i.planned_items > 0 => {
                        let left = count_tree(engine, &i.path, deadline);
                        if left.is_none() {
                            cut = st(&i.path).err();
                        }
                        let left = left.unwrap_or(i.planned_items);
                        counts = Some((i.planned_items, left));
                        if left < i.planned_items { ("not_done", Some("partly_deleted")) } else { ("not_done", Some("interrupted")) }
                    }
                    Some(_) => ("not_done", Some("interrupted")),
                },
                ("renaming", _) => match (&fin, &to) {
                    (None, Some(_)) => {
                        if write_placed(svc, &b, k) { ("done", None) } else { ("left_alone", Some("record")) }
                    }
                    (Some(_), None) => ("not_done", Some("interrupted")),
                    _ => ("left_alone", Some("unproved")),
                },
                ("chmodding", _) => match &fin {
                    Some(f) if f.mode.map(|m| m & 0o7777) == i.mode_new => {
                        if write_placed(svc, &b, k) { ("done", None) } else { ("left_alone", Some("record")) }
                    }
                    _ => ("not_done", Some("interrupted")),
                },
                // The reverse rename can also land just before its reply or record is lost.
                ("undoing" | "restoring", _) if i.action == "rename" && i.to_seen.is_some() && !plan.no_keep && (i.state == "restoring" || fin.is_some()) => {
                    if !fin.as_ref().is_some_and(|f| i.seen.as_ref().is_some_and(|s| s.still(f))) {
                        ("left_alone", Some("unproved"))
                    } else {
                        if i.state == "undoing" && let Err(e) = restoring_rename(&mut b, k, &job) {
                            stop = Some(e);
                            break;
                        }
                        recover_kept(&job, &mut b, k, to.as_ref(), |_| None).unwrap_or_else(|e| {
                            cut = e;
                            ("left_alone", None)
                        })
                    }
                }
                ("undoing", _) => undo_settled(&i, fin.as_ref(), to.as_ref()),
                _ => ("left_alone", Some("unknown_state")),
            }
        };
        if let Some(e) = cut {
            let (_, why, on) = unanswered(&e, "recover", &i.path, &keep);
            stop.get_or_insert(why);
            if on { continue } else { break }
        }
        set(&mut b, k, outcome.0, outcome.1);
        let mut row = obj! { "remote" => i.path.as_str(), "state" => outcome.0, "reason" => outcome.1, "planned_items" => counts.map(|c| c.0), "remaining_items" => counts.map(|c| c.1) };
        if outcome.0 == "left_alone" && !i.kept.is_empty() {
            row.set("kept", shown_of(&svc.paths.local_data.join("cli").join("kept").join(&i.kept)));
            if i.action == "rename" {
                stop.get_or_insert_with(|| Failure::new("partial", "The replaced file could not be restored. The row gives the path to the kept copy."));
            }
        }
        rows.push(row);
    }
    // Stopped part-way: what is not settled stays open, for the next recover.
    b.state = if b.items.iter().any(|i| OPEN_STATES.contains(&i.state.as_str()) || i.state == "pending") {
        "open".into()
    } else if b.items.iter().all(|i| i.state == "undone") {
        "undone".into()
    } else {
        "done".into()
    };
    let recorded = write_batch(&batches, &b);
    engine.disconnect();
    let left = rows.iter().filter(|r| r.get("state").and_then(J::as_str) == Some("left_alone")).count();
    let summary = format!("{}Settled {} row{} of the batch by the server's listing; {left} left alone (not proved to be this batch's).", if stop.is_some() { "recover stopped: " } else { "" }, rows.len(), if rows.len() == 1 { "" } else { "s" });
    let mut r = J::result(summary, vec![("batch", J::from(b.id.as_str()))]);
    core::put_list(&mut r, call.parsed(), "rows", rows);
    let error = if !recorded { Some(Failure::new("io", "The settled batch could not be written.").with_state("record")) } else { stop };
    Ok(Outcome { result: Some(r), error })
}

/// An undo interrupted on a row: what the server shows now says whether it landed.
fn undo_settled(i: &BatchItem, fin: Option<&Entry>, to: Option<&Entry>) -> (&'static str, Option<&'static str>) {
    let landed = match i.action.as_str() {
        "put" | "mkdir" => fin.is_none(),
        "rename" => fin.is_some() && to.is_none(),
        "chmod" => fin.is_some_and(|f| f.mode.map(|m| m & 0o7777) == i.mode_old.map(|m| m & 0o7777)),
        _ => false,
    };
    if landed { ("undone", None) } else { ("done", Some("undo_interrupted")) }
}

// ---------- undo ----------

pub(crate) fn undo(id: &str, max: Duration, max_bytes: u64, call: &Call, svc: &Services) -> Outcome<J> {
    match undo_inner(id, max, max_bytes, call, svc) {
        Ok(o) => o,
        Err(f) => Outcome::fail(f),
    }
}

/// SHA-256 of the remote file as it is now: downloaded into a part file of the own folder (made new
/// by its handle), read back in parts, then deleted. Err when the download failed; None when it
/// could not be hashed here, or was not `size` long.
fn remote_hash(engine: &dyn Engine, path: &str, size: u64, svc: &Services, deadline: Instant) -> Result<Option<String>, Fail> {
    let Ok(f) = own(svc, "proof") else { return Ok(None) };
    let name = format!("{}.part", random_hex());
    let Ok(file) = guard::create_new_at(f.held(), OsStr::new(&name)) else { return Ok(None) };
    let cancel = Arc::new(AtomicBool::new(false));
    let got = engine.download(path, file, 0, Some(size), None, cancel, Arc::new(|_| {}), deadline, &|| true);
    let Some(mut h) = Sha256::new() else { return Ok(None) };
    let mut ok = got.is_ok();
    let mut at = 0u64;
    let mut seen = None;
    while ok {
        match guard::read_part_at(f.held(), OsStr::new(&name), at, PART, seen.as_ref()) {
            Ok(guard::Part::Read(b, stamp)) => {
                if b.is_empty() {
                    break;
                }
                at += b.len() as u64;
                ok = h.update(&b);
                seen = Some(stamp);
            }
            _ => ok = false,
        }
    }
    let _ = guard::delete_at(f.held(), OsStr::new(&name));
    got?;
    Ok(if ok && at == size { h.finish() } else { None })
}

fn undo_inner(id: &str, max: Duration, max_bytes: u64, call: &Call, svc: &Services) -> Result<Outcome<J>, Failure> {
    let deadline = Instant::now() + max;
    let batches = own(svc, "batches")?;
    let mut b = read_batch(&batches, id)?;
    if b.state == "open" {
        return Err(Failure::refused("The batch is still open (running, or interrupted: recover it first), so nothing was undone.", "batch_open"));
    }
    bound_plan(svc, &b)?;
    let site = writer_site(svc, &b.site, &b.server, "undo")?;
    let _writer = writer_lock(svc, &site)?;
    let open = connect_writer(svc, &site, "undo", deadline)?;
    let engine = open.engine.as_ref();
    let sent = Arc::new(AtomicU64::new(0));
    // apply's live check: stop and the Agents switch, between rows and inside a kept copy's upload.
    let check = Check::new();
    let keep = || still_open(svc, &site.id, &check);
    let job = Job { engine, batches: &batches, sent: &sent, max_bytes: u64::MAX, deadline, keep: &keep, svc, link: false, no_keep: false };
    let mut rows = Vec::new();
    let mut undone = 0usize;
    let mut stop = None;
    // The first row the server refused half-way; the others still go on.
    let mut refused = None;
    // Last change first: files before the folders made for them.
    for k in (0..b.items.len()).rev() {
        if b.items[k].state != "done" {
            continue;
        }
        let i = b.items[k].clone();
        let mut row = |state: &str, reason: Option<&str>| rows.push(obj! { "remote" => i.path.as_str(), "action" => i.action.as_str(), "state" => state, "reason" => reason });
        if Instant::now() >= deadline {
            // An earlier cut's reason stays: it points to recover.
            stop.get_or_insert_with(|| Failure::new("partial", "undo did not finish within --max.").with_state("deadline"));
            row("not_done", Some("deadline"));
            continue;
        }
        cli::run_note("undoing", (b.items.len() - k) as u64, b.items.len() as u64, 0, 0);
        if stop.is_some() || !keep() {
            if stop.is_none() {
                stop = Some(halted("undo"));
            }
            row("not_done", Some("stopped"));
            continue;
        }
        if i.action == "delete" {
            row("not_done", Some("final"));
            continue;
        }
        // Only what this apply placed, as its own record says.
        let Some(p) = read_placed(svc, &b, k) else {
            row("not_done", Some("damaged"));
            continue;
        };
        let now = match engine.lstat(&i.path, deadline) {
            Ok(n) => n,
            Err(e) => {
                row("not_done", Some("server_error"));
                if matches!(&e, Fail::App(a) if a.is_connection_error()) {
                    stop = Some(Failure::new("partial", "The connection dropped, so undo stopped."));
                    break;
                }
                continue;
            }
        };
        // Is it still exactly what this apply left?
        let as_left: Result<(), &str> = match i.action.as_str() {
            "put" | "replace" | "resume" => match &now {
                Some(e) if !e.is_dir && !e.is_link && e.size == i.final_size && e.modified == i.final_mtime && e.size == p.size => {
                    if e.size > max_bytes {
                        Err("needs_window")
                    } else {
                        match remote_hash(engine, &i.path, e.size, svc, deadline) {
                            Ok(Some(h)) if h == p.hash => Ok(()),
                            // Cut inside the download: nothing is known about the file.
                            Err(Fail::Deadline) => Err("deadline"),
                            Err(Fail::App(a)) if a.is_connection_error() => Err("connection"),
                            _ => Err("changed"),
                        }
                    }
                }
                None => Err("gone"),
                _ => Err("changed"),
            },
            "mkdir" => match &now {
                Some(e) if e.is_dir && !e.is_link => match engine.list(&i.path, deadline) {
                    Ok(l) if l.is_empty() => Ok(()),
                    Ok(_) => Err("not_empty"),
                    Err(_) => Err("server_error"),
                },
                None => Err("gone"),
                _ => Err("changed"),
            },
            "rename" => match (&now, engine.lstat(&i.to, deadline).ok().flatten()) {
                (None, Some(t)) if i.seen.as_ref().is_some_and(|s| s.still(&t)) => Ok(()),
                (Some(_), _) => Err("in_way"),
                _ => Err("changed"),
            },
            "chmod" => match &now {
                Some(e) if e.mode.map(|m| m & 0o7777) == i.mode_new && p.mode_old.is_some() => Ok(()),
                Some(_) => Err("changed"),
                None => Err("gone"),
            },
            _ => Err("changed"),
        };
        if let Err(w) = as_left {
            row("not_done", Some(w));
            match w {
                "deadline" => stop = Some(Failure::new("partial", "undo did not finish within --max (give it a longer --max).").with_state("deadline")),
                "connection" => stop = Some(Failure::new("partial", "The connection dropped, so undo stopped.")),
                _ => {}
            }
            continue;
        }
        let restore_rename = i.action == "rename" && !p.kept_hash.is_empty();
        if (matches!(i.action.as_str(), "replace" | "resume") || restore_rename) && (i.kept.is_empty() || p.kept_hash != i.old_hash) {
            row("not_done", Some("damaged"));
            continue;
        }
        b.items[k].state = "undoing".into();
        b.state = "open".into();
        b.pid = own_pid();
        b.started = core::process_started(own_pid());
        if !write_batch(&batches, &b) {
            b.items[k].state = "done".into();
            stop = Some(Failure::new("io", "The batch record could not be written, so undo stopped before the next change.").with_state("record"));
            break;
        }
        dev_pause("undo_before_remove");
        let mut cut: Option<Fail> = None;
        let r = match i.action.as_str() {
            "put" => match &now {
                Some(e) => engine.remove(&i.path, e, deadline).map_err(|_| ()),
                None => Err(()),
            },
            "replace" | "resume" => restore_kept(&job, &b, k).map_err(|e| cut = e),
            "mkdir" => match &now {
                Some(e) => engine.delete(&i.path, true, e, deadline).map_err(|_| ()),
                None => Err(()),
            },
            "rename" => match engine.rename(&i.to, &i.path, None, deadline) {
                Ok(()) if restore_rename => {
                    if let Err(e) = restoring_rename(&mut b, k, &job) {
                        stop = Some(e);
                        row("not_done", Some("record"));
                        break;
                    }
                    restore_kept_to(&job, &b, k, &i.to, true).map_err(|e| cut = e)
                }
                Ok(()) => Ok(()),
                Err(e) => {
                    if restore_rename && !matches!(&e, Fail::App(a) if !a.is_connection_error()) {
                        cut = Some(e);
                    }
                    Err(())
                }
            },
            _ => engine.chmod(&i.path, p.mode_old.unwrap_or(0o644), deadline).map_err(|_| ()),
        };
        match r {
            Ok(()) => {
                b.items[k].state = "undone".into();
                undone += 1;
                row("undone", (i.action == "rename" && i.to_seen.is_some() && !restore_rename).then_some("replaced_gone"));
            }
            Err(()) => match cut {
                // An interrupted step stays open until recover can check both names.
                Some(e) => {
                    let (reason, why, on) = unanswered(&e, "undo", &i.path, &keep);
                    row("not_done", Some(reason));
                    if on {
                        refused.get_or_insert(why);
                    } else {
                        stop = Some(why);
                    }
                }
                None if b.items[k].state == "restoring" => {
                    row("not_done", Some("kept_copy"));
                    stop = Some(Failure::new("partial", "The name is back but the kept copy could not be read. Run recover to check it."));
                }
                None => {
                    b.items[k].state = "done".into();
                    row("not_done", Some("changed"));
                }
            },
        }
        if !write_batch(&batches, &b) {
            stop = Some(Failure::new("io", "The batch record could not be written; recover it.").with_state("record"));
            break;
        }
    }
    if b.items.iter().any(|i| OPEN_STATES.contains(&i.state.as_str())) {
        b.state = "open".into();
    } else if b.items.iter().all(|i| i.state != "done") && undone > 0 {
        b.state = "undone".into();
    } else if b.state == "open" {
        b.state = "done".into();
    }
    let _ = write_batch(&batches, &b);
    engine.disconnect();
    let not = rows.len() - undone;
    let summary = format!("Undid {undone} change{} of this batch; {not} left as they are.", if undone == 1 { "" } else { "s" });
    let mut r = J::result(summary, vec![("batch", J::from(b.id.as_str()))]);
    core::put_list(&mut r, call.parsed(), "rows", rows);
    let error = stop.or(refused).or_else(|| (not > 0).then(|| Failure::new("partial", "Some changes were not undone; the rows say why.")));
    Ok(Outcome { result: Some(r), error })
}

// ---------- history ----------

pub(crate) fn history(call: &Call, svc: &Services) -> Outcome<J> {
    let batches = match own(svc, "batches") {
        Ok(f) => f,
        Err(f) => return Outcome::fail(f),
    };
    let list = batches.list(100_000).map(|l| l.entries).unwrap_or_default();
    let mut all: Vec<Batch> = list.iter().filter_map(|e| e.name.to_str()?.strip_suffix(".json").filter(|s| is_id(s, 'b')).map(str::to_string)).filter_map(|id| read_batch(&batches, &id).ok()).collect();
    all.sort_by_key(|b| std::cmp::Reverse(b.made));
    let rows: Vec<J> = all
        .iter()
        .map(|b| {
            let count = |s: &str| b.items.iter().filter(|i| i.state == s).count();
            let interrupted = b.state == "open" && !owner_alive(b);
            obj! { "batch" => b.id.as_str(), "plan" => b.plan.as_str(), "kind" => b.kind.as_str(), "site" => b.site.as_str(), "folder" => b.folder.as_str(), "made" => core::rfc3339_ms(b.made), "state" => if interrupted { "interrupted" } else { b.state.as_str() }, "done" => count("done"), "undone" => count("undone"), "not_done" => b.items.len() - count("done") - count("undone") }
        })
        .collect();
    let open = all.iter().filter(|b| b.state == "open" && !owner_alive(b)).count();
    let summary = format!("{} batch{} on record{}.", all.len(), if all.len() == 1 { "" } else { "es" }, if open > 0 { format!("; {open} interrupted") } else { String::new() });
    let mut r = J::result(summary, vec![]);
    core::put_list(&mut r, call.parsed(), "batches", rows);
    Outcome::ok(r)
}

// ---------- site add / edit / remove ----------

/// The arguments of `site`.
pub struct SiteArgs {
    pub what: String,
    pub site: Option<String>,
    pub fields: Vec<(&'static str, String)>,
    pub password_stdin: bool,
    pub forget: bool,
}

/// Why a site could not be saved, in a true sentence per cause.
fn save_failure(e: Fail) -> Failure {
    match e {
        Fail::App(AppError::SiteChanged) => Failure::new("changed", "The site was changed (in VibeFTP's window or by another command) while this edit was under way, so nothing was saved. Look at the site again with sites, then repeat the edit if it is still wanted.").with_state("changed"),
        Fail::App(a) => {
            let kind = a.kind();
            let k = kind.to_lowercase();
            if k.contains("secret") || k.contains("keychain") || k.contains("credential") || k.contains("password") {
                Failure::new("io", "Windows' Credential Manager would not keep or remove the password, so the site was not saved.").with_detail(kind)
            } else {
                Failure::new("io", "VibeFTP's sites file could not be written (or changed since it was read), so the site was not saved.").with_detail(kind)
            }
        }
        Fail::Deadline => Failure::new("io", "The save did not finish in time.").with_state("deadline"),
        _ => Failure::new("io", "The site was not saved."),
    }
}

/// What a folder holds, counted from the server's listings (the folder itself included), never
/// through a link; None past the plan bound.
fn count_tree(engine: &dyn Engine, path: &str, deadline: Instant) -> Option<u64> {
    let mut n = 1u64;
    let mut todo = vec![path.to_string()];
    while let Some(dir) = todo.pop() {
        for e in engine.list(&dir, deadline).ok()? {
            n += 1;
            if e.is_dir && !e.is_link {
                todo.push(join_remote(&dir, &e.name));
            }
            if n > PUT_FILES as u64 {
                return None;
            }
        }
    }
    Some(n)
}

/// One line of standard input: the password (never an argument, never the environment).
fn password_from_stdin() -> Result<String, Failure> {
    let mut line = String::new();
    std::io::stdin().read_line(&mut line).map_err(|_| Failure::new("io", "No password could be read from standard input."))?;
    let pw = line.trim_end_matches(['\r', '\n']).to_string();
    if pw.is_empty() {
        return Err(Failure::new("usage", "--password-stdin read an empty line; give the password on standard input."));
    }
    Ok(pw)
}

pub(crate) fn site(a: SiteArgs, call: &Call, svc: &Services) -> Outcome<J> {
    match site_inner(a, call, svc) {
        Ok(o) => o,
        Err(f) => Outcome::fail(f),
    }
}

fn site_inner(a: SiteArgs, _call: &Call, svc: &Services) -> Result<Outcome<J>, Failure> {
    let deadline = Instant::now() + Duration::from_secs(60);
    let saved = cli::load(svc)?;
    let engine = (svc.engine)(&svc.paths).ok_or_else(|| Failure::new("internal", cli::INTERNAL))?;
    let field = |n: &str| a.fields.iter().find(|(k, _)| *k == n).map(|(_, v)| v.clone());
    if a.what == "remove" {
        let s = cli::pick(&saved.sites, a.site.as_deref().unwrap_or(""), "site")?.clone();
        engine.site_delete(&s.id, deadline).map_err(save_failure)?;
        let r = J::result(format!("Removed the site {} (and its saved password).", cli::label(&s)), vec![("site", obj! { "id" => s.id.as_str(), "name" => s.name.as_str() })]);
        return Ok(Outcome::ok(r));
    }
    let mut s = if a.what == "add" {
        if field("--protocol").is_none() || field("--host").is_none() {
            return Err(Failure::new("usage", "site add needs --protocol and --host."));
        }
        serde_json::from_value::<Site>(serde_json::json!({ "id": "", "name": "", "protocol": "sftp", "host": "", "port": 0, "username": "" })).map_err(|_| Failure::new("internal", cli::INTERNAL))?
    } else {
        cli::pick(&saved.sites, a.site.as_deref().unwrap_or(""), "site")?.clone()
    };
    // The entry as it is stored now (an edit's), for its cool-down, and for the save, which lands
    // only while the entry is still this one: the wait for a password on standard input is as long
    // as the caller likes, and the person may close the site to agents meanwhile.
    let stored = (a.what == "edit").then(|| s.clone());
    let before = (format!("{:?}", s.protocol), s.host.clone(), s.port, s.username.clone());
    if let Some(v) = field("--name") {
        s.name = v;
    }
    if let Some(v) = field("--protocol") {
        s.protocol = serde_json::from_value(serde_json::json!(v)).map_err(|_| Failure::new("usage", "--protocol takes ftp, ftps or sftp."))?;
    }
    if let Some(v) = field("--host") {
        s.host = v;
    }
    if let Some(v) = field("--port") {
        s.port = if v.is_empty() { 0 } else { v.parse().map_err(|_| Failure::new("usage", "--port takes a number from 0 to 65535."))? };
    }
    if let Some(v) = field("--user") {
        s.username = v;
    }
    if let Some(v) = field("--key-file") {
        s.key_path = v;
    }
    if let Some(v) = field("--remote-folder") {
        s.remote_path = v;
    }
    if let Some(v) = field("--local-folder") {
        s.local_path = v;
    }
    if let Some(v) = field("--connections") {
        // Only what the site manager offers: any other number the engine would cap (8 at most)
        // and the window could only show as the nearest choice below it.
        s.parallel = v.parse().ok().filter(|n| vibeftp_core::types::CONNECTION_CHOICES.contains(n)).ok_or_else(|| Failure::new("usage", "--connections takes 0, 1, 2, 3, 4, 6 or 8 (0: the protocol's default), as VibeFTP's site manager offers."))?;
    }
    if let Some(v) = field("--ftp-mode") {
        s.ftp_mode = v;
    }
    if s.name.is_empty() {
        s.name = s.host.clone();
    }
    // The secret: only from stdin. A site re-pointed at another server or user forgets it (a saved
    // password must never follow a host change to a stranger).
    let repointed = a.what == "edit" && before != (format!("{:?}", s.protocol), s.host.clone(), s.port, s.username.clone());
    let password = if a.password_stdin {
        Some(password_from_stdin()?)
    } else if a.forget || repointed {
        Some(String::new())
    } else {
        None
    };
    // The Agents switch is never opened here: a new site has none (Off), and an edit carries the
    // site's own field through. But the person opened ONE server to agents, not a name: a site
    // re-pointed at another server or user goes back to Off, or an agent allowed to change a site
    // could point it at a server of its own choosing and send the person's files there. Only the
    // person, in the site manager, opens it again.
    let closed = repointed && s.agents() != "off";
    if repointed {
        s.extra.remove(AGENTS_FIELD);
    }
    // A cool-down ends on a save that changes the login details, here as in the window; any
    // other edit carries it over, with its first time.
    let rest = match &stored {
        Some(was) => cli::hold_cooldown(svc, was, a.site.as_deref().unwrap_or(""))?,
        None => None,
    };
    let kept = engine.site_save(s, stored, password, deadline);
    if let (Some(rest), Ok(_)) = (rest, &kept) {
        rest.saved();
    }
    let kept = kept.map_err(save_failure)?;
    let summary = format!("{} the site {}{}.", if a.what == "add" { "Added" } else { "Saved" }, cli::label(&kept), match (repointed, a.password_stdin, closed) {
        (false, ..) | (true, true, false) => "",
        (true, false, false) => "; its saved password was forgotten, since it now names another server or user",
        (true, true, true) => "; it is closed to scripts and agents again, since it now names another server or user (the person opens it in VibeFTP's site manager)",
        (true, false, true) => "; its saved password was forgotten and it is closed to scripts and agents again, since it now names another server or user (the person opens it in VibeFTP's site manager)",
    });
    let mut r = J::result(summary, vec![("site", obj! { "id" => kept.id.as_str(), "name" => kept.name.as_str(), "protocol" => format!("{:?}", kept.protocol).to_lowercase(), "host" => kept.host.as_str(), "port" => kept.port as u64, "agents" => kept.agents() })]);
    r.set("password_saved", kept.has_password);
    Ok(Outcome::ok(r))
}
