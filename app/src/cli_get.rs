//! VibeFTP-cli.exe's `get`: files and folders from a site the person opened to agents, downloaded
//! into a folder on this PC. The local side is a file writer and is held to the family's writer
//! bar (contract 2, F12, F20, F23); the server side is the window's engine
//! (`vibeftp_core::ops::remote_stat`, `remote_list`, `download_into`).
//!
//! THE DESTINATION IS JUDGED, WALKED AND HELD. `--to` passes the path rule with no server at all
//! (the local side stays strict: no share, mapped network drive or device), must be an existing
//! folder (it is never made), not inside VibeFTP's own folders nor holding one, and (elevated, or
//! when the token cannot be read) not inside Windows, Program Files or a Startup folder; then the
//! guard walks it from its drive down (`guard::walk`: each step opened as itself, a junction onto a
//! local disk judged by its target, a symbolic link refused, only this PC's own disks) and holds the
//! last folder for the whole command.
//!
//! NEVER THROUGH A LINK, NEVER BY PATH. Every folder below `--to` is opened, or made new, relative
//! to the folder handle above it (`NtCreateFile` with `RootDirectory`, FILE_OPEN_REPARSE_POINT),
//! one plain name at a time: a link of any kind met there is skipped (`link`), never followed; a
//! folder that turns out to answer to another's short (8.3) name is skipped (`short_name`). A
//! remote name is used only when it passes the guard's name rule (`check_new_name`: no separator,
//! `..`, drive letter, stream, reserved device name, trailing dot or space, control character, and
//! no shell file such as desktop.ini, .url, .lnk, .library-ms, .scf, .searchConnector-ms or
//! autorun.inf, and here `.website` and `.pif` too) and the engine's (`safe_name`: nothing
//! lossily decoded); a name that fails is skipped with its reason, never changed into another name. Two names that differ only by case are one
//! name here: the second is skipped (`case_twin`).
//!
//! A FILE IS PLACED WHOLE, NEVER OVER ANOTHER. Each file is downloaded into
//! `.vibeftp-cli-<16 random hex>.part`, made new (FILE_CREATE) by its folder's handle and held
//! (shared for reading only) while the engine writes into it by that handle (`Dst::File`: nothing
//! opened or marked by name). The Mark of the Web goes on it before the first byte, through the
//! same handle, as the window marks a download (`zone_identifier`: Internet zone and the server's
//! address). Whole, it is renamed to its own name by its handle inside its folder's handle, never
//! replacing: a file that took the name meanwhile wins, the row says `exists` and the part goes.
//! A file already there is never replaced (`exists`, its size beside). Nothing downloaded is ever
//! opened, run or previewed.
//!
//! THE COMMAND LINE'S OWN RECORD. `<local_data>\cli\get\<volume>-<folder id>.json` (the held
//! destination's identity, so a junction's other spelling is the same record) lists every part
//! file a get into that folder has made and not yet placed: the site, the remote path, the local
//! names, the part's name, its file id and the server file's size and time it is a part of. A part
//! is made new, its id read through its handle and recorded by the guard's own-folder writer, all
//! before its first byte (a record that cannot be written deletes the part again and stops the
//! get); a lock beside it (`<key>.lock`) keeps two gets out of one folder. A record that lists no
//! part goes when its get ends, and records over 30 days old that list none are pruned.
//! `--resume` trusts nothing in it: the part must be the very file recorded (opened as itself by its
//! folder's handle, a regular file with one name, the recorded id), not longer than the server's
//! file (a whole one only takes its name), and the server's file must still have the recorded size
//! and a known, unchanged time (the engine checks those again on the server's own answer before the
//! first byte); else a proved part is deleted by its handle and the file starts again under a new
//! name, and an unproved one is left alone and named in the result (`left_alone`). Without
//! `--resume` a proved part of a file asked again is deleted and the file starts over.
//!
//! LIMITS. The plan holds at most 100 000 files and folders and 64 MB of their paths, walked within
//! `--max` (more is `too_many`, nothing downloaded); past `--limit` rows are counted, not kept. The
//! server's sizes are added up before the first byte: over `--max-bytes` (10 GiB by default) the
//! command is refused, and so it is when the drive's free space is short of them plus 512 MiB;
//! while it runs, the bytes really received are counted and the download stops at `--max-bytes`
//! exactly (the bytes past it cut off the part; a file the server gave no size for loses its part,
//! which could never be resumed). A folder is walked at most 64 levels deep. `--max` and the site's
//! Agents switch (read again every 5 seconds, also in the middle of a file) set the engine's cancel
//! flag and wait for its work to end: the row's `received` is the part's length on disk, kept for
//! `--resume`.

// Core's `Failure` is the error of every step here, handed straight on to the document.
#![allow(clippy::result_large_err)]

use crate::cli::{self as cli, Engine, Fail, Services, obj};
use crate::cli_core::{self as core, Call, Failure, J, Outcome, PathRole};
use crate::cli_guard::{self as guard};
use serde::{Deserialize, Serialize};
use std::ffi::{OsStr, OsString};
use std::os::windows::ffi::OsStringExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};
use vibeftp_core::error::AppError;
use vibeftp_core::types::Site;
use windows_sys::Win32::Foundation::HANDLE;

/// `get`'s arguments, as `cli::line` took them.
pub struct GetArgs {
    pub site: String,
    pub paths: Vec<String>,
    pub to: OsString,
    pub resume: bool,
    pub max_bytes: u64,
    pub max: Duration,
    pub passive: bool,
}

/// How deep a folder is walked, and how many files one get takes at most.
const GET_DEPTH: usize = 64;
const GET_FILES: usize = 100_000;
/// The record: the most bytes read, and the most parts it lists.
const RECORD_CAP: u64 = 8 << 20;
const RECORD_PARTS: usize = 10_000;
/// Free space kept beside what a get needs.
const DISK_MARGIN: u64 = 512 << 20;
/// How often the site's Agents switch is read again while files come down.
const RECHECK: Duration = Duration::from_secs(5);
/// The record's format.
const RECORD_FORMAT: u32 = 1;

/// How the person's folders are walked: a junction onto a local disk judged by its target (a
/// folder moved to another drive keeps working), a cloud placeholder folder passed (a OneDrive
/// folder as the destination); a symbolic link refused, and only this PC's own disks.
const PERSON: guard::WalkRules = guard::WalkRules { junctions: true, placeholder_folders: true };

// ---------- by-handle operations inside the destination ----------

const FILE_OPEN: u32 = 1;
const FILE_CREATE: u32 = 2;
const FILE_OVERWRITE_IF: u32 = 5;
const DIRECTORY_FILE: u32 = 0x1;
const SYNCHRONOUS: u32 = 0x20;
const NON_DIRECTORY_FILE: u32 = 0x40;
const OPEN_REPARSE: u32 = 0x0020_0000;
const SHARE_READ: u32 = 1;
const SHARE_ALL: u32 = 7;
const LIST: u32 = 1;
const TRAVERSE: u32 = 0x20;
const READ_ATTRS: u32 = 0x80;
const SYNC: u32 = 0x0010_0000;
const DELETE: u32 = 0x0001_0000;
const GENERIC_READ: u32 = 0x8000_0000;
const GENERIC_WRITE: u32 = 0x4000_0000;
const A_DIRECTORY: u32 = 0x10;
const A_REPARSE: u32 = 0x400;
const A_NORMAL: u32 = 0x80;
const SURROGATE: u32 = 0x2000_0000;
/// Offline, recall on open, recall on data access: a cloud placeholder.
const A_PLACEHOLDER: u32 = 0x1000 | 0x0004_0000 | 0x0040_0000;
const ST_NAME_NOT_FOUND: i32 = 0xC000_0034_u32 as i32;
const ST_PATH_NOT_FOUND: i32 = 0xC000_003A_u32 as i32;
const ST_COLLISION: i32 = 0xC000_0035_u32 as i32;
const ST_NOT_A_DIRECTORY: i32 = 0xC000_0103_u32 as i32;
const ST_NAME_INVALID: i32 = 0xC000_0033_u32 as i32;

fn raw(h: &OwnedHandle) -> HANDLE {
    h.as_raw_handle() as HANDLE
}

fn dos(status: i32) -> i32 {
    // SAFETY: a plain conversion of a status code.
    unsafe { windows_sys::Win32::Foundation::RtlNtStatusToDosError(status) as i32 }
}

fn units(s: &str) -> Vec<u16> {
    s.encode_utf16().collect()
}

/// `name` opened or made relative to the folder (or, for a stream `:name`, the file) `root` by its
/// handle (`NtCreateFile` with `RootDirectory`): never a path, never a lookup from the drive again.
/// A name that is not one plain name by the guard's rule (or, relative to a file, the one stream
/// `:Zone.Identifier`) is STATUS_OBJECT_NAME_INVALID before anything is asked.
fn nt_open(root: HANDLE, name: &[u16], access: u32, share: u32, disposition: u32, options: u32) -> Result<OwnedHandle, i32> {
    use windows_sys::Wdk::Foundation::OBJECT_ATTRIBUTES;
    use windows_sys::Wdk::Storage::FileSystem::NtCreateFile;
    use windows_sys::Win32::Foundation::{OBJ_CASE_INSENSITIVE, UNICODE_STRING};
    use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;
    let zone = name == units(":Zone.Identifier").as_slice();
    if root.is_null() || name.is_empty() || name.len() > 255 || !(zone || guard::check_new_name(&OsString::from_wide(name)).is_ok() || part_name(&String::from_utf16_lossy(name))) {
        return Err(ST_NAME_INVALID);
    }
    let bytes = (name.len() * 2) as u16;
    let us = UNICODE_STRING { Length: bytes, MaximumLength: bytes, Buffer: name.as_ptr() as *mut u16 };
    let oa = OBJECT_ATTRIBUTES { Length: size_of::<OBJECT_ATTRIBUTES>() as u32, RootDirectory: root, ObjectName: &us, Attributes: OBJ_CASE_INSENSITIVE, SecurityDescriptor: std::ptr::null(), SecurityQualityOfService: std::ptr::null() };
    // SAFETY: plain data, filled by the call.
    let mut io: IO_STATUS_BLOCK = unsafe { std::mem::zeroed() };
    let mut h: HANDLE = std::ptr::null_mut();
    // SAFETY: the name and attributes live across the call; the handle is owned below.
    let status = unsafe { NtCreateFile(&mut h, access, &oa, &mut io, std::ptr::null(), A_NORMAL, share, disposition, options, std::ptr::null(), 0) };
    if status < 0 {
        return Err(status);
    }
    // SAFETY: a handle just made, owned by nothing else.
    Ok(unsafe { OwnedHandle::from_raw_handle(h as _) })
}

/// What a handle says of itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Info {
    attrs: u32,
    tag: u32,
    size: u64,
    links: u32,
    id: Option<(u64, [u8; 16])>,
}

impl Info {
    fn is_link(&self) -> bool {
        self.attrs & A_REPARSE != 0 && self.tag & SURROGATE != 0
    }
    fn is_dir(&self) -> bool {
        self.attrs & A_DIRECTORY != 0
    }
    /// A regular file: no folder, no reparse point of any kind, no placeholder.
    fn is_plain_file(&self) -> bool {
        self.attrs & (A_DIRECTORY | A_REPARSE | A_PLACEHOLDER) == 0
    }
}

/// A file's or folder's identity by its handle: volume serial and file id (FileIdInfo, else the
/// older 64-bit index); None when the file system gives none.
pub(crate) fn identity(h: HANDLE) -> Option<(u64, [u8; 16])> {
    use windows_sys::Win32::Storage::FileSystem::{BY_HANDLE_FILE_INFORMATION, FILE_ID_INFO, FileIdInfo, GetFileInformationByHandle, GetFileInformationByHandleEx};
    // SAFETY: plain data, filled by the calls; an open handle.
    unsafe {
        let mut info: FILE_ID_INFO = std::mem::zeroed();
        let out = if GetFileInformationByHandleEx(h, FileIdInfo, (&mut info as *mut FILE_ID_INFO).cast(), size_of::<FILE_ID_INFO>() as u32) != 0 && info.FileId.Identifier != [0u8; 16] {
            Some((info.VolumeSerialNumber, info.FileId.Identifier))
        } else {
            let mut b: BY_HANDLE_FILE_INFORMATION = std::mem::zeroed();
            if GetFileInformationByHandle(h, &mut b) != 0 {
                let mut id = [0u8; 16];
                id[..4].copy_from_slice(&b.nFileIndexLow.to_le_bytes());
                id[4..8].copy_from_slice(&b.nFileIndexHigh.to_le_bytes());
                Some((b.dwVolumeSerialNumber as u64, id))
            } else {
                None
            }
        };
        out.filter(|(serial, id)| *serial != 0 && *id != [0u8; 16])
    }
}

fn info(h: HANDLE) -> std::io::Result<Info> {
    use windows_sys::Win32::Storage::FileSystem::{FILE_ATTRIBUTE_TAG_INFO, FILE_STANDARD_INFO, FileAttributeTagInfo, FileStandardInfo, GetFileInformationByHandleEx};
    // SAFETY: plain data, filled by the calls; an open handle.
    unsafe {
        let mut t: FILE_ATTRIBUTE_TAG_INFO = std::mem::zeroed();
        if GetFileInformationByHandleEx(h, FileAttributeTagInfo, (&mut t as *mut FILE_ATTRIBUTE_TAG_INFO).cast(), size_of::<FILE_ATTRIBUTE_TAG_INFO>() as u32) == 0 {
            return Err(std::io::Error::last_os_error());
        }
        let mut s: FILE_STANDARD_INFO = std::mem::zeroed();
        if GetFileInformationByHandleEx(h, FileStandardInfo, (&mut s as *mut FILE_STANDARD_INFO).cast(), size_of::<FILE_STANDARD_INFO>() as u32) == 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(Info {
            attrs: t.FileAttributes,
            tag: if t.FileAttributes & A_REPARSE != 0 { t.ReparseTag } else { 0 },
            size: if t.FileAttributes & A_DIRECTORY != 0 { 0 } else { s.EndOfFile.max(0) as u64 },
            links: s.NumberOfLinks,
            id: identity(h),
        })
    }
}

/// The last part of the name the handle was opened under, as the volume stores it (FileNameInfo):
/// a folder reached by its short (8.3) name answers with its long one.
fn stored_name(h: HANDLE) -> Option<String> {
    use windows_sys::Win32::Storage::FileSystem::{FILE_NAME_INFO, FileNameInfo, GetFileInformationByHandleEx};
    let mut buf = vec![0u64; 8 * 1024];
    // SAFETY: an open handle and an 8-byte aligned buffer of the size given.
    if unsafe { GetFileInformationByHandleEx(h, FileNameInfo, buf.as_mut_ptr().cast(), (buf.len() * 8) as u32) } == 0 {
        return None;
    }
    // SAFETY: Windows filled a FILE_NAME_INFO at the buffer's start; its name follows its length.
    let len = unsafe { std::ptr::read_unaligned(buf.as_ptr() as *const FILE_NAME_INFO) }.FileNameLength as usize / 2;
    let at = std::mem::offset_of!(FILE_NAME_INFO, FileName);
    if at + len * 2 > buf.len() * 8 {
        return None;
    }
    // SAFETY: `len` units after the header, inside the buffer (checked above).
    let name = unsafe { std::slice::from_raw_parts((buf.as_ptr() as *const u8).add(at) as *const u16, len) };
    let full = String::from_utf16_lossy(name);
    Some(full.rsplit('\\').next().unwrap_or("").to_string())
}

/// The open file renamed to `name` inside the folder `root`, by both handles
/// (`FileRenameInformation`, ReplaceIfExists off): never replacing anything.
fn rename_no_replace(h: HANDLE, root: HANDLE, name: &[u16]) -> std::io::Result<()> {
    use windows_sys::Wdk::Storage::FileSystem::{FILE_RENAME_INFORMATION, NtSetInformationFile};
    use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;
    let header = std::mem::offset_of!(FILE_RENAME_INFORMATION, FileName);
    let size = header + (name.len() + 1) * 2;
    let mut buf = vec![0u64; size.div_ceil(8)];
    let info = buf.as_mut_ptr() as *mut FILE_RENAME_INFORMATION;
    // SAFETY: an 8-byte aligned buffer large enough for the header and the name with its NUL.
    unsafe {
        (*info).Anonymous.Flags = 0;
        (*info).RootDirectory = root;
        (*info).FileNameLength = (name.len() * 2) as u32;
        std::ptr::copy_nonoverlapping(name.as_ptr(), std::ptr::addr_of_mut!((*info).FileName) as *mut u16, name.len());
    }
    // SAFETY: plain data, filled by the call.
    let mut io: IO_STATUS_BLOCK = unsafe { std::mem::zeroed() };
    // SAFETY: the open file (with DELETE access), a status block and the buffer of the size given
    // (10: FileRenameInformation).
    let status = unsafe { NtSetInformationFile(h, &mut io, info as *const _, size as u32, 10) };
    if status < 0 { Err(std::io::Error::from_raw_os_error(dos(status))) } else { Ok(()) }
}

/// The open file marked deleted on its own handle (opened with DELETE access): gone when the last
/// handle closes. Only a part this command line made and proved by its id is ever deleted.
fn delete_by(h: HANDLE) -> std::io::Result<()> {
    use windows_sys::Win32::Storage::FileSystem::{FILE_DISPOSITION_INFO, SetFileInformationByHandle};
    let d = FILE_DISPOSITION_INFO { DeleteFile: true };
    // SAFETY: the open handle and the struct of the size given (4: FileDispositionInfo).
    if unsafe { SetFileInformationByHandle(h, 4, (&d as *const FILE_DISPOSITION_INFO).cast(), size_of::<FILE_DISPOSITION_INFO>() as u32) } == 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// Sixteen random hex digits from Windows' own generator: a part name nobody can foresee.
pub(crate) fn random_hex() -> String {
    use windows_sys::Win32::Security::Cryptography::{BCRYPT_USE_SYSTEM_PREFERRED_RNG, BCryptGenRandom};
    let mut b = [0u8; 8];
    // SAFETY: a buffer of the length given; the system's generator, no algorithm handle.
    let st = unsafe { BCryptGenRandom(std::ptr::null_mut(), b.as_mut_ptr(), b.len() as u32, BCRYPT_USE_SYSTEM_PREFERRED_RNG) };
    if st < 0 {
        // Never seen; unique enough with the clock if not unforeseeable.
        let t = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_nanos() as u64);
        b = t.to_le_bytes();
    }
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Whether `name` is one of this command line's part names: `.vibeftp-cli-`, 16 lowercase hex,
/// `.part`.
pub(crate) fn part_name(name: &str) -> bool {
    name.strip_prefix(".vibeftp-cli-").and_then(|r| r.strip_suffix(".part")).is_some_and(|h| h.len() == 16 && h.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f')))
}

/// Why a folder below the destination was not reached.
#[derive(Debug, PartialEq, Eq)]
enum DirErr {
    Link,
    FileInWay,
    ShortName,
    Missing,
    Io(i32),
}

impl DirErr {
    fn reason(&self) -> &'static str {
        match self {
            DirErr::Link => "link",
            DirErr::FileInWay => "file_in_way",
            DirErr::ShortName => "short_name",
            DirErr::Missing => "not_found",
            DirErr::Io(_) => "local_error",
        }
    }
}

/// The folder `name` inside `parent`, opened as itself (made new when missing and `make`): a link
/// of any kind is `Link` (never gone through), a file `FileInWay`, a folder that answers to the
/// name only as another's short name `ShortName`.
fn open_dir(parent: HANDLE, name: &str, make: bool) -> Result<OwnedHandle, DirErr> {
    let n = units(name);
    let access = LIST | TRAVERSE | READ_ATTRS | SYNC;
    let opts = DIRECTORY_FILE | OPEN_REPARSE | SYNCHRONOUS;
    let h = match nt_open(parent, &n, access, SHARE_ALL, FILE_OPEN, opts) {
        Ok(h) => h,
        Err(ST_NAME_NOT_FOUND | ST_PATH_NOT_FOUND) if make => match nt_open(parent, &n, access, SHARE_ALL, FILE_CREATE, opts) {
            Ok(h) => h,
            // Made meanwhile by another: opened as itself and judged like any found folder.
            Err(ST_COLLISION) => nt_open(parent, &n, access, SHARE_ALL, FILE_OPEN, opts).map_err(dir_status)?,
            Err(s) => return Err(dir_status(s)),
        },
        Err(s) => return Err(dir_status(s)),
    };
    let i = info(raw(&h)).map_err(|e| DirErr::Io(e.raw_os_error().unwrap_or(0)))?;
    if i.is_link() {
        return Err(DirErr::Link);
    }
    if !i.is_dir() {
        return Err(DirErr::FileInWay);
    }
    if stored_name(raw(&h)).is_none_or(|s| vibeftp_core::protocol::case_key(&s) != vibeftp_core::protocol::case_key(name)) {
        return Err(DirErr::ShortName);
    }
    Ok(h)
}

fn dir_status(s: i32) -> DirErr {
    match s {
        ST_NAME_NOT_FOUND | ST_PATH_NOT_FOUND => DirErr::Missing,
        ST_NOT_A_DIRECTORY => DirErr::FileInWay,
        s => DirErr::Io(dos(s)),
    }
}

/// What is at `name` in the folder, looked at as itself (attributes only, never followed): None
/// when nothing is.
fn look(folder: HANDLE, name: &str) -> Result<Option<Info>, i32> {
    match nt_open(folder, &units(name), READ_ATTRS | SYNC, SHARE_ALL, FILE_OPEN, OPEN_REPARSE | SYNCHRONOUS) {
        Ok(h) => info(raw(&h)).map(Some).map_err(|e| e.raw_os_error().unwrap_or(0)),
        Err(ST_NAME_NOT_FOUND | ST_PATH_NOT_FOUND) => Ok(None),
        Err(s) => Err(dos(s)),
    }
}

/// A part file opened (`make`: made new) inside its folder by the folder's handle: read and
/// written, renamed and deleted through this handle only, shared for reading only.
fn open_part(folder: HANDLE, name: &str, make: bool) -> Result<std::fs::File, i32> {
    let h = nt_open(folder, &units(name), GENERIC_READ | GENERIC_WRITE | DELETE | READ_ATTRS | SYNC, SHARE_READ, if make { FILE_CREATE } else { FILE_OPEN }, NON_DIRECTORY_FILE | OPEN_REPARSE | SYNCHRONOUS)?;
    Ok(std::fs::File::from(h))
}

/// The Mark of the Web on the open file, through its handle (its `:Zone.Identifier` stream, as the
/// window's download writes it by name).
fn mark_of_the_web(file: &std::fs::File, text: &str) -> std::io::Result<()> {
    use std::io::Write;
    // Shared every way: the part is open with delete access, and NTFS weighs a stream's open
    // against the whole file's delete sharing (VibeCopy's finding).
    let h = nt_open(file.as_raw_handle() as HANDLE, &units(":Zone.Identifier"), GENERIC_WRITE | SYNC, SHARE_ALL, FILE_OVERWRITE_IF, NON_DIRECTORY_FILE | SYNCHRONOUS).map_err(|s| std::io::Error::from_raw_os_error(dos(s)))?;
    let mut f = std::fs::File::from(h);
    f.write_all(text.as_bytes())
}

/// A file id as recorded: `<volume serial, 16 hex>:<file id, 32 hex>`.
pub(crate) fn id_text(id: (u64, [u8; 16])) -> String {
    format!("{:016x}:{}", id.0, id.1.iter().map(|b| format!("{b:02x}")).collect::<String>())
}

// ---------- the record ----------

/// The command line's own record of the parts a get into one destination left.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct Record {
    format: u32,
    parts: Vec<PartRec>,
}

/// One part: what it is a part of, and what proves it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct PartRec {
    site: String,
    remote: String,
    /// The local names below the destination, the file's own last.
    rel: Vec<String>,
    /// The part file's name, in the file's folder.
    temp: String,
    /// The part's id, once made.
    id: Option<String>,
    /// The server file's size and time (ms) it is a part of.
    size: u64,
    mtime: u64,
}

impl PartRec {
    /// Whether every field is one this command line writes (anything else is never acted on).
    fn sound(&self) -> bool {
        let plain = |s: &str| !s.is_empty() && s.chars().count() <= cli::PATH_CAP && !s.chars().any(char::is_control);
        plain(&self.site)
            && plain(&self.remote)
            && !self.rel.is_empty()
            && self.rel.len() <= GET_DEPTH + 2
            && self.rel.iter().all(|n| guard::check_new_name(OsStr::new(n)).is_ok())
            && part_name(&self.temp)
            && self.id.as_deref().is_none_or(|i| i.len() == 49 && i.as_bytes()[16] == b':' && i.bytes().enumerate().all(|(k, c)| k == 16 || c.is_ascii_hexdigit()))
    }
}

/// The record read (missing: empty; unreadable: empty, and said). Unsound entries are dropped.
fn read_record(own: &guard::OwnFolder, name: &str) -> (Record, bool) {
    match own.read_capped(name, RECORD_CAP) {
        Ok(b) => match serde_json::from_slice::<Record>(&b) {
            Ok(mut r) if r.format == RECORD_FORMAT => {
                r.parts.retain(PartRec::sound);
                r.parts.truncate(RECORD_PARTS);
                (r, true)
            }
            _ => (Record { format: RECORD_FORMAT, parts: Vec::new() }, false),
        },
        Err(guard::ReadRefusal::Missing) => (Record { format: RECORD_FORMAT, parts: Vec::new() }, true),
        Err(_) => (Record { format: RECORD_FORMAT, parts: Vec::new() }, false),
    }
}

fn write_record(own: &guard::OwnFolder, name: &str, r: &Record) -> bool {
    serde_json::to_vec(r).is_ok_and(|b| own.write(name, &b, true).is_ok())
}

// ---------- planning ----------

/// One thing to fetch: a folder to make, or a file.
#[derive(Clone, Debug)]
struct Item {
    remote: String,
    /// The local names below the destination (a file's own last).
    rel: Vec<String>,
    dir: bool,
    size: u64,
    mtime: u64,
}

/// One row of the result.
#[derive(Clone, Debug)]
struct Row {
    remote: String,
    local: Option<String>,
    size: Option<u64>,
    state: &'static str,
    reason: Option<&'static str>,
    received: u64,
    size_here: Option<u64>,
    detail: Option<String>,
}

impl Row {
    fn new(remote: &str, local: Option<String>, size: Option<u64>, state: &'static str, reason: Option<&'static str>) -> Row {
        Row { remote: remote.to_string(), local, size, state, reason, received: 0, size_here: None, detail: None }
    }

    fn json(&self) -> J {
        let mut j = obj! { "remote" => self.remote.as_str(), "local" => self.local.clone(), "size" => self.size, "state" => self.state, "reason" => self.reason, "received" => self.received };
        if let Some(h) = self.size_here {
            j.set("size_here", h);
        }
        if let Some(d) = &self.detail {
            j.set("detail", d.as_str());
        }
        j
    }

    fn done(&self) -> bool {
        matches!(self.state, "downloaded" | "resumed")
    }
}

/// The result's rows as they come: every one counted by its state, and at most `limit` of the
/// rows not downloaded and `limit` of the downloaded ones kept (memory stays bounded however many
/// a server lists).
struct Rows {
    limit: usize,
    problems: Vec<Row>,
    done: Vec<Row>,
    counts: std::collections::HashMap<&'static str, usize>,
    total: usize,
}

impl Rows {
    fn new(limit: usize) -> Rows {
        Rows { limit, problems: Vec::new(), done: Vec::new(), counts: Default::default(), total: 0 }
    }

    fn push(&mut self, r: Row) {
        *self.counts.entry(r.state).or_default() += 1;
        self.total += 1;
        let list = if r.done() { &mut self.done } else { &mut self.problems };
        if list.len() < self.limit {
            list.push(r);
        }
    }

    fn count(&self, state: &str) -> usize {
        self.counts.get(state).copied().unwrap_or(0)
    }

    /// The rows kept, those not downloaded first, at most `limit`; how many there were in all.
    fn kept(&self) -> (Vec<J>, usize) {
        (self.problems.iter().chain(&self.done).take(self.limit).map(Row::json).collect(), self.total)
    }
}

/// Shell files beyond the shared guard's list (`shell_file`): `.website` (a pinned site, which
/// Explorer reads like a `.url`) and `.pif` (a program's shortcut). An app-side check until the
/// kit's own list has them.
const SHELL_EXTRA: [&str; 2] = ["website", "pif"];

/// Why a remote name is not taken here: the guard's name rule, the two shell files beyond its list,
/// then the engine's rule (nothing lossily decoded). None: taken.
fn name_refused(name: &str) -> Option<&'static str> {
    let ext = name.trim_end_matches(['.', ' ']).rsplit_once('.').map(|(_, e)| e.to_ascii_lowercase());
    match guard::check_new_name(OsStr::new(name)) {
        Ok(()) if ext.as_deref().is_some_and(|e| SHELL_EXTRA.contains(&e)) => Some("shell_file"),
        Ok(()) if vibeftp_core::protocol::safe_name(name) => None,
        Ok(()) => Some("odd_name"),
        Err(guard::Refusal::ShellFile) => Some("shell_file"),
        Err(guard::Refusal::Device) => Some("device"),
        Err(guard::Refusal::Stream) => Some("stream"),
        Err(_) => Some("odd_name"),
    }
}

/// The plan's bounds, counted as it goes: at most `GET_FILES` items and `WALK_PATH_BYTES` of their
/// paths in all, and the command's deadline.
struct Budget {
    items: usize,
    path_bytes: usize,
    deadline: Instant,
}

/// Why a plan stopped.
enum PlanStop {
    Fail(Fail),
    /// Past `GET_FILES` items or `WALK_PATH_BYTES` of paths: nothing is downloaded.
    TooMany,
}

impl Budget {
    fn take(&mut self, it: &Item) -> Result<(), PlanStop> {
        self.items += 1;
        self.path_bytes += it.remote.len() + it.rel.iter().map(String::len).sum::<usize>();
        if self.items > GET_FILES || self.path_bytes > cli::WALK_PATH_BYTES { Err(PlanStop::TooMany) } else { Ok(()) }
    }

    fn in_time(&self) -> Result<(), PlanStop> {
        if Instant::now() >= self.deadline { Err(PlanStop::Fail(Fail::Deadline)) } else { Ok(()) }
    }
}

/// The plan of one asked path: its file, or its folder and everything below it (walked folder by
/// folder, never into a link), each name judged, within the budget; and the rows of what is left
/// out.
#[allow(clippy::too_many_arguments)]
fn plan(engine: &dyn Engine, start: &str, asked: &str, budget: &mut Budget, to_shown: &Path, items: &mut Vec<Item>, rows: &mut Rows, top: &mut std::collections::HashSet<String>) -> Result<(), PlanStop> {
    let path = cli::remote_path(start, asked);
    let name = vibeftp_core::types::split_remote(&path).1;
    let local = |rel: &[String]| Some(rel.iter().fold(to_shown.to_path_buf(), |p, n| p.join(n)).to_string_lossy().into_owned());
    if name.is_empty() || name == "." || name == ".." {
        rows.push(Row::new(&path, None, None, "skipped", Some("special")));
        return Ok(());
    }
    if let Some(why) = name_refused(&name) {
        rows.push(Row::new(&path, None, None, "skipped", Some(why)));
        return Ok(());
    }
    if !top.insert(vibeftp_core::protocol::case_key(&name)) {
        rows.push(Row::new(&path, local(std::slice::from_ref(&name)), None, "skipped", Some("case_twin")));
        return Ok(());
    }
    budget.in_time()?;
    let e = match engine.stat(&path, budget.deadline) {
        Ok(Some(e)) => e,
        Ok(None) => {
            rows.push(Row::new(&path, None, None, "failed", Some("not_found")));
            return Ok(());
        }
        Err(Fail::App(e)) if !e.is_connection_error() => {
            let mut r = Row::new(&path, None, None, "failed", Some("server_error"));
            r.detail = Some(e.kind());
            rows.push(r);
            return Ok(());
        }
        Err(e) => return Err(PlanStop::Fail(e)),
    };
    if !e.is_dir {
        let it = Item { remote: path, rel: vec![name], dir: false, size: e.size, mtime: e.modified };
        budget.take(&it)?;
        items.push(it);
        return Ok(());
    }
    if e.is_link {
        rows.push(Row::new(&path, local(&[name]), None, "skipped", Some("link")));
        return Ok(());
    }
    let it = Item { remote: path.clone(), rel: vec![name.clone()], dir: true, size: 0, mtime: 0 };
    budget.take(&it)?;
    items.push(it);
    let mut queue = std::collections::VecDeque::from([(path, vec![name])]);
    while let Some((dir, rel)) = queue.pop_front() {
        budget.in_time()?;
        let entries = match engine.list(&dir, budget.deadline) {
            Ok(e) => e,
            Err(Fail::App(e)) if e.kind() == "too_many" => return Err(PlanStop::TooMany),
            Err(Fail::App(e)) if !e.is_connection_error() => {
                let mut r = Row::new(&dir, local(&rel), None, "failed", Some("server_error"));
                r.detail = Some(e.kind());
                rows.push(r);
                continue;
            }
            Err(e) => return Err(PlanStop::Fail(e)),
        };
        let mut seen = std::collections::HashSet::new();
        for (k, e) in entries.into_iter().enumerate() {
            if k % 256 == 255 {
                budget.in_time()?;
            }
            if let Some(why) = name_refused(&e.name) {
                rows.push(Row::new(&e.path, None, Some(e.size), "skipped", Some(why)));
                continue;
            }
            let here = || {
                let mut h = rel.clone();
                h.push(e.name.clone());
                h
            };
            if !seen.insert(vibeftp_core::protocol::case_key(&e.name)) {
                rows.push(Row::new(&e.path, local(&here()), Some(e.size), "skipped", Some("case_twin")));
                continue;
            }
            if e.is_dir && e.is_link {
                rows.push(Row::new(&e.path, local(&here()), None, "skipped", Some("link")));
                continue;
            }
            if e.is_dir && rel.len() + 1 > GET_DEPTH {
                rows.push(Row::new(&e.path, local(&here()), None, "skipped", Some("too_deep")));
                continue;
            }
            let it = Item { remote: e.path, rel: here(), dir: e.is_dir, size: if e.is_dir { 0 } else { e.size }, mtime: if e.is_dir { 0 } else { e.modified } };
            budget.take(&it)?;
            if it.dir {
                queue.push_back((it.remote.clone(), it.rel.clone()));
            }
            items.push(it);
        }
    }
    Ok(())
}

// ---------- the destination's folders, by handle ----------

/// The chain of folders below the destination the get is working in now: each one opened (or made)
/// relative to the one above it, one handle each, the destination's own held by the walk.
struct Chain<'a> {
    root: HANDLE,
    open: Vec<(String, OwnedHandle)>,
    _walk: &'a guard::Walked,
}

impl<'a> Chain<'a> {
    fn new(walk: &'a guard::Walked) -> Chain<'a> {
        Chain { root: walk.folder().map_or(std::ptr::null_mut(), |h| h.as_raw_handle() as HANDLE), open: Vec::new(), _walk: walk }
    }

    /// The folder `dirs` below the destination (made where `make`), keeping what is already open of
    /// it; on a refusal nothing below the refused part stays open.
    fn at(&mut self, dirs: &[String], make: bool) -> Result<HANDLE, DirErr> {
        let same = self.open.iter().zip(dirs).take_while(|((n, _), d)| n == *d).count();
        self.open.truncate(same);
        for d in &dirs[same..] {
            let parent = self.open.last().map_or(self.root, |(_, h)| raw(h));
            let h = open_dir(parent, d, make)?;
            self.open.push((d.clone(), h));
        }
        Ok(self.open.last().map_or(self.root, |(_, h)| raw(h)))
    }
}

/// The names in a folder held by `h` (FileIdBothDirectoryInfo through the handle, never by name):
/// at most `cap`.
fn names_in(h: HANDLE, cap: usize) -> Vec<String> {
    use windows_sys::Win32::Storage::FileSystem::{FILE_ID_BOTH_DIR_INFO, FileIdBothDirectoryInfo, FileIdBothDirectoryRestartInfo, GetFileInformationByHandleEx};
    let mut out = Vec::new();
    let mut buf = vec![0u64; 8 * 1024];
    let mut first = true;
    while out.len() < cap {
        let class = if first { FileIdBothDirectoryRestartInfo } else { FileIdBothDirectoryInfo };
        first = false;
        // SAFETY: the held folder's handle and an 8-byte aligned buffer of the size given.
        if unsafe { GetFileInformationByHandleEx(h, class, buf.as_mut_ptr().cast(), (buf.len() * 8) as u32) } == 0 {
            break;
        }
        let base = buf.as_ptr() as *const u8;
        let mut at = 0usize;
        loop {
            // SAFETY: Windows filled whole entries from `base`; each says where the next is.
            let e = unsafe { std::ptr::read_unaligned(base.add(at) as *const FILE_ID_BOTH_DIR_INFO) };
            let name_at = std::mem::offset_of!(FILE_ID_BOTH_DIR_INFO, FileName);
            // SAFETY: the entry's name, FileNameLength bytes after its header, inside the buffer.
            let name = unsafe { std::slice::from_raw_parts(base.add(at + name_at) as *const u16, e.FileNameLength as usize / 2) };
            out.push(String::from_utf16_lossy(name));
            if e.NextEntryOffset == 0 || out.len() >= cap {
                break;
            }
            at += e.NextEntryOffset as usize;
        }
    }
    out
}

/// Parts of this command line's own name pattern in a folder the get works in that no record lists
/// (a kill between a part's making and its record): an empty one with one name (nothing of anyone's
/// in it) is deleted by its handle; anything else is left alone and named.
fn sweep_parts(folder: HANDLE, dirs: &[String], record: &Record, left_alone: &mut Vec<String>) {
    for n in names_in(folder, 100_000).into_iter().filter(|n| part_name(n)) {
        if record.parts.iter().any(|p| p.temp == n && p.rel.len() == dirs.len() + 1 && p.rel[..dirs.len()] == *dirs) {
            continue;
        }
        let empty = open_part(folder, &n, false).ok().filter(|f| info(f.as_raw_handle() as HANDLE).is_ok_and(|i| i.is_plain_file() && i.links == 1 && i.size == 0));
        match empty {
            Some(f) => {
                let _ = delete_by(f.as_raw_handle() as HANDLE);
            }
            None => left_alone.push(n),
        }
    }
}

/// A part of the record proved again: the very file recorded (by its folder's handle, as itself,
/// a regular file with one name, the recorded id): its handle and length. None when it cannot be.
fn prove(folder: HANDLE, rec: &PartRec) -> Option<(std::fs::File, u64)> {
    let want = rec.id.as_deref()?;
    let f = open_part(folder, &rec.temp, false).ok()?;
    let i = info(f.as_raw_handle() as HANDLE).ok()?;
    (i.is_plain_file() && i.links == 1 && i.id.map(id_text).as_deref() == Some(want)).then_some((f, i.size))
}

// ---------- the command ----------

/// What a refused walk of `--to` says.
pub(crate) fn walk_refusal(given: &Path, r: guard::WalkRefusal) -> Failure {
    use guard::WalkRefusal as W;
    match r {
        W::Network | W::Device => Failure::refused("The --to folder is on a network drive or a drive that is not this PC's own disk; get writes only to this PC's own disks, by handle, so nothing was done.", "network").with_path(given),
        W::Missing { .. } => Failure::refused("The --to path is a folder that does not exist, so nothing was done.", "no_folder").with_path(given),
        W::Link => Failure::refused("The --to path leads through a link that get does not follow, so nothing was done.", "link").with_path(given),
        other => Failure::refused("The --to folder could not be walked to as itself, so nothing was done.", other.word()).with_path(given),
    }
}

/// The record's key for a destination: the held folder's identity (volume serial, file id), so
/// every spelling of one folder is one record. None when the file system gives no identities.
pub(crate) fn folder_key(walked: &guard::Walked) -> Option<String> {
    let id = identity(walked.folder()?.as_raw_handle() as HANDLE)?;
    Some(format!("{:016x}-{}", id.0, id.1.iter().map(|b| format!("{b:02x}")).collect::<String>()))
}

pub(crate) fn get(a: GetArgs, call: &Call, svc: &Services, off_pc: &[PathBuf]) -> Outcome<J> {
    match run_get(a, call, svc, off_pc) {
        Ok(o) => o,
        Err(f) => Outcome::fail(f),
    }
}

fn run_get(a: GetArgs, call: &Call, svc: &Services, off_pc: &[PathBuf]) -> Result<Outcome<J>, Failure> {
    let started = Instant::now();
    let deadline = started + a.max;
    let app = &cli::APP;
    // The destination, judged and walked before anything is sent.
    let given = Path::new(&a.to);
    let c = guard::check_path(given, &svc.cwd, &guard::NoPlaces).map_err(|r| core::path_refusal(app, "--to", given, r))?;
    if guard::inside_by_text(c.as_path(), off_pc) {
        return Err(core::role_refusal(app, PathRole::Destination, "--to", given, guard::Refusal::OwnFolder));
    }
    guard::check_output_folder(&c, &call.world.protected, &*svc.probe).map_err(|r| core::role_refusal(app, PathRole::Destination, "--to", given, r))?;
    let walked = guard::walk(&c, PERSON).map_err(|r| walk_refusal(given, r))?;
    if walked.folder().is_none() {
        return Err(walk_refusal(given, guard::WalkRefusal::NotAFolder));
    }
    let Some(key) = folder_key(&walked) else {
        return Err(Failure::refused("The --to folder's drive gives no file identities (FAT or exFAT, say), which get needs to prove its own files again, so nothing was done.", "not_a_folder").with_path(given));
    };
    let to_shown = guard::check_path(walked.as_path(), Path::new(""), &guard::NoPlaces).map(|x| x.shown()).unwrap_or_else(|_| walked.as_path().to_path_buf());
    // The command line's own record for this folder, and its lock: a refused own folder means
    // nothing is sent and nothing is written. Records over 30 days old that list no part go.
    let own = guard::own_folder(&svc.paths.local_data, &["cli", "get"], true).map_err(|r| cli::own_refusal("local data", r, &svc.paths.local_data))?;
    prune_records(&own);
    let record_name = format!("{key}.json");
    let _lock = own.lock(&format!("{key}.lock")).map_err(|e| match e {
        guard::AtError::Busy => Failure::new("busy", "Another get is downloading into this folder now, so nothing was done.").with_state("record_busy").with_path(given),
        e => Failure::new("io", "get's own record for this folder could not be locked, so nothing was done.").with_detail(e.word()).with_path(given),
    })?;
    let (mut record, record_read) = read_record(&own, &record_name);
    // The site: judged, its cool-down looked at, logged in.
    let open = cli::connect(svc, &a.site, "get", a.passive, deadline)?;
    let site = open.site.clone();
    let engine = open.engine.as_ref();
    let limit = call.parsed().number("--limit").unwrap_or(200) as usize;
    // The plan, from the server's listings, within its bounds.
    let (mut items, mut rows) = (Vec::new(), Rows::new(limit));
    let mut top = std::collections::HashSet::new();
    let mut budget = Budget { items: 0, path_bytes: 0, deadline };
    for p in &a.paths {
        match plan(engine, &open.start, p, &mut budget, &to_shown, &mut items, &mut rows, &mut top) {
            Ok(()) => {}
            Err(stop) => {
                engine.disconnect();
                return Err(match stop {
                    PlanStop::TooMany => Failure::refused("The paths asked hold more than get takes at once (100000 files and folders, 64 MB of paths), so nothing was downloaded; ask for a folder further down.", "too_many").with_items(vec![obj! { "items" => budget.items, "path_bytes" => budget.path_bytes }]),
                    PlanStop::Fail(e) => cli::read_failure(e, "listing"),
                });
            }
        }
    }
    let local = |rel: &[String]| rel.iter().fold(to_shown.clone(), |p, n| p.join(n)).to_string_lossy().into_owned();
    // What is already here, and what a resume would go on with: the bytes the server will send.
    let mut chain = Chain::new(&walked);
    let mut needed = 0u64;
    for it in items.iter().filter(|i| !i.dir) {
        let (dirs, name) = it.rel.split_at(it.rel.len() - 1);
        let Ok(folder) = chain.at(dirs, false) else {
            needed = needed.saturating_add(it.size);
            continue;
        };
        if matches!(look(folder, &name[0]), Ok(Some(_))) {
            continue;
        }
        let have = if a.resume { record.parts.iter().find(|r| r.site == site.id && r.remote == it.remote && r.rel == it.rel).and_then(|r| prove(folder, r).map(|(_, len)| (r, len))).filter(|(r, len)| r.size == it.size && r.mtime == it.mtime && it.mtime != 0 && *len <= it.size).map_or(0, |(_, len)| len) } else { 0 };
        needed = needed.saturating_add(it.size.saturating_sub(have));
    }
    chain.open.clear();
    if needed > a.max_bytes {
        engine.disconnect();
        return Err(Failure::refused("The files to download add up to more than --max-bytes, so nothing was downloaded.", "max_bytes").with_items(vec![obj! { "needed" => needed, "max_bytes" => a.max_bytes }]));
    }
    if let Some(free) = (svc.free)(walked.as_path())
        && free < needed.saturating_add(DISK_MARGIN)
    {
        engine.disconnect();
        return Err(Failure::refused("The --to folder's drive has too little free space for the files (with 512 MB to spare), so nothing was downloaded.", "disk_space").with_items(vec![obj! { "needed" => needed, "free" => free }]));
    }
    // The site's Agents switch, read again every few seconds while files come down (also in the
    // middle of a file): switched off, the file in flight stops, its part kept.
    let last_check = std::cell::Cell::new(Instant::now());
    let open_still = || {
        if last_check.get().elapsed() < RECHECK {
            return true;
        }
        last_check.set(Instant::now());
        cli::load(svc).ok().is_some_and(|s| s.sites.iter().any(|x| x.id == site.id && x.agents() != "off"))
    };
    // The downloads, one file at a time.
    let zone = vibeftp_core::protocol::zone_identifier(&vibeftp_core::protocol::host_url(&site).unwrap_or_default());
    let received_all = Arc::new(AtomicU64::new(0));
    let mut left_alone: Vec<String> = Vec::new();
    let mut swept: std::collections::HashSet<Vec<String>> = std::collections::HashSet::new();
    let mut stop: Option<(&'static str, Failure)> = None;
    let mut iter = items.iter();
    for it in iter.by_ref() {
        if Instant::now() >= deadline {
            stop = Some(("deadline", Failure::new("partial", "get did not finish within --max; what is done is kept, and --resume goes on with the rest.").with_state("deadline")));
            rows.push(Row::new(&it.remote, Some(local(&it.rel)), (!it.dir).then_some(it.size), "not_done", Some("deadline")));
            break;
        }
        if !open_still() {
            stop = Some(("site_closed", site_closed()));
            rows.push(Row::new(&it.remote, Some(local(&it.rel)), (!it.dir).then_some(it.size), "not_done", Some("site_closed")));
            break;
        }
        if it.dir {
            if let Err(e) = chain.at(&it.rel, true) {
                rows.push(Row::new(&it.remote, Some(local(&it.rel)), None, "skipped", Some(e.reason())));
            }
            continue;
        }
        let ctx = Fetch { record: &mut record, own: &own, record_name: &record_name, site: &site, engine, zone: &zone, a: &a, received_all: &received_all, deadline, keep: &open_still, left_alone: &mut left_alone, swept: &mut swept };
        let (row, halt) = fetch(it, &mut chain, ctx, &local(&it.rel));
        rows.push(row);
        if let Some(h) = halt {
            stop = Some(h);
            break;
        }
    }
    let reason = stop.as_ref().map(|s| s.0);
    for it in iter {
        rows.push(Row::new(&it.remote, Some(local(&it.rel)), (!it.dir).then_some(it.size), "not_done", reason));
    }
    engine.disconnect();
    drop(chain);
    // A record that lists no part any more goes (by its handle); one that still does stays.
    if record.parts.is_empty() {
        let _ = guard::delete_at(own.held(), OsStr::new(&record_name));
    }
    let (down, resumed, exists, skipped, failed, not_done) = (rows.count("downloaded"), rows.count("resumed"), rows.count("exists"), rows.count("skipped"), rows.count("failed"), rows.count("not_done"));
    let received = received_all.load(Ordering::Relaxed);
    let head = match stop.as_ref().map(|s| s.0) {
        Some("deadline") => "get stopped at --max: ",
        Some("site_closed") => "get stopped, the site was closed to agents: ",
        Some(_) => "get stopped: ",
        None if failed > 0 => "get finished with failures: ",
        None => "",
    };
    let summary = format!(
        "{head}{} file{} downloaded ({}) from {}{}{}{}{}.",
        down + resumed,
        if down + resumed == 1 { "" } else { "s" },
        cli::size_words(received),
        cli::label(&site),
        if exists > 0 { format!("; {exists} already here, left as they are") } else { String::new() },
        if skipped > 0 { format!("; {skipped} skipped") } else { String::new() },
        if failed > 0 { format!("; {failed} failed") } else { String::new() },
        if not_done > 0 { format!("; {not_done} not done") } else { String::new() },
    );
    let mut r = J::result(summary, vec![("to", J::from(to_shown.to_string_lossy().into_owned()))]);
    let (kept, total) = rows.kept();
    r.set("files", J::Arr(kept));
    r.set("files_total", total);
    r.set("more", total > limit);
    r.set("counts", obj! { "downloaded" => down, "resumed" => resumed, "exists" => exists, "skipped" => skipped, "failed" => failed, "not_done" => not_done });
    r.set("received", received);
    r.set("parts_left", record.parts.iter().filter(|p| p.site == site.id).count());
    r.set("left_alone", J::Arr(left_alone.iter().take(100).map(|n| J::from(n.as_str())).collect()));
    r.set("left_alone_total", left_alone.len());
    r.set("record_read", record_read);
    r.set("mark_of_the_web", true);
    let error = match stop {
        Some((_, f)) => Some(f),
        None if failed > 0 || not_done > 0 => Some(Failure::new("partial", "Some files were not downloaded; the rows say why.")),
        None => None,
    };
    Ok(Outcome { result: Some(r), error })
}

fn site_closed() -> Failure {
    Failure::refused("The site was closed to scripts and agents (or removed) in VibeFTP's window while get ran, so it stopped; the file in flight is kept as a part.", "needs_window").with_detail("agents_off")
}

/// Records over 30 days old that list no part (or cannot be read) are deleted by the own folder's
/// pruner: their downloads are long done or given up.
fn prune_records(own: &guard::OwnFolder) {
    let Ok(listing) = own.list(10_000) else { return };
    let mut gone = std::collections::HashSet::new();
    for e in listing.entries.iter().filter(|e| e.is_plain_file()) {
        let name = e.name.to_string_lossy().into_owned();
        if name.ends_with(".json") && read_record(own, &name).0.parts.is_empty() {
            gone.insert(e.name.clone());
        }
    }
    let _ = own.prune(&|n| gone.contains(n), Duration::from_secs(30 * 86_400));
}

/// What one file's fetch works with.
struct Fetch<'a> {
    record: &'a mut Record,
    own: &'a guard::OwnFolder,
    record_name: &'a str,
    site: &'a Site,
    engine: &'a dyn Engine,
    zone: &'a str,
    a: &'a GetArgs,
    received_all: &'a Arc<AtomicU64>,
    deadline: Instant,
    keep: &'a dyn Fn() -> bool,
    left_alone: &'a mut Vec<String>,
    /// The folders whose stray parts were looked at already (`sweep_parts`).
    swept: &'a mut std::collections::HashSet<Vec<String>>,
}

/// One file fetched: its row, and why the whole get must stop (a dead link, the deadline, the byte
/// cap, the site closed, a full disk, a record that cannot be written).
fn fetch(it: &Item, chain: &mut Chain, f: Fetch, shown: &str) -> (Row, Option<(&'static str, Failure)>) {
    let Fetch { record, own, record_name, site, engine, zone, a, received_all, deadline, keep, left_alone, swept } = f;
    let row = |state, reason| Row::new(&it.remote, Some(shown.to_string()), Some(it.size), state, reason);
    let (dirs, name) = it.rel.split_at(it.rel.len() - 1);
    let name = &name[0];
    let folder = match chain.at(dirs, true) {
        Ok(f) => f,
        Err(e) => return (row("skipped", Some(e.reason())), None),
    };
    if swept.insert(dirs.to_vec()) {
        sweep_parts(folder, dirs, record, left_alone);
    }
    match look(folder, name) {
        Ok(None) => {}
        Ok(Some(i)) => {
            let mut r = row("exists", None);
            r.size_here = (!i.is_dir()).then_some(i.size);
            if i.is_dir() || i.is_link() {
                r.reason = Some(if i.is_link() { "link" } else { "folder_in_way" });
            }
            return (r, None);
        }
        Err(code) => {
            let mut r = row("failed", Some("local_error"));
            r.detail = Some(core::os_words(&std::io::Error::from_raw_os_error(code)));
            return (r, None);
        }
    }
    // A part this command line left for this very file: proved, then gone on with (--resume) or
    // deleted by its handle; one that cannot be proved is left where it is, and said.
    let mut start: Option<(std::fs::File, u64, String)> = None;
    if let Some(k) = record.parts.iter().position(|r| r.site == site.id && r.remote == it.remote && r.rel == it.rel) {
        let rec = record.parts[k].clone();
        match prove(folder, &rec) {
            Some((f, len)) if a.resume && rec.size == it.size && rec.mtime == it.mtime && it.mtime != 0 && len <= it.size => {
                // Marked again (the same text) before anything is added.
                let _ = mark_of_the_web(&f, zone);
                start = Some((f, len, rec.temp.clone()));
            }
            Some((f, _)) => {
                let _ = delete_by(f.as_raw_handle() as HANDLE);
                record.parts.remove(k);
            }
            None => {
                left_alone.push(rec.temp.clone());
                record.parts.remove(k);
            }
        }
        let _ = write_record(own, record_name, record);
    }
    let resumed = start.is_some();
    let mut tries = 0;
    loop {
        tries += 1;
        let (file, offset, temp) = match start.take() {
            Some(s) => s,
            None => match new_part(folder, it, site, record, own, record_name, zone) {
                Ok(s) => s,
                Err((r, halt)) => {
                    let mut x = row("failed", Some(r));
                    x.detail = halt.as_ref().and_then(|h| h.1.detail.clone());
                    return (x, halt);
                }
            },
        };
        let forget = |record: &mut Record| {
            record.parts.retain(|r| !(r.temp == temp && r.rel == it.rel));
            let _ = write_record(own, record_name, record);
        };
        let place = |record: &mut Record, received: u64| -> (Row, Option<(&'static str, Failure)>) {
            match rename_no_replace(file.as_raw_handle() as HANDLE, folder, &units(name)) {
                Ok(()) => {
                    forget(record);
                    let mut x = row(if resumed { "resumed" } else { "downloaded" }, None);
                    x.received = received;
                    (x, None)
                }
                Err(e) => {
                    let _ = delete_by(file.as_raw_handle() as HANDLE);
                    forget(record);
                    let appeared = matches!(e.raw_os_error(), Some(183 | 80));
                    let mut x = row(if appeared { "exists" } else { "failed" }, Some(if appeared { "changed" } else { "local_error" }));
                    x.received = received;
                    x.detail = (!appeared).then(|| core::os_words(&e));
                    (x, None)
                }
            }
        };
        // A proved part that is whole already only takes its name.
        if offset > 0 && it.size > 0 && offset == it.size {
            return place(record, 0);
        }
        let Ok(clone) = file.try_clone() else {
            return (row("failed", Some("local_error")), None);
        };
        let cancel = Arc::new(AtomicBool::new(false));
        let over = Arc::new(AtomicBool::new(false));
        let base = received_all.load(Ordering::Relaxed);
        let report: cli::Report = {
            let (cancel, over, all, max) = (cancel.clone(), over.clone(), received_all.clone(), a.max_bytes);
            Arc::new(move |done: u64| {
                let got = base.saturating_add(done.saturating_sub(offset));
                all.store(got.min(max), Ordering::Relaxed);
                if got > max {
                    over.store(true, Ordering::Relaxed);
                    cancel.store(true, Ordering::Relaxed);
                }
            })
        };
        let source = (offset > 0).then_some((it.size, it.mtime));
        let got = engine.download(&it.remote, clone, offset, Some(it.size).filter(|&s| s > 0), source, cancel, report, deadline, keep);
        // The engine's work has ended (the wrapper waits for it): what is on disk is what came.
        let mut len = file.metadata().map(|m| m.len()).unwrap_or(offset);
        if over.load(Ordering::Relaxed) {
            // Exactly the cap, never more: the bytes past it are cut off the part.
            let allowed = a.max_bytes.saturating_sub(base);
            if len > offset + allowed && file.set_len(offset + allowed).is_ok() {
                len = offset + allowed;
            }
        }
        let received = len.saturating_sub(offset);
        received_all.store(base.saturating_add(received), Ordering::Relaxed);
        let fail = |state: &'static str, reason: &'static str, detail: Option<String>| {
            let mut x = row(state, Some(reason));
            x.received = received;
            x.detail = detail;
            x
        };
        let drop_part = |record: &mut Record| {
            let _ = delete_by(file.as_raw_handle() as HANDLE);
            forget(record);
        };
        match got {
            Ok(()) => {
                if it.size > 0 && len != it.size {
                    drop_part(record);
                    return (fail("failed", "server_error", Some("length".into())), None);
                }
                return place(record, received);
            }
            Err(Fail::Deadline) => {
                return (fail("not_done", "deadline", None), Some(("deadline", Failure::new("partial", "get did not finish within --max; what is done is kept, and --resume goes on with the rest.").with_state("deadline"))));
            }
            Err(Fail::Stopped) => return (fail("not_done", "site_closed", None), Some(("site_closed", site_closed()))),
            Err(Fail::App(_)) if over.load(Ordering::Relaxed) => {
                // A server that gave no size: a part of it can never be resumed, so it goes.
                if it.size == 0 {
                    drop_part(record);
                    return (fail("not_done", "max_bytes", None), Some(("max_bytes", Failure::new("partial", "The bytes received reached --max-bytes, so get stopped; the server gave no size for that file, so its part was removed.").with_state("max_bytes"))));
                }
                return (fail("not_done", "max_bytes", None), Some(("max_bytes", Failure::new("partial", "The bytes received reached --max-bytes, so get stopped; --resume with a larger --max-bytes goes on.").with_state("max_bytes"))));
            }
            // The server's file is not the one the part was proved against, or a resume the server
            // will not take: the part goes and the file starts again, once.
            Err(Fail::App(e)) if offset > 0 && tries == 1 && !e.is_connection_error() => {
                drop_part(record);
                continue;
            }
            Err(Fail::App(e)) if e.is_connection_error() => {
                return (fail("not_done", "connection", Some(e.kind())), Some(("connection", Failure::new("partial", "The connection to the server dropped, so get stopped; --resume goes on with the rest.").with_detail(e.kind()))));
            }
            Err(Fail::App(e)) if e.is_storage_error() => {
                drop_part(record);
                return (fail("failed", "disk_full", Some(e.kind())), Some(("disk_full", Failure::new("partial", "The drive is full (or a quota was reached), so get stopped.").with_state("disk_space"))));
            }
            Err(Fail::App(e)) => {
                drop_part(record);
                let reason = if matches!(e, AppError::SourceChanged { .. }) { "changed" } else { "server_error" };
                return (fail("failed", reason, Some(e.kind())), None);
            }
        }
    }
}

/// A new part for `it`: made new by its folder's handle, its id read through that handle and
/// recorded (with the file it is a part of) before any byte goes into it: a record that cannot be
/// written means the part is deleted again and the get stops (nothing is downloaded without it).
/// Then the Mark of the Web goes on it. The reason and the stop on a failure.
#[allow(clippy::type_complexity)]
fn new_part(folder: HANDLE, it: &Item, site: &Site, record: &mut Record, own: &guard::OwnFolder, record_name: &str, zone: &str) -> Result<(std::fs::File, u64, String), (&'static str, Option<(&'static str, Failure)>)> {
    let record_stop = || ("local_error", Some(("record", Failure::new("io", "get's own record could not be written, so it stopped (nothing is downloaded without it).").with_detail("record"))));
    if record.parts.len() >= RECORD_PARTS {
        return Err(record_stop());
    }
    let temp = format!(".vibeftp-cli-{}.part", random_hex());
    let file = open_part(folder, &temp, true).map_err(|_| ("local_error", None))?;
    let Some(id) = info(file.as_raw_handle() as HANDLE).ok().and_then(|i| i.id) else {
        let _ = delete_by(file.as_raw_handle() as HANDLE);
        return Err(("local_error", None));
    };
    record.parts.push(PartRec { site: site.id.clone(), remote: it.remote.clone(), rel: it.rel.clone(), temp: temp.clone(), id: Some(id_text(id)), size: it.size, mtime: it.mtime });
    if !write_record(own, record_name, record) {
        let _ = delete_by(file.as_raw_handle() as HANDLE);
        record.parts.pop();
        return Err(record_stop());
    }
    // Marked before any byte lands, as the window marks a download (best effort, as there).
    let _ = mark_of_the_web(&file, zone);
    Ok((file, 0, temp))
}
