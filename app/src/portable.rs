//! Portable mode, for a USB stick (VibeRepos', copied). Decided at start, before anything is
//! read: VibeFTP is portable when a file named `portable` (exactly, any case, no extension; a
//! folder does not count) sits next to the exe, or the exe's volume is removable (`GetDriveTypeW`
//! DRIVE_REMOVABLE, or its disk reports a USB, SD or MMC bus through `IOCTL_STORAGE_QUERY_PROPERTY`
//! on the volume opened with no access rights: a USB SSD calls itself a fixed disk). The PC's own
//! disk is never a stick: when the exe is on the volume that holds the Windows folder or the
//! user's Local AppData folder, only the `portable` file makes it portable, whatever the drive
//! type or the bus says (a laptop's built-in eMMC storage reports an SD or MMC bus, and Windows
//! can be started from a USB disk). When portable, its
//! sites, trusted servers and settings live in `<exe folder>\VibeFTP-data\config\` and the edit
//! copies and the command line's records in `<exe folder>\VibeFTP-data\local\`, created on the
//! first write, and nothing goes to the PC's profile or registry. No password is saved (the window
//! asks at each connect) and there are no updates (the installer would put VibeFTP in the
//! profile). A folder it cannot write to keeps changes in memory.
//!
//! The exe's path is its final path (a junction or a subst drive resolved), so the marker and the
//! data folder are where the exe really is.
use std::path::{Path, PathBuf};

/// The data folder's name beside the exe.
pub const DATA: &str = "VibeFTP-data";

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Mode {
    /// Installed (or run from a fixed disk): the profile's folders.
    Installed,
    /// Portable, settings beside the exe.
    Portable { dir: PathBuf },
    /// Portable, but the exe's folder cannot be written, or `link` (`VibeFTP-data`, or `config` or
    /// `local` in it) is a link that is never written through: settings in memory only.
    ReadOnly { dir: PathBuf, link: Option<PathBuf> },
}

impl Mode {
    pub fn portable(&self) -> bool {
        !matches!(self, Mode::Installed)
    }

    /// The exe's folder of a portable copy.
    pub fn dir(&self) -> Option<&Path> {
        match self {
            Mode::Installed => None,
            Mode::Portable { dir } | Mode::ReadOnly { dir, .. } => Some(dir),
        }
    }
}

/// The marker's name: `portable`, any case, nothing more.
pub fn is_marker(name: &std::ffi::OsStr) -> bool {
    name.to_str().is_some_and(|n| n.eq_ignore_ascii_case("portable"))
}

/// A file (not a folder) named `portable` in `dir`.
pub fn has_marker(dir: &Path) -> bool {
    let Ok(rd) = std::fs::read_dir(dir) else { return false };
    rd.flatten().take(10_000).any(|e| is_marker(&e.file_name()) && e.file_type().is_ok_and(|t| t.is_file()))
}

/// The bus types that make a disk a stick or a card.
pub fn removable_bus(bus: i32) -> bool {
    use windows_sys::Win32::Storage::FileSystem::{BusTypeMmc, BusTypeSd, BusTypeUsb};
    bus == BusTypeUsb || bus == BusTypeSd || bus == BusTypeMmc
}

/// Whether the exe's volume is one of the PC's own (`own`: the Windows folder's and the user's
/// Local AppData folder's), by volume name (`\\?\Volume{...}\`). A name that could not be read
/// matches nothing.
pub fn own_volume(exe: Option<&[u16]>, own: &[Option<Vec<u16>>]) -> bool {
    exe.is_some_and(|e| !e.is_empty() && own.iter().flatten().any(|o| o.as_slice() == e))
}

/// The root of the volume a path is on (`GetVolumePathNameW`), NUL-terminated.
fn volume_root(path: &Path) -> Option<Vec<u16>> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::GetVolumePathNameW;
    let mut p: Vec<u16> = path.as_os_str().encode_wide().collect();
    p.push(0);
    let mut root = vec![0u16; 1024];
    // SAFETY: NUL-terminated in, a buffer and its length out.
    (unsafe { GetVolumePathNameW(p.as_ptr(), root.as_mut_ptr(), root.len() as u32) } != 0).then_some(root)
}

/// The volume's own name (`\\?\Volume{...}\`, no NUL) for a root from `volume_root`.
fn volume_name(root: &[u16]) -> Option<Vec<u16>> {
    use windows_sys::Win32::Storage::FileSystem::GetVolumeNameForVolumeMountPointW;
    let mut name = vec![0u16; 64];
    // SAFETY: the root (NUL-terminated), a buffer of 50+ units.
    if unsafe { GetVolumeNameForVolumeMountPointW(root.as_ptr(), name.as_mut_ptr(), name.len() as u32) } == 0 {
        return None;
    }
    let n = name.iter().position(|&c| c == 0)?;
    name.truncate(n);
    Some(name)
}

/// The names of the PC's own volumes: the Windows folder's and the user's Local AppData folder's.
/// Only a folder on a drive letter is asked about (one on a share is never contacted, and no stick
/// is a share); Local AppData is fetched without Windows checking that it is there.
fn own_volumes() -> [Option<Vec<u16>>; 2] {
    use windows_sys::Win32::UI::Shell::FOLDERID_LocalAppData;
    let name = |p: Option<PathBuf>| p.filter(|p| drive_of(p).is_some()).and_then(|p| volume_root(&p)).and_then(|r| volume_name(&r));
    [name(crate::host::windows_dir(false)), name(crate::cli_guard::known_folder_unverified(&FOLDERID_LocalAppData))]
}

/// The exe's volume is removable: by drive type, or by its disk's bus. Never the PC's own disk
/// (`own_volume`), asked first: an installed copy there must stay installed. The window and the
/// command line both ask here.
pub fn on_removable(exe: &Path) -> bool {
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::*;
    use windows_sys::Win32::System::IO::DeviceIoControl;
    use windows_sys::Win32::System::Ioctl::{IOCTL_STORAGE_QUERY_PROPERTY, PropertyStandardQuery, STORAGE_DEVICE_DESCRIPTOR, STORAGE_PROPERTY_QUERY, StorageDeviceProperty};
    let Some(root) = volume_root(exe) else { return false };
    let name = volume_name(&root);
    if own_volume(name.as_deref(), &own_volumes()) {
        return false;
    }
    // SAFETY: the root just read.
    if unsafe { GetDriveTypeW(root.as_ptr()) } == 2 {
        return true; // DRIVE_REMOVABLE
    }
    let Some(name) = name else { return false };
    // `\\?\Volume{…}\` without its last backslash opens the volume itself.
    let mut dev = name[..name.len().saturating_sub(1)].to_vec();
    dev.push(0);
    // SAFETY: no access rights asked: a query of the device only; closed below.
    let h = unsafe { CreateFileW(dev.as_ptr(), 0, FILE_SHARE_READ | FILE_SHARE_WRITE, std::ptr::null(), OPEN_EXISTING, 0, std::ptr::null_mut()) };
    if h == INVALID_HANDLE_VALUE {
        return false;
    }
    let q = STORAGE_PROPERTY_QUERY { PropertyId: StorageDeviceProperty, QueryType: PropertyStandardQuery, AdditionalParameters: [0] };
    let mut out = [0u64; 128];
    let mut got = 0u32;
    // SAFETY: the query in, a 1 KiB aligned buffer out; the handle closed below.
    let ok = unsafe { DeviceIoControl(h, IOCTL_STORAGE_QUERY_PROPERTY, (&q as *const STORAGE_PROPERTY_QUERY).cast(), size_of::<STORAGE_PROPERTY_QUERY>() as u32, out.as_mut_ptr().cast(), 1024, &mut got, std::ptr::null_mut()) } != 0;
    // SAFETY: the handle opened above, closed once.
    unsafe { CloseHandle(h) };
    if !ok || (got as usize) < size_of::<STORAGE_DEVICE_DESCRIPTOR>() {
        return false;
    }
    // SAFETY: the buffer holds a descriptor of at least its own size, 8-aligned.
    let d = unsafe { &*(out.as_ptr() as *const STORAGE_DEVICE_DESCRIPTOR) };
    removable_bus(d.BusType)
}

/// The folder can be written: a probe file of this process's own, made create-new and removed.
/// The window's alone: the command line never writes a probe file.
pub fn writable(dir: &Path) -> bool {
    let probe = dir.join(format!("VibeFTP-write-test.{}.tmp", std::process::id()));
    match std::fs::OpenOptions::new().write(true).create_new(true).open(&probe) {
        Ok(f) => {
            drop(f);
            let _ = std::fs::remove_file(&probe);
            true
        }
        Err(_) => false,
    }
}

/// The exe's final path: a junction, symbolic link or subst drive on the way resolved (the
/// `\\?\` prefix dropped again). The path as given when it cannot be resolved.
pub fn final_path(exe: &Path) -> PathBuf {
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{CreateFileW, FILE_FLAG_BACKUP_SEMANTICS, FILE_NAME_NORMALIZED, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, GetFinalPathNameByHandleW, OPEN_EXISTING, VOLUME_NAME_DOS};
    let w = crate::host::wide_path(exe);
    // SAFETY: a NUL-terminated path; no access rights asked; closed below.
    let h = unsafe { CreateFileW(w.as_ptr(), 0, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, std::ptr::null(), OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, std::ptr::null_mut()) };
    if h == INVALID_HANDLE_VALUE {
        return exe.to_path_buf();
    }
    let mut buf = vec![0u16; 32 * 1024];
    // SAFETY: a buffer of the length given; the handle is open.
    let n = unsafe { GetFinalPathNameByHandleW(h, buf.as_mut_ptr(), buf.len() as u32, FILE_NAME_NORMALIZED | VOLUME_NAME_DOS) } as usize;
    // SAFETY: opened above, closed once.
    unsafe { CloseHandle(h) };
    if n == 0 || n >= buf.len() {
        return exe.to_path_buf();
    }
    strip_verbatim(&buf[..n])
}

/// `\\?\C:\x` as `C:\x`, `\\?\UNC\s\x` as `\\s\x`; other forms as they are.
pub fn strip_verbatim(units: &[u16]) -> PathBuf {
    let pre = |p: &str| p.encode_utf16().collect::<Vec<u16>>();
    if units.starts_with(&pre("\\\\?\\UNC\\")) {
        let mut v = pre("\\\\");
        v.extend_from_slice(&units[8..]);
        crate::host::path_from_wide(&v)
    } else if units.starts_with(&pre("\\\\?\\")) && units.get(5) == Some(&(b':' as u16)) {
        crate::host::path_from_wide(&units[4..])
    } else {
        crate::host::path_from_wide(units)
    }
}

/// The mode for an exe at `exe` (its final path). The window's alone: it writes a probe file. A
/// `VibeFTP-data` that is a link, or whose `config` or `local` folder is one, makes the copy
/// read-only as a folder that cannot be written does, and is named as the reason: nothing is
/// written through it.
pub fn detect(exe: &Path) -> Mode {
    let Some(dir) = exe.parent().map(Path::to_path_buf) else { return Mode::Installed };
    if !(has_marker(&dir) || on_removable(exe)) {
        return Mode::Installed;
    }
    let link = data_link(&dir);
    if link.is_none() && writable(&dir) { Mode::Portable { dir } } else { Mode::ReadOnly { dir, link } }
}

/// Whether `<dir>\VibeFTP-data`, or `config` or `local` right under it, is a link (a junction or
/// a symbolic link). The shared library takes no link from the data folders down, but the top one
/// sits above them, where it goes through a junction to a local disk (a profile moved by one
/// works), and the window's own store follows any of the three: so the window and the command
/// line refuse such a link themselves, or anyone holding the stick could send their writes into
/// another folder.
pub fn data_root_is_link(dir: &Path) -> bool {
    data_link(dir).is_some()
}

/// The link `data_root_is_link` found: `<dir>\VibeFTP-data` itself, or `config` or `local` right
/// under it (the window's store and its edit copies use plain paths there, so a link at either
/// would carry its writes off just the same). None when all three are folders or missing. A folder
/// OneDrive keeps carries a reparse point too, but one that leads nowhere else: std says symlink
/// only for a symbolic link or a junction, so such a folder is the plain folder it looks like.
pub fn data_link(dir: &Path) -> Option<PathBuf> {
    let data = dir.join(DATA);
    [data.clone(), data.join("config"), data.join("local")].into_iter().find(|p| std::fs::symlink_metadata(p).is_ok_and(|m| m.file_type().is_symlink()))
}

/// The app's folders of a portable copy: `config` for sites, trusted servers and settings, `local`
/// for the rest (a development profile's is `data`). No home folder: the window sets the user's
/// own as its local pane's start (only read there); the command line has no local pane.
/// `read_only`: the folder cannot be written.
pub fn paths(dir: &Path, read_only: bool) -> vibeftp_core::Paths {
    let data = dir.join(DATA);
    vibeftp_core::Paths {
        config: data.join("config"),
        local_data: data.join("local"),
        home: None,
        portable: Some(vibeftp_core::Portable { drive: drive_of(dir), read_only, link: None }),
    }
}

/// The drive letter a path is on (`C` for `C:\x`), None for a share or anything else.
pub fn drive_of(p: &Path) -> Option<char> {
    let b = p.as_os_str().to_str()?.as_bytes();
    (b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'\\').then(|| (b[0] as char).to_ascii_uppercase())
}

/// The command line, right before its first write into a portable copy's folders: makes
/// `<dir>\VibeFTP-data` itself, that one folder only (never a folder above it), so a fresh copy
/// whose window never ran can write too. A folder already there is fine (`data_root_is_link` then
/// says whether it may be used). Nothing is followed or written through here: the shared library
/// walks the folders down from the drive afterwards (from `config` and `local` down no link at all
/// is taken).
pub fn make_data_root(dir: &Path) -> std::io::Result<()> {
    match std::fs::create_dir(dir.join(DATA)) {
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
        r => r,
    }
}
