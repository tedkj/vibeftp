//! What the engine needs from the program around it: somewhere to report to, a way to hand
//! files to the shell, and the folders it keeps its files in. The app (`app/src/host.rs`) posts
//! the events to its UI event loop.

use crate::error::Result;
use crate::types::{Conflict, EditChanged, LogLine, Progress, SessionState, Skipped};
use std::path::{Path, PathBuf};

/// What the engine reports while it works.
pub enum Event {
    /// Bytes moved on a transfer (at most every 80 ms per transfer, plus each file's end).
    Progress(Progress),
    /// A transfer is parked on a conflict prompt until `Core::resolve_conflict` answers it.
    Conflict(Conflict),
    /// Items a tree transfer left out, with why.
    Skipped(Skipped),
    /// A transfer of one file ended with nothing sent, by the answer to its question: Skip, or
    /// Resume on a file that was whole already. The destination is as it was. Like `Skipped`, it
    /// may reach the host before or after the transfer's own result.
    LeftAsIs { id: String },
    /// Connections in a session's pool, with an optional note ("Reconnecting…").
    SessionState(SessionState),
    /// An edit copy was saved (it stopped changing): queue its upload.
    EditChanged(EditChanged),
    /// A protocol log line.
    Log(LogLine),
    /// Something the user must see and dismiss, not a toast that fades: a damaged sites.json or
    /// known_hosts.json was kept aside (`path`: the kept copy).
    Notice { text: String, path: Option<String> },
}

pub trait Host: Send + Sync + 'static {
    /// Called from any thread, often from inside a transfer: must not block.
    fn emit(&self, event: Event);
    /// Open a file with its default app, or with the program `with` when given.
    fn open_path(&self, path: &str, with: Option<&str>) -> Result<()>;
    /// Show a file selected in its folder (Explorer).
    fn reveal(&self, path: &str) -> Result<()>;
}

/// Folders the engine keeps its files in.
#[derive(Clone, Debug)]
pub struct Paths {
    /// sites.json and known_hosts.json (`%APPDATA%\com.tedkj.vibeftp`, named by the app id).
    pub config: PathBuf,
    /// Per-user local data; edit copies live under `edit` (`%LOCALAPPDATA%\com.tedkj.vibeftp`).
    pub local_data: PathBuf,
    /// The user's home folder, the local pane's default. `None` when the system has none.
    pub home: Option<PathBuf>,
    /// A portable copy (run from a USB stick, or with a file named portable beside the exe): the
    /// two folders above are in VibeFTP-data beside the exe. None for an installed copy.
    pub portable: Option<Portable>,
}

/// What a portable copy does differently. It never saves a password: Windows' Credential
/// Manager belongs to this user on this PC, not to the stick, so the window asks at each
/// connect. A path on the copy's own drive is kept as `?:\rest`, so it follows the stick when
/// it gets another letter on another PC.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Portable {
    /// The exe's drive letter now (None when it has none, on a share).
    pub drive: Option<char>,
    /// The copy's folder cannot be written (a locked stick): sites and trusted servers are read,
    /// changes are kept in memory until the window closes, and nothing is written.
    pub read_only: bool,
    /// Why it is read-only when the folder could be written: VibeFTP-data, or `config` or `local`
    /// in it, is this link, which the copy never writes through.
    pub link: Option<PathBuf>,
}

/// What the window says of a read-only portable copy whose data folder is `link`: it is a link,
/// and not used (the folder itself may well be writable).
pub fn link_text(link: &Path) -> String {
    format!("{} is a link to another place, which this copy cannot use", link.display())
}

/// What `?:\` stands for in a kept path: the portable copy's own drive. `?` is never a drive
/// letter, so a kept path cannot be mistaken for a real one.
const SAME_DRIVE: &str = "?:\\";

impl Portable {
    /// A path as it is kept: one on the copy's own drive as `?:\rest`, any other as typed.
    pub fn keep(&self, path: &str) -> String {
        let b = path.as_bytes();
        match self.drive {
            Some(d) if b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'\\' && (b[0] as char).eq_ignore_ascii_case(&d) => {
                format!("{SAME_DRIVE}{}", &path[3..])
            }
            _ => path.to_string(),
        }
    }

    /// A kept path as it is now: `?:\rest` on the copy's drive (left as kept when the copy has no
    /// drive letter), any other as it was typed.
    pub fn resolve(&self, kept: &str) -> String {
        match (kept.strip_prefix(SAME_DRIVE), self.drive) {
            (Some(rest), Some(d)) => format!("{d}:\\{rest}"),
            _ => kept.to_string(),
        }
    }

    /// Every local path a site keeps (its key file, its local folder, the last local folder and
    /// the bookmarks' local folders), through `f`.
    pub fn site_paths(site: &mut crate::types::Site, f: impl Fn(&str) -> String) {
        for p in [&mut site.key_path, &mut site.local_path, &mut site.last_local] {
            *p = f(p);
        }
        for b in &mut site.bookmarks {
            b.local = f(&b.local);
        }
    }
}
