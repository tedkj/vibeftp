//! Background runs for a VibeWare command-line companion (family rules F22, F24-F26).
//!
//! SHARED: this file is the same, byte for byte, in every VibeWare app whose companion has a
//! `start` command. Its home is VibePing (`src/cli_runs.rs`); it is changed only there, and the
//! other apps copy the finished file unchanged (compare SHA-256; its tests live with VibePing's,
//! in `local\tests\inline\src\cli_runs.rs` while the tests are off). So nothing in it names an
//! app or reaches into app code: everything app-specific, path rules included, comes in through
//! `Config` and `Host`. The one path into the crate is the family's path guard, `crate::cli_guard`
//! (every app with this file has that one too), for the runs folder itself: see "The runs folder".
//!
//! The runs folder: every file of the machinery there is made, written, read, listed, renamed,
//! deleted, locked and pruned through the folder held as itself (`cli_guard::own_folder` on the
//! data folder ITSELF, `Config::dir`'s parent, with the runs folder's name as its part): walked
//! from the drive down, a junction above the data folder judged by its local target as the guard
//! judges it, no link of any kind taken from the data folder down (`refused`, `link`, elevated or
//! not), and the folder held shared for reading and writing but never deleting while a command
//! works in it, so neither it nor any folder above it can be renamed, removed or swapped
//! meanwhile. Names in it are opened relative to that handle, as themselves (a link at a name is
//! never followed). Above the data folder only a JUNCTION onto a local disk is passed (judged by
//! its target, as the guard does): a SYMBOLIC link anywhere above it (a profile or `AppData`
//! moved by `mklink /D`) refuses every background run (`link`), as does a profile on a share
//! (`network`). The folder's refusal answers the guard's walk words (`cli_guard::WALK_STATES`:
//! `network`, `odd_name`, `placeholder`, `too_deep`, besides `link`): an app using this module
//! declares them in its states. One read goes by path: a run file handed to the app's reader (`Host::read`,
//! the app's rule and capped reader, which judge its last name as the guard does), while the
//! folder is held, so every folder on that path is the one walked. Every file named below keeps
//! its name and format of the builds before (`<id>.refused` may add a second line they ignore).
//! What it holds of anything: the runs folder (the app's own) for a command's
//! work, and a copy's slot, lock and place lock for its life; of the PERSON'S files only a
//! `--out` run file's folder, opened with attribute access for a moment to key it (and held for
//! the run's life by an elevated copy, `Taken`). Every read of a file here shares reading, writing
//! and deleting, and every whole-file save is a rename by handle with POSIX semantics where the
//! file system has them, so a companion reading a run file never makes another's save fail. FAT
//! and exFAT (a portable copy's data folder on a stick, a `--out` file there; measured on FAT32)
//! have no POSIX rename: a save that meets a reader holding the old file waits it out within the
//! replace's budget, a read-only file of the machinery's own there has its mark cleared by handle
//! (NTFS's ignore-read-only flag), and attributes come without the tag query FAT does not answer.
//!
//! What it does: run ids (`YYYYMMDD-HHMMSS-xxxx`), run files in the app's runs folder
//! (`<local_data>\runs\<id>.json`, or a file the caller named), `start <command> [args]` as the
//! detach form, the copy's take-over of the file `start` prepared (or, for a resume, of an
//! existing run in a state the app calls resumable), the cap on live runs counted by held slot
//! files, a lock file per run that says whether it is alive, requests to a run answered by the
//! run, `stop <id>` and the app's other requests worked from the id alone, `status <id>` reading
//! only that run's own file, the `runs` listing, the stale rule, the prune, settling a run whose
//! copy died (F22), ending a copy that hangs, whole-file saves that a panic's `failed` mark is
//! never overwritten by, app-level locks, and the detached process itself (`spawn_detached`).
//!
//! `start` (and `resume`) answer the truth. The copy takes its place first (`take_over`: a slot,
//! then the run's lock, and for a resume the check that the run may be resumed), then announces
//! itself in `<id>.taken` with its pid and start; only when that names `start`'s own child does
//! `start` put the run file in place and answer ok. A copy that refuses (at the cap, a lock held,
//! the app's own reason before it announces: `refuse_start`) writes `<id>.refused`, and `start`
//! answers that refusal; one that ends without either is `io`, one that does neither within
//! `TAKEOVER_WAIT_MS` is `io` too and gets no run file.
//!
//! Files in the runs folder, all named by the run's id:
//! - `<id>.json`: the run file (unless the caller put it elsewhere with `--out`).
//! - `<id>.tmp`: `start`'s reservation of the id (its own pid and start, and the name of its
//!   temporary run file), always here; `<id>.<pid>.tmp` here, or `<stem>.<pid>.tmp` beside the
//!   place when that is on another volume: a run file before it goes in place, or a save under way.
//! - `<id>.lock`: held by the run's copy for its whole life (no sharing, delete-on-close), also
//!   when its run file lives elsewhere: "is it alive" is known from the id alone, and a killed
//!   copy lets go of it at once (Windows closes its handles).
//! - `<id>.taken`: the copy that took the run (pid and start) and where its run file lives: the
//!   module's one record of that place (`status <id>`, `runs`, `stop`, `settle` and `resume` use
//!   only it, and pass it through the app's output rule before anything opens it). The one path a
//!   caller gives for a run is a fresh id's file on the internal `_detached` line (the file `start`
//!   prepared; the copy takes nothing else over, and announces nothing for a file no `start`
//!   prepared and no live `start` is preparing). `<id>.refused`: why a copy did not (its pid, a
//!   code and a state word; on a second line, when given, the value refused, cleaned, the whole
//!   file at most 64 bytes, which a reader that knows only the first line ignores).
//! - `lock-place-<key>.lock`: held by a copy for its life, keyed by its run file's folder identity
//!   and its name as the folder spells it (the long name when the file is there, each letter
//!   folded to its one upper-case letter): no second run (a `start --out` onto it) can take that
//!   file while it lives.
//! - `<id>.state`: the state a run ended in, written as it ends (`finish`), so a request that
//!   comes between its end and its process's exit still gets the final state.
//! - `<id>.ask-<word>`: a request to the run (`request`); `<id>.ask-<word>.<nonce>-<answer>.answer`
//!   the run's answer (the request renamed). Requests never share a name with a side file.
//! - `<id>.<kind>`: a side file of the run (`side_file`; never beside a caller's `--out` file).
//! - `slot-N.lock`: the cap. A copy holds one (no sharing, delete-on-close) for its whole life.
//! - `lock-<kind>-<key>.lock`: an app-level lock (`hold_file`: per job, per source disk).
//! - `~<12 hex>.tmp`: a whole-file save under way through the folder's handle (the guard's
//!   writer); one a killed process left goes with the prune.
//!
//! What the app supplies and must do:
//! - `Config` (`Config::new`, then its fields; `Config::check` says whether they fit together):
//!   its app word, its runs folder, its cap, the read cap for run files (above its own biggest run
//!   file: a run must never lock its own `status` out), its internal child command word, how long
//!   run files are kept, its own state words beside the five (`paused`, `interrupted`): which of
//!   them are still going, which a copy may resume, which the prune keeps, and whether the
//!   companion is elevated (then a `--out` run file's folder is held for the run's life). Its
//!   `dir` is the data folder's own `runs` (`local_data.join("runs")`): a missing data folder is
//!   made, a missing folder above it is not (`io`).
//! - `Host`: how a `Refusal` becomes its own error, its path rule and capped reader for a file
//!   the machinery reads, its path rule for a run file a copy will write, how to wait (the tests
//!   step a fake clock), how to start a copy and whether a process (pid and start) is alive.
//! - The documents themselves: this module only moves bytes. A run file must be a JSON object
//!   with `app`, `result.state` (a state word of the config) and `result.run { id, pid,
//!   pid_started }` (`pid_started`: the process's start, ms since 1970, which with `pid` names
//!   the process, F26). `status` and `runs` hand the parsed file to the app, which rebuilds its
//!   answer from typed, re-validated fields: nothing here ever reprints a file's text.
//! - In the copy: install a panic hook that calls `panic_mark` with its failed document; do its
//!   own checks before `take_over` (and `refuse_start` with any refusal of its own, so `start`
//!   answers it; a `Refusal::value` names the thing refused); keep the `Taken` value until after
//!   its last save and `finish`; save the run file (`save`) at least every 5 seconds; call
//!   `finish` with the state it ended in.
//! - A save that fails (the rule; every app with this file does it: `let _ = cli_runs::save(..)`):
//!   a replace refused for a moment (a scanner looking at the file just written) is tried again
//!   with growing pauses for about two seconds (`REPLACE_BUDGET_MS`); a periodic `save` that still
//!   fails answers its error and the run goes on, never ends for it: readers keep the last whole
//!   document, and the next save writes the whole document again, so only that moment is lost.
//!   The run's LAST save (its ended document) is made the same way, and then `finish` writes
//!   `<id>.state` (tried three times, as `<id>.refused` is). What a reader then gets when that
//!   last save failed (its document still says a going state, its copy is gone): `status` and the
//!   `runs` rows hand the app that run AS ENDED in the state from `<id>.state` (`RunFile::state`,
//!   `going` false so never `stale`, and the document's `result.state` all set to it), with
//!   `RunFile::ended` as the marker an app may use to add that the last save did not land (the
//!   rest of the document is from the last save that did); `settle` answers it too
//!   (`Settle::Ended`, the run file left as it is). An app that ignores the marker still answers
//!   the ended state. `ended` is None for every other run. Only when both writes fail does the
//!   run read as going with its copy gone (`ended` None, `stale`), and the next `settle` rewrites
//!   it to the app's ended word: a lost end reads as failed or interrupted, never as done. A
//!   `settle` whose run file cannot be written answers `io` and leaves the run as it was.
//! - A FOREGROUND run that counts against the cap (one test at a time beside the background
//!   ones) takes `foreground_slot` for its time; the app's own files in the runs folder go through
//!   `runs_folder` (the folder held as above), never a path, under names of their own (the
//!   machinery's names are refused there). A refused runs folder inside an `io::Error`
//!   (`hold_id`, `hold_file`) is told by `folder_state` (answer `refused` with that state);
//!   `list_checked` tells a refused runs folder from an empty one. The app's own tests show that
//!   its `runs` refuses a junction at its runs folder: `plant_junction` (test builds only) makes
//!   one, and its doc gives the recipe.

use crate::cli_guard;
use std::ffi::{OsStr, OsString};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, SystemTime};

/// Live runs per app at most, unless the app says otherwise.
pub const DEFAULT_CAP: usize = 4;
/// A save at least this often keeps a run file fresh; `RunFile::quiet_ms` tells how long it has
/// been quiet (a going run whose copy holds its lock is never stale, however quiet).
pub const SAVE_EVERY_MS: u64 = 5_000;
/// Run files and their side files older than this go when a run starts, unless the app says.
pub const KEEP_MS: u64 = 30 * 24 * 3600 * 1000;
/// How long `start` waits for its copy to take its place, and a copy for its run file when
/// `start` cannot be asked about.
pub const TAKEOVER_WAIT_MS: u64 = 10_000;
/// How long a copy waits for its run file while the `start` that started it still runs.
pub const STARTER_WAIT_MS: u64 = 60_000;
/// How long a request (`stop`, the app's own) waits for the run's answer.
pub const ANSWER_WAIT_MS: u64 = 10_000;
/// How often a waiting command looks again.
pub const POLL_MS: u64 = 250;
/// The most a request, `<id>.state` or `<id>.refused` holds.
const SMALL_CAP: u64 = 64;
/// The most `<id>.taken` or a reservation holds (two numbers and a path).
const RECORD_CAP: u64 = 4 * 32 * 1024;
/// A request's nonce: 16 hex digits and a line break before its body.
const NONCE_LEN: usize = 16;
/// The most a request's body may hold.
pub const BODY_CAP: usize = SMALL_CAP as usize - NONCE_LEN - 1;
/// Kinds a side file may not have: the machinery's own names.
const RESERVED: [&str; 7] = ["json", "lock", "tmp", "state", "answer", "taken", "refused"];
/// The error codes a copy's refusal may carry back to `start`.
const CODES: [&str; 8] = ["busy", "refused", "not_found", "io", "usage", "changed", "partial", "internal"];

// ---------- what the app supplies ----------

/// The app's side of the machinery.
#[derive(Clone, Debug)]
pub struct Config {
    /// The run files' `app` word (`vibeping`): a file with another one is no run file of ours.
    pub app: &'static str,
    /// The runs folder (`<local_data>\runs`).
    pub dir: PathBuf,
    /// Live runs at most (`DEFAULT_CAP`, or one for an app probing a network or a failing disk).
    pub cap: usize,
    /// The most a run file may hold. Sized by the app above its own biggest run file.
    pub read_cap: u64,
    /// The internal command a copy is started with (`_detached`): not in `help`.
    pub child: &'static str,
    /// How long the prune keeps a run's files (`KEEP_MS`).
    pub keep_ms: u64,
    /// The app's own state words beside the five (each a word: lower-case letters, digits, `-`,
    /// `_`; never one of the five).
    pub states: &'static [&'static str],
    /// Of the app's own states, those still going (its process alive, as waiting and running).
    pub going: &'static [&'static str],
    /// States a copy may take over again to resume the run (the id stays): `take_over(.., true)`.
    /// Each also in `kept`.
    pub resumable: &'static [&'static str],
    /// States whose runs the prune never removes (the run file and its side files).
    pub kept: &'static [&'static str],
    /// The companion runs elevated (or cannot tell): a `--out` run file's folder is held open for
    /// the run's life (and while `settle` rewrites it), so a process that is not elevated cannot
    /// swap it for a link meanwhile. (A link at the runs folder or at the data folder is refused
    /// whatever this says.) True by default (fail closed): the app sets false only when it knows
    /// the token is not elevated.
    pub elevated: bool,
}

impl Config {
    /// A config with the family's defaults: cap 4, a 4 MiB read cap, 30 days, no states of the
    /// app's own, elevated (fail closed).
    pub fn new(app: &'static str, dir: PathBuf, child: &'static str) -> Config {
        Config { app, dir, cap: DEFAULT_CAP, read_cap: 4 * 1024 * 1024, child, keep_ms: KEEP_MS, states: &[], going: &[], resumable: &[], kept: &[], elevated: true }
    }

    /// Whether the fields fit together: a word for the app and the child command, a cap of at
    /// least one, every own state a word and none of the five, `going`, `resumable` and `kept`
    /// each made of own states, every resumable state kept. `start`, `resume` and `take_over`
    /// refuse a config that does not (`io`, `bad_config`); the app's tests call it.
    pub fn check(&self) -> Result<(), &'static str> {
        if !word_ok(self.app) || !word_ok(self.child) {
            return Err("the app word or the child command is not a word");
        }
        if self.cap == 0 {
            return Err("the cap is zero");
        }
        if !self.states.iter().all(|w| word_ok(w) && RunState::parse(w).is_none()) {
            return Err("an own state is not a word, or is one of the five");
        }
        let own = |l: &[&str]| l.iter().all(|w| self.states.contains(w));
        if !own(self.going) || !own(self.resumable) || !own(self.kept) {
            return Err("going, resumable and kept must be own states");
        }
        if !self.resumable.iter().all(|w| self.kept.contains(w)) {
            return Err("every resumable state must be kept");
        }
        Ok(())
    }

    /// A state word of this app: one of the five, or one of its own (checked as a word).
    pub fn state(&self, s: &str) -> Option<RunState> {
        RunState::parse(s).or_else(|| self.states.iter().copied().find(|w| *w == s && word_ok(w) && RunState::parse(w).is_none()).map(RunState::Other))
    }

    /// Still going: waiting, running, or one of the app's going states.
    pub fn is_going(&self, s: RunState) -> bool {
        match s {
            RunState::Other(w) => self.going.contains(&w),
            s => s.going(),
        }
    }

    fn listed(list: &[&str], s: RunState) -> bool {
        list.contains(&s.word())
    }

    /// The config fits, and the runs folder is held as itself (`Folder::open`: no link from the
    /// data folder down, elevated or not; it cannot be renamed, removed or swapped for a link while
    /// the returned value lives); a runs folder that is not there is not made (`Folder::none`).
    /// Every entry point asks it.
    #[allow(clippy::result_large_err)] // a refusal is the module's error shape, handed straight on
    fn ready(&self) -> Result<Folder, Refusal> {
        self.fits()?;
        Folder::open(&self.dir, false).map_err(|e| unusable(&self.dir, e, false))
    }

    /// `ready`, the runs folder (and a missing data folder) made: for the entry points that write.
    #[allow(clippy::result_large_err)]
    fn ready_made(&self) -> Result<Folder, Refusal> {
        self.fits()?;
        Folder::open(&self.dir, true).map_err(|e| unusable(&self.dir, e, true))
    }

    #[allow(clippy::result_large_err)]
    fn fits(&self) -> Result<(), Refusal> {
        self.check().map_err(|w| Refusal::new("io", "The app's run settings do not fit together.").state("bad_config").detail(w))
    }
}

/// A runs folder that cannot be held as itself, as the module's refusal: a link (`refused`,
/// `link`), a folder that would not be made (`io`), Windows' error (`io`), anything else the walk
/// refuses (`refused`, its word: a share, a placeholder, an odd name).
fn unusable(dir: &Path, e: cli_guard::WalkRefusal, made: bool) -> Refusal {
    use cli_guard::WalkRefusal as W;
    match e {
        W::Link => Refusal::new("refused", "The runs folder leads elsewhere through a link, which background runs never follow.").state("link").path(dir),
        W::Missing { .. } if made => Refusal::new("io", "The runs folder could not be made.").path(dir).detail("a folder above the app's data folder is missing"),
        W::Missing { .. } => Refusal::new("not_found", "The runs folder is not there.").path(dir),
        W::Os(c) => Refusal::new("io", "The runs folder could not be looked at.").path(dir).detail(std::io::Error::from_raw_os_error(c as i32).to_string()),
        w => Refusal::new("refused", "The runs folder is not a plain folder of the app's own on this PC.").state(w.word()).path(dir),
    }
}

/// A runs folder refused, inside the `std::io::Error` of a function that answers one (`hold_id`,
/// `hold_file`, a save): its state word (`link`, `network`, `odd_name`, `placeholder`,
/// `not_a_folder`, `too_deep`, `device`, `not_found` for a folder that is not there and could not be
/// made), or `own_name` for an app's file under one of the machinery's names (`Folder::write`).
/// Read it with `folder_state`; Windows' own error stays a plain OS error (its code).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FolderRefused {
    pub state: &'static str,
}

impl std::fmt::Display for FolderRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "{}: the runs folder, or a name in it, is not one the run machinery may use", self.state)
    }
}

impl std::error::Error for FolderRefused {}

/// The state word of a runs folder refused (`FolderRefused`) carried by `e`, else None (an OS
/// error, a sharing violation: a lock held, ...). `refused` with this state is the answer.
pub fn folder_state(e: &std::io::Error) -> Option<&'static str> {
    e.get_ref().and_then(|x| x.downcast_ref::<FolderRefused>()).map(|r| r.state)
}

/// A runs folder that cannot be held as itself, as an I/O error (for the functions that answer
/// one): Windows' error is itself; anything else carries `FolderRefused` with the walk's word
/// (not there: kind NotFound).
fn walk_io(e: cli_guard::WalkRefusal) -> std::io::Error {
    match e {
        cli_guard::WalkRefusal::Missing { .. } => std::io::Error::new(std::io::ErrorKind::NotFound, FolderRefused { state: "not_found" }),
        cli_guard::WalkRefusal::Os(c) => std::io::Error::from_raw_os_error(c as i32),
        w => std::io::Error::other(FolderRefused { state: w.word() }),
    }
}

/// A folder held open so that it cannot be renamed, removed or swapped for a link while the
/// handle lives: listing access (a handle with attribute access alone takes no part in sharing),
/// FILE_SHARE_READ | FILE_SHARE_WRITE and never delete. `follow`: the folder a link leads to, else
/// the name itself. For a `--out` run file's folder (elevated); the runs folder is a `Folder`.
fn pin(p: &Path, follow: bool) -> std::io::Result<std::fs::File> {
    use std::os::windows::fs::OpenOptionsExt;
    let flags = if follow { BACKUP_SEMANTICS } else { BACKUP_SEMANTICS | OPEN_REPARSE_POINT };
    std::fs::OpenOptions::new().access_mode(READ_ATTRIBUTES | LIST_DIRECTORY).share_mode(3).custom_flags(flags).open(p)
}

/// Why something was not done, in the family's shape: a stable code, one fixed sentence, and the
/// data it is about in keys of their own. The app turns it into its own error (`Host::refuse`).
#[derive(Clone, Debug, PartialEq)]
pub struct Refusal {
    pub code: &'static str,
    pub message: &'static str,
    pub path: Option<PathBuf>,
    /// A code word for what was found (`error.state`): a run's state, `gone`, the app's words.
    pub state: Option<String>,
    /// Windows' or the system's own words.
    pub detail: Option<String>,
    /// A list it is about (the live run ids at the cap).
    pub items: Vec<String>,
    /// The thing refused, named (an app a copy found no such thing as): for `error.value`. A
    /// copy's refusal carries it back to `start` cleaned and capped (`refuse_start`).
    pub value: Option<String>,
}

impl Refusal {
    pub fn new(code: &'static str, message: &'static str) -> Refusal {
        Refusal { code, message, path: None, state: None, detail: None, items: Vec::new(), value: None }
    }
    pub fn value(mut self, v: impl Into<String>) -> Refusal {
        self.value = Some(v.into());
        self
    }
    pub fn path(mut self, p: &Path) -> Refusal {
        self.path = Some(p.to_path_buf());
        self
    }
    pub fn state(mut self, s: impl Into<String>) -> Refusal {
        self.state = Some(s.into());
        self
    }
    pub fn detail(mut self, d: impl Into<String>) -> Refusal {
        self.detail = Some(d.into());
        self
    }
    pub fn items(mut self, v: Vec<String>) -> Refusal {
        self.items = v;
        self
    }
}

/// A process started (`Host::spawn`): its id, its start (ms since 1970: with the pid it names
/// the process, so a reused pid is told apart, F26), and while `start` asks about it, its handle
/// (the pid cannot be reused while it is held).
#[derive(Debug)]
pub struct Process {
    pub pid: u32,
    pub started: Option<i64>,
    handle: Option<std::os::windows::io::OwnedHandle>,
}

impl Process {
    pub fn new(pid: u32, started: Option<i64>) -> Process {
        Process { pid, started, handle: None }
    }

    /// Whether it still runs, asked of its handle; None without one.
    fn running(&self) -> Option<bool> {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::System::Threading::GetExitCodeProcess;
        let h = self.handle.as_ref()?;
        let mut code = 0u32;
        // SAFETY: a process handle we hold; the out value is ours.
        let ok = unsafe { GetExitCodeProcess(h.as_raw_handle() as windows_sys::Win32::Foundation::HANDLE, &mut code) } != 0;
        Some(ok && code == 259)
    }
}

/// What the machinery needs from the app (and the tests' fakes).
pub trait Host {
    type Err;
    /// A refusal as the app's own error.
    fn refuse(&self, r: Refusal) -> Self::Err;
    /// A file the machinery reads (a run file named by the caller or found by id): the app's path
    /// rule first (the textual test before anything opens it), then its capped reader (a regular
    /// file only, at most `cap` bytes).
    fn read(&self, path: &Path, cap: u64, what: &'static str) -> Result<Vec<u8>, Self::Err>;
    /// A run file's place: one a copy will write (late, maybe hours after `start` checked it), and
    /// one the machinery recorded and is about to read or look at (`status <id>`, `runs`, `stop`,
    /// `resume`, `settle`), so an existing file there must pass it too. The app's path rule for an
    /// output file (a file already there allowed), which must let the runs folder's own
    /// `<id>.json` through.
    fn check_output(&self, path: &Path) -> Result<(), Self::Err>;
    /// Let `ms` pass (the tests move a fake clock instead of sleeping).
    fn pause(&self, ms: u64);
    /// Start a detached copy of the companion with these arguments; `dir` is the runs folder
    /// (a test's stand-in for the copy works there; the real copy starts in its exe's folder).
    fn spawn(&self, args: &[OsString], dir: &Path) -> Result<Process, String>;
    /// Whether the process of this id, started then (when known), still runs.
    fn alive(&self, pid: u32, started: Option<i64>) -> bool;
}

// ---------- run states and ids ----------

/// A run file's `result.state`: the five every app has, or one of the app's own words.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RunState {
    Waiting,
    Running,
    Done,
    Stopped,
    Failed,
    /// One of `Config::states`.
    Other(&'static str),
}

impl RunState {
    pub const ALL: [RunState; 5] = [RunState::Waiting, RunState::Running, RunState::Done, RunState::Stopped, RunState::Failed];

    pub fn word(self) -> &'static str {
        match self {
            RunState::Waiting => "waiting",
            RunState::Running => "running",
            RunState::Done => "done",
            RunState::Stopped => "stopped",
            RunState::Failed => "failed",
            RunState::Other(w) => w,
        }
    }

    /// One of the five (an app's own words: `Config::state`).
    pub fn parse(s: &str) -> Option<RunState> {
        RunState::ALL.into_iter().find(|r| r.word() == s)
    }

    /// Waiting or running (an app's own going states: `Config::is_going`).
    pub fn going(self) -> bool {
        matches!(self, RunState::Waiting | RunState::Running)
    }
}

/// A run id: `YYYYMMDD-HHMMSS-xxxx` (local time, four lower-case hex digits).
pub fn is_id(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 20 && b[8] == b'-' && b[15] == b'-' && b[..8].iter().chain(&b[9..15]).all(u8::is_ascii_digit) && b[16..].iter().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(c))
}

/// A new id for a run starting at `stamp` (`YYYYMMDD-HHMMSS`, the local time), not taken in the
/// runs folder by any of a run's files. `start` reserves it (`<id>.tmp`, made new).
pub fn new_id(cfg: &Config, stamp: &str) -> String {
    let seed = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).map(|d| d.subsec_nanos()).unwrap_or(0) ^ std::process::id();
    // The runs folder's names, read once through its handle (none when it is not there).
    let names: std::collections::HashSet<String> = Folder::look(&cfg.dir).entries().into_iter().filter_map(|e| e.name.into_string().ok()).map(|n| n.to_ascii_lowercase()).collect();
    let free = |id: &str| ["json", "tmp", "lock", "state", "taken", "refused"].iter().all(|x| !names.contains(&format!("{id}.{x}")));
    (0..=0xffffu32).map(|k| format!("{stamp}-{:04x}", seed.wrapping_add(k.wrapping_mul(40_503)) & 0xffff)).find(|id| is_id(id) && free(id)).unwrap_or_else(|| format!("{stamp}-0000"))
}

/// A word in a run's file names (a request, an answer, a side file's kind, a state).
pub fn word_ok(s: &str) -> bool {
    !s.is_empty() && s.len() <= 24 && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
}

fn hex_ok(s: &str, len: usize) -> bool {
    s.len() == len && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// An answer file's middle part: `<nonce>-<answer>`.
fn nonce_answer(s: &str) -> Option<(&str, &str)> {
    let (n, a) = s.split_at_checked(NONCE_LEN)?;
    let a = a.strip_prefix('-')?;
    (hex_ok(n, NONCE_LEN) && word_ok(a)).then_some((n, a))
}

/// Whether a file in the runs folder is one of the machinery's own (what the prune may remove):
/// `<id>.<word>` (the run file, a request, a side file, the lock, `.state`, `.taken`,
/// `.refused`, `start`'s `.tmp`), `<id>.<pid>.tmp` / `<id>.<pid>-<n>.tmp`,
/// `<id>.ask-<word>.<nonce>-<answer>.answer`, `slot-N.lock` and `lock-<kind>-<key>.lock`.
pub fn own_name(name: &str) -> bool {
    if let Some(n) = name.strip_prefix("slot-").and_then(|r| r.strip_suffix(".lock")) {
        return !n.is_empty() && n.len() <= 3 && n.bytes().all(|b| b.is_ascii_digit());
    }
    if let Some(r) = name.strip_prefix("lock-").and_then(|r| r.strip_suffix(".lock")) {
        return r.split_once('-').is_some_and(|(k, key)| word_ok(k) && !key.is_empty() && key.len() <= 200 && key.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_'));
    }
    let (Some(id), Some(rest)) = (name.get(..20), name.get(20..)) else { return false };
    let Some(rest) = rest.strip_prefix('.') else { return false };
    if !is_id(id) {
        return false;
    }
    let parts: Vec<&str> = rest.split('.').collect();
    match parts[..] {
        [w] => word_ok(w),
        [pid, "tmp"] => !pid.is_empty() && pid.bytes().all(|b| b.is_ascii_digit() || b == b'-') && pid.bytes().next().is_some_and(|b| b.is_ascii_digit()),
        [w, a, "answer"] => w.strip_prefix("ask-").is_some_and(word_ok) && nonce_answer(a).is_some(),
        _ => false,
    }
}

/// The run file of an id in the runs folder.
pub fn json(cfg: &Config, id: &str) -> PathBuf {
    cfg.dir.join(format!("{id}.json"))
}

fn named(cfg: &Config, id: &str, kind: &str) -> PathBuf {
    cfg.dir.join(format!("{id}.{kind}"))
}

/// A side file of a run: always `<runs folder>\<id>.<kind>` (never beside a caller's `--out`
/// file), the kind a word, never a request's (`ask-...`) and none of the machinery's own names.
pub fn side_file(cfg: &Config, id: &str, kind: &str) -> Option<PathBuf> {
    (is_id(id) && word_ok(kind) && !kind.starts_with("ask-") && !RESERVED.contains(&kind)).then(|| named(cfg, id, kind))
}

/// Run files and every other file of the machinery's own pattern older than `keep_ms` go, except
/// a live run's (its lock held: a clock that jumped ahead makes a live run's files look old), a
/// run's whose state is one the app keeps (its run file in the runs folder, or its `<id>.state`,
/// says so), a held lock, and a file written "in the future"; and a whole-file save's temporary
/// file (`~<12 hex>.tmp`) a killed process left there, as old. All through the runs folder's
/// handle (`cli_guard::OwnFolder::prune`: plain files only, each judged again on its own handle;
/// links, folders and placeholders are left alone, a hard link loses only this name).
pub fn prune(cfg: &Config, now: SystemTime) {
    prune_in(&Folder::look(&cfg.dir), cfg, now);
}

fn prune_in(f: &Folder, cfg: &Config, now: SystemTime) {
    let Some(own) = &f.own else { return };
    let cutoff = now.checked_sub(Duration::from_millis(cfg.keep_ms));
    let old = |m: Option<SystemTime>| matches!((m, cutoff), (Some(m), Some(c)) if m < c);
    let mut keep: std::collections::HashMap<String, bool> = std::collections::HashMap::new();
    let mut going: std::collections::HashSet<OsString> = std::collections::HashSet::new();
    for e in f.entries().into_iter().filter(|e| e.is_plain_file() && old(e.modified)) {
        let Some(name) = e.name.to_str().map(str::to_string) else { continue };
        if !own_name(&name) && !save_temp(&name) {
            continue;
        }
        if let Some(id) = name.get(..20).filter(|id| is_id(id)) {
            let k = *keep.entry(id.to_string()).or_insert_with(|| f.is_held(&format!("{id}.lock")) || (!cfg.kept.is_empty() && final_or_file_state(f, cfg, id).is_some_and(|s| Config::listed(cfg.kept, s))));
            if k {
                continue;
            }
        }
        going.insert(e.name);
    }
    if going.is_empty() {
        return;
    }
    // Judged again on each file's own handle: still a plain file, still older than the cutoff
    // (`now` may be the caller's: the age asked of the guard is from the clock's now).
    let older = SystemTime::now().duration_since(cutoff.unwrap_or(SystemTime::UNIX_EPOCH)).unwrap_or(Duration::ZERO);
    let _ = own.prune(&|n| going.contains(n), older);
}

/// A whole-file save's temporary file in the runs folder (`cli_guard::OwnFolder::write`):
/// `~` and 12 hex digits, `.tmp`.
fn save_temp(name: &str) -> bool {
    name.strip_prefix('~').and_then(|r| r.strip_suffix(".tmp")).is_some_and(|h| h.len() == 12 && h.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// A run's state as its run file in the runs folder says, else as its `<id>.state` says.
fn final_or_file_state(f: &Folder, cfg: &Config, id: &str) -> Option<RunState> {
    let from_file = f.read(&format!("{id}.json"), cfg.read_cap).and_then(|buf| {
        let v: serde_json::Value = serde_json::from_slice(&buf).ok()?;
        cfg.state(v.pointer("/result/state")?.as_str()?)
    });
    from_file.or_else(|| final_state_in(f, cfg, id))
}

// ---------- run files ----------

/// A run file as read: its document (for the app to rebuild from), its state (and whether it is
/// a going one), the id, pid and process start it names (checked shapes, else None), and how
/// long ago it was last written.
#[derive(Clone, Debug)]
pub struct RunFile {
    pub doc: serde_json::Value,
    pub state: RunState,
    pub going: bool,
    pub id: Option<String>,
    pub pid: Option<u32>,
    pub pid_started: Option<i64>,
    pub age_ms: Option<u64>,
    /// The state the run ended in when its document still said a going one: its copy no longer
    /// holds the run's lock and its `<id>.state` names an ended state (the run finished, but its
    /// last save did not land). Filled by `status` and `list` (never by `read_run`), which then
    /// also set `state`, `going` (false, so it is never `stale`) and the document's
    /// `result.state` to that state: an app that knows nothing of this field answers the ended
    /// state as it is. It stays as the marker, so an app may add that the run's last save did not
    /// land (the rest of the document is from the last save that did). None for every other run.
    pub ended: Option<RunState>,
}

impl RunFile {
    /// Going, but its copy no longer holds the run's lock (`held`): the process is gone. A run
    /// whose copy lives is never stale, however long it has been quiet (a read blocked on a
    /// failing disk; one big file): `quiet_ms` tells that apart. A file that names no id falls
    /// back to its age (quiet over `STALE_MS`).
    pub fn stale(&self, held: bool) -> bool {
        self.going && if self.id.is_some() { !held } else { self.age_ms.is_some_and(|a| a > STALE_MS) }
    }

    /// How long since the file was last written (ms), when known.
    pub fn quiet_ms(&self) -> Option<u64> {
        self.age_ms
    }
}

/// A file with no id is stale after this long without a save.
const STALE_MS: u64 = 30_000;

/// A run file read through the app's reader: refused (`not_run_file`) unless it is a JSON object
/// with this app's word and one of its states.
pub fn read_run<H: Host>(cfg: &Config, host: &H, path: &Path) -> Result<RunFile, H::Err> {
    let bytes = host.read(path, cfg.read_cap, "run file")?;
    let not_run = || host.refuse(Refusal::new("refused", "That is not a run file of this app.").path(path).state("not_run_file"));
    let doc: serde_json::Value = serde_json::from_slice(&bytes).map_err(|_| not_run())?;
    if doc.get("app").and_then(|v| v.as_str()) != Some(cfg.app) {
        return Err(not_run());
    }
    let result = doc.get("result");
    let state = result.and_then(|r| r.get("state")).and_then(|v| v.as_str()).and_then(|s| cfg.state(s)).ok_or_else(not_run)?;
    let run = result.and_then(|r| r.get("run"));
    let id = run.and_then(|r| r.get("id")).and_then(|v| v.as_str()).filter(|s| is_id(s)).map(str::to_string);
    let pid = run.and_then(|r| r.get("pid")).and_then(|v| v.as_u64()).and_then(|p| u32::try_from(p).ok());
    let pid_started = run.and_then(|r| r.get("pid_started")).and_then(|v| v.as_i64());
    // Its own time, the name looked at as itself (never a link's target, which could be anywhere).
    let age_ms = std::fs::symlink_metadata(path).and_then(|m| m.modified()).ok().and_then(|t| SystemTime::now().duration_since(t).ok()).map(|d| d.as_millis() as u64);
    Ok(RunFile { going: cfg.is_going(state), doc, state, id, pid, pid_started, age_ms, ended: None })
}

/// `RunFile::ended` for a run read from `f` (the held runs folder): its `<id>.state` when its
/// document still says going and its copy no longer holds the lock, and only an ended state.
fn ended_in(f: &Folder, cfg: &Config, run: &RunFile, held: bool) -> Option<RunState> {
    let id = run.id.as_deref().filter(|id| run.going && !held && is_id(id))?;
    final_state_in(f, cfg, id).filter(|s| !cfg.is_going(*s))
}

/// A run whose last save did not land made to read as the state it ended in (`ended_in`): its
/// `ended` marker, its state, `going` and the document's `result.state`, so every reader of the
/// run (`stale`, an app rebuilding from `doc`) sees that state.
fn apply_end(f: &Folder, cfg: &Config, run: &mut RunFile, held: bool) {
    let Some(s) = ended_in(f, cfg, run, held) else { return };
    run.ended = Some(s);
    run.state = s;
    run.going = cfg.is_going(s);
    if let Some(r) = run.doc.get_mut("result").and_then(|r| r.as_object_mut()) {
        r.insert("state".to_string(), serde_json::Value::String(s.word().to_string()));
    }
}

/// What `status` was given: an id (its run file wherever its copy recorded it) or a file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Source {
    Id(String),
    File,
}

/// The run file an argument names: an id's at the place its copy recorded, as text (the runs
/// folder's `<id>.json` for a run no copy took; nothing is opened: `status` puts the record
/// through the app's rule and checks its key), else the argument as a path (the app's reader
/// applies its path rule to it).
pub fn locate(cfg: &Config, arg: &OsStr) -> (PathBuf, Source) {
    match arg.to_str().filter(|s| is_id(s)) {
        Some(id) => (recorded_place(&Folder::look(&cfg.dir), id).unwrap_or_else(|| json(cfg, id)), Source::Id(id.to_string())),
        None => (PathBuf::from(arg), Source::File),
    }
}

/// What `status` read: the file, how it was named, the file read, whether its copy is alive.
#[derive(Clone, Debug)]
pub struct Status {
    pub file: PathBuf,
    pub source: Source,
    pub run: RunFile,
    pub held: bool,
}

impl Status {
    /// Going, but its copy is gone (`RunFile::stale`).
    pub fn stale(&self) -> bool {
        self.run.stale(self.held)
    }
}

/// `status <id or file>`: the run file read through the app's reader. By id it is the run's own
/// file wherever it lives (`place_of`: the place its copy recorded, the runs folder's
/// `<id>.json` for a run no copy has taken), and it must name that id, else `refused`
/// `not_run_file`. The app rebuilds its answer from `run.doc` (and marks a path `source: file`).
/// The runs folder is needed by id (the copy's record of the place) and, for a file, only to tell
/// whether a GOING run's copy lives (its lock): a file that names no id or an ended state is
/// answered when the runs folder is refused (`held` false), a going one is refused with it (alive
/// or stale cannot be told). A going document whose copy is gone but whose `<id>.state` names an
/// ended state comes back as ended in that state (`run.state`, `run.going`, the document's
/// `result.state`), marked by `run.ended` (its last save did not land).
pub fn status<H: Host>(cfg: &Config, host: &H, arg: &OsStr) -> Result<Status, H::Err> {
    let ready = cfg.ready();
    let (pins, file, source) = match arg.to_str().filter(|s| is_id(s)) {
        Some(id) => {
            let pins = ready.map_err(|r| host.refuse(r))?;
            let file = place_of(cfg, host, &pins, id)?;
            (Ok(pins), file, Source::Id(id.to_string()))
        }
        None => (ready, PathBuf::from(arg), Source::File),
    };
    let mut run = read_run(cfg, host, &file)?;
    if let Source::Id(asked) = &source
        && run.id.as_deref() != Some(asked.as_str())
    {
        return Err(host.refuse(Refusal::new("refused", "That is not a run file of this app.").path(&file).state("not_run_file")));
    }
    let lock = run.id.as_deref().filter(|id| is_id(id)).map(|id| format!("{id}.lock"));
    let held = match (&pins, lock) {
        (_, None) => false,
        (Ok(pins), Some(l)) => pins.is_held(&l),
        (Err(_), Some(_)) if !run.going => false,
        (Err(r), Some(_)) => return Err(host.refuse(r.clone())),
    };
    if let Ok(pins) = &pins {
        apply_end(pins, cfg, &mut run, held);
    }
    Ok(Status { file, source, run, held })
}

/// The `runs` listing (`list`).
#[derive(Clone, Debug)]
pub struct Listing<T> {
    /// What the app made of each run file, newest first, at most the limit.
    pub rows: Vec<T>,
    /// Runs in all (a run file in the runs folder, or a copy's record there).
    pub total: usize,
    /// Read but no run file, or one the app dropped (not counted against the limit).
    pub skipped: usize,
    /// More than listed: the limit reached, or reading stopped after `limit + 100` files.
    pub more: bool,
}

/// The runs, newest first (ids start with their time): every id with a run file in the runs
/// folder or a copy's record there (so a run whose file lives at `--out` is listed too, from the
/// place its copy recorded), each run file handed to `row` as it is read (its id, file, the file
/// read and whether its copy is alive) and dropped right after, so no more than one document is in
/// memory. A file that does not name its own id is skipped. At most `limit` rows, and at most
/// `limit + 100` files read (planted files cannot make it read without end). A runs folder that
/// cannot be held as itself (a link) lists nothing here: `list_checked` says so instead.
pub fn list<H: Host, T>(cfg: &Config, host: &H, limit: usize, row: impl FnMut(&str, &Path, RunFile, bool) -> Option<T>) -> Listing<T> {
    list_checked(cfg, host, limit, row).unwrap_or(Listing { rows: Vec::new(), total: 0, skipped: 0, more: false })
}

/// `list`, with a runs folder that cannot be held as itself answered as `Config::ready` refuses it
/// (`refused` `link`, ...: the app's error through `Host::refuse`), so a caller can tell refused
/// from empty; a runs folder that is simply not there is an empty listing.
pub fn list_checked<H: Host, T>(cfg: &Config, host: &H, limit: usize, mut row: impl FnMut(&str, &Path, RunFile, bool) -> Option<T>) -> Result<Listing<T>, H::Err> {
    let pins = cfg.ready().map_err(|r| host.refuse(r))?;
    let mut ids: Vec<String> = pins.names().into_iter().filter_map(|n| n.strip_suffix(".json").or_else(|| n.strip_suffix(".taken")).filter(|id| is_id(id)).map(str::to_string)).collect();
    ids.sort_unstable_by(|a, b| b.cmp(a));
    ids.dedup();
    let total = ids.len();
    let (mut rows, mut skipped, mut read) = (Vec::new(), 0, 0);
    for id in &ids {
        if rows.len() >= limit || read >= limit + 100 {
            break;
        }
        read += 1;
        let Ok(file) = place_of(cfg, host, &pins, id) else {
            skipped += 1;
            continue;
        };
        let rf = read_run(cfg, host, &file).ok().filter(|run| run.id.as_deref() == Some(id.as_str())).map(|mut run| {
            let held = pins.is_held(&format!("{id}.lock"));
            apply_end(&pins, cfg, &mut run, held);
            (run, held)
        });
        match rf.and_then(|(run, held)| row(id, &file, run, held)) {
            Some(r) => rows.push(r),
            None => skipped += 1,
        }
    }
    let more = total > read;
    Ok(Listing { rows, total, skipped, more })
}

// ---------- held files: the run's lock, the slots, the app's own locks ----------

/// A file held open with no sharing and delete-on-close: it is there exactly while this handle
/// (and so the process) lives.
#[derive(Debug)]
#[must_use = "the lock is let go the moment this value goes"]
pub struct Held(#[allow(dead_code)] std::fs::File);

const SHARING_VIOLATION: i32 = 32;
const ACCESS_DENIED: i32 = 5;
const NOT_SAME_DEVICE: i32 = 17;
const DELETE: u32 = 0x0001_0000;
const READ_ATTRIBUTES: u32 = 0x80;
const LIST_DIRECTORY: u32 = 0x1;
const WRITE_ATTRIBUTES: u32 = 0x100;
const OPEN_REPARSE_POINT: u32 = 0x0020_0000;
const BACKUP_SEMANTICS: u32 = 0x0200_0000;
const ATTR_READONLY: u32 = 0x1;
const ATTR_DIRECTORY: u32 = 0x10;
const ATTR_REPARSE: u32 = 0x400;

fn exists(e: &std::io::Error) -> bool {
    e.kind() == std::io::ErrorKind::AlreadyExists || matches!(e.raw_os_error(), Some(80 | 183))
}

fn broken(what: &str) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidData, format!("{what} is not one of the runs folder's own lock files"))
}

// ---------- the runs folder, held as itself ----------

/// The most entries a listing of the runs folder reads.
const LIST_CAP: usize = 100_000;
const GENERIC_READ: u32 = 0x8000_0000;
const GENERIC_WRITE: u32 = 0x4000_0000;
const SYNCHRONIZE: u32 = 0x0010_0000;
/// NtCreateFile's dispositions and options.
const NT_OPEN: u32 = 1;
const NT_CREATE: u32 = 2;
const NT_SYNC_IO: u32 = 0x20;
const NT_NON_DIRECTORY: u32 = 0x40;
const NT_DELETE_ON_CLOSE: u32 = 0x1000;
const NT_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
/// A reparse tag's name-surrogate bit: a symbolic link, a junction, a mount point.
const SURROGATE: u32 = 0x2000_0000;

/// The runs folder for one command (or a copy's life), held as itself: `cli_guard::own_folder`
/// on the data folder itself (`Config::dir`'s parent) with the runs folder's name as its part, so
/// it is walked from the drive down, a junction above the data folder is judged by its local
/// target as the guard judges it, and no link of any kind is taken from the data folder down; held
/// with listing access, shared for reading and writing but not deleting, so neither it nor any
/// folder above it can be renamed, removed or swapped while this lives. Every name in it is opened
/// relative to that handle, as itself (never a link's target). `own` None: it is not there (a look
/// that does not make it), and nothing is in it.
pub struct Folder {
    own: Option<cli_guard::OwnFolder>,
}

impl std::fmt::Debug for Folder {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.debug_struct("Folder").field("held", &self.own.as_ref().map(|o| o.path().to_path_buf())).finish()
    }
}

impl Folder {
    /// `dir` (the data folder's `runs`) held (`cli_guard::own_folder(<its parent>, &[<its name>],
    /// make)`); not there and not made: none.
    fn open(dir: &Path, make: bool) -> Result<Folder, cli_guard::WalkRefusal> {
        let (Some(data), Some(name)) = (dir.parent().filter(|p| !p.as_os_str().is_empty()), dir.file_name().and_then(|n| n.to_str())) else {
            return Err(cli_guard::WalkRefusal::OddName);
        };
        match cli_guard::own_folder(data, &[name], make) {
            Ok(own) => Ok(Folder { own: Some(own) }),
            Err(cli_guard::WalkRefusal::Missing { .. }) if !make => Ok(Folder { own: None }),
            Err(e) => Err(e),
        }
    }

    /// A look: the folder held when it can be, else nothing in it (a link, a share or Windows'
    /// error is never looked through: an entry point that must say so asks `Config::ready`).
    fn look(dir: &Path) -> Folder {
        Folder::open(dir, false).unwrap_or(Folder { own: None })
    }

    /// The held folder, for the guard's operations by handle (`cli_guard::open_at`, `list_at`,
    /// ...); None when it is not there.
    pub fn held(&self) -> Option<&cli_guard::Held> {
        self.own.as_ref().map(|o| o.held())
    }

    /// The folder's verbatim path, built from the names the walk found (where it really is,
    /// past a judged junction above the data folder): for documents. None when it is not there.
    pub fn path(&self) -> Option<&Path> {
        self.own.as_ref().map(|o| o.path())
    }

    /// The regular file `name` read whole through the folder's handle (`cli_guard::open_at`: a
    /// link of any kind, a folder or a placeholder is refused, never followed; shared for
    /// reading, writing and deleting), at most `cap` bytes.
    pub fn read_capped(&self, name: &str, cap: u64) -> Result<Vec<u8>, cli_guard::ReadRefusal> {
        plain_name(name).map_err(cli_guard::ReadRefusal::Io)?;
        match &self.own {
            Some(o) => o.read_capped(name, cap),
            None => Err(cli_guard::ReadRefusal::Missing),
        }
    }

    /// The app's OWN file `name` (a record of its own beside the runs: `floor.json`) written whole
    /// or not at all through the folder's handle, as the machinery's own files are (`save_in`: a
    /// temporary file made inside it, shared every way, renamed by handle; a link or hard link at
    /// the name loses its name, its target is never written; a folder there is refused). `replace`:
    /// a file there is replaced, else `Exists`. One of the machinery's own names (`<id>.*`,
    /// `slot-N.lock`, `lock-*.lock`, `~*.tmp`) is refused: `AtError::Io` carrying `FolderRefused`
    /// (`own_name`, `folder_state`).
    pub fn write(&self, name: &str, body: &[u8], replace: bool) -> Result<(), cli_guard::AtError> {
        plain_name(name).map_err(cli_guard::AtError::Io)?;
        if own_name(name) || name.starts_with('~') || name.get(..20).is_some_and(is_id) {
            return Err(cli_guard::AtError::Io(std::io::Error::new(std::io::ErrorKind::InvalidInput, FolderRefused { state: "own_name" })));
        }
        self.save_in(name, body, replace).map_err(|e| match e.raw_os_error() {
            Some(80 | 183) => cli_guard::AtError::Exists,
            Some(SHARING_VIOLATION) => cli_guard::AtError::Busy,
            _ if e.kind() == std::io::ErrorKind::NotFound => cli_guard::AtError::Missing,
            _ => cli_guard::AtError::Io(e),
        })
    }

    /// `name` written whole or not at all through the folder's handle: a temporary file
    /// `~<12 hex>.tmp` made new inside the folder by its handle, SHARED for reading, writing and
    /// deleting (a reader by path is never refused, before the rename or after, while this handle
    /// is still open on the file under its new name), filled, flushed, then renamed by that handle
    /// over `name` (POSIX semantics where the file system has them: the old file's readers keep
    /// what they opened, a reader opening the name meanwhile finds the old file or the new one,
    /// but for a rare instant of Windows' own replace, which a reader that tries again rides over;
    /// a read-only file of the machinery's own there is replaced as a name, its other names
    /// untouched; a folder or a link there is refused at once); deleted by its handle on any
    /// failure. `name` is one plain name (`plain_name`), never a path into a folder in it.
    fn save_in(&self, name: &str, body: &[u8], replace: bool) -> std::io::Result<()> {
        use std::hash::{BuildHasher, Hasher};
        plain_name(name)?;
        let h = self.held().ok_or_else(not_there)?;
        let mut made = None;
        for n in 0u32..20 {
            let mut x = std::collections::hash_map::RandomState::new().build_hasher();
            x.write_u128(SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).map_or(0, |d| d.as_nanos()));
            x.write_u32(std::process::id());
            x.write_u32(n);
            match self.create_new(&format!("~{:012x}.tmp", x.finish() & 0xFFFF_FFFF_FFFF)) {
                Ok(f) => {
                    made = Some(f);
                    break;
                }
                Err(e) if exists(&e) => continue,
                Err(e) => return Err(e),
            }
        }
        let mut f = made.ok_or_else(|| std::io::Error::from_raw_os_error(183))?;
        let r = f.write_all(body).and_then(|_| f.sync_all()).and_then(|_| rename_open_with(&f, Some(h), &wide(name), replace, RENAME_IGNORE_READONLY));
        if r.is_err() {
            let _ = dispose(&f);
        }
        r
    }

    fn entries(&self) -> Vec<cli_guard::Entry> {
        self.own.as_ref().and_then(|o| o.list(LIST_CAP).ok()).map(|l| l.entries).unwrap_or_default()
    }

    fn names(&self) -> Vec<String> {
        self.entries().into_iter().filter_map(|e| e.name.into_string().ok()).collect()
    }

    fn exists(&self, name: &str) -> bool {
        plain_name(name).is_ok() && self.held().is_some_and(|h| cli_guard::stat_at(h, OsStr::new(name)).is_ok())
    }

    fn read(&self, name: &str, cap: u64) -> Option<Vec<u8>> {
        self.read_capped(name, cap).ok()
    }

    /// A small regular file's text (trimmed), None when it is not one or holds more than 64 bytes.
    fn text(&self, name: &str) -> Option<String> {
        self.read(name, SMALL_CAP).map(|b| String::from_utf8_lossy(&b).trim().to_string())
    }

    /// One of the machinery's files written whole (replacing what is there: `save_in`).
    fn put(&self, name: &str, body: &[u8]) -> std::io::Result<()> {
        debug_assert!(plain_name(name).is_ok(), "the machinery builds only plain names: {name}");
        self.save_in(name, body, true)
    }

    /// `put` for a file written ONCE that no later save catches up (`<id>.state` as a run ends,
    /// or is settled; `<id>.refused`): the whole save tried up to three times, 50 and 100
    /// ms apart, on top of the replace's own two seconds (`REPLACE_BUDGET_MS`).
    fn put_once(&self, name: &str, body: &[u8]) -> std::io::Result<()> {
        let mut r = self.put(name, body);
        for pause in [50, 100] {
            if r.is_ok() {
                break;
            }
            std::thread::sleep(Duration::from_millis(pause));
            r = self.put(name, body);
        }
        r
    }

    /// A regular file of the machinery's deleted by handle (a link, a folder: left alone).
    fn delete(&self, name: &str) {
        if let Some(h) = self.held().filter(|_| plain_name(name).is_ok()) {
            let _ = cli_guard::delete_at(h, OsStr::new(name));
        }
    }

    /// `from` renamed to `to` by handle, never replacing (`AlreadyExists`).
    fn rename(&self, from: &str, to: &str) -> std::io::Result<()> {
        plain_name(from)?;
        plain_name(to)?;
        let h = self.held().ok_or_else(not_there)?;
        cli_guard::rename_at(h, OsStr::new(from), OsStr::new(to)).map_err(at_io)
    }

    /// The file `name` made new by handle (never replacing: `AlreadyExists`), opened for writing
    /// and for its own renaming or deletion, shared every way (a reader of it is never refused).
    fn create_new(&self, name: &str) -> std::io::Result<std::fs::File> {
        let h = self.held().ok_or_else(not_there)?;
        nt_open(h, name, GENERIC_WRITE | DELETE | READ_ATTRIBUTES, 7, NT_CREATE, NT_NON_DIRECTORY)
    }

    /// The volume the held folder is on (its serial number).
    fn volume(&self) -> Option<u32> {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::Storage::FileSystem::{BY_HANDLE_FILE_INFORMATION, GetFileInformationByHandle};
        let h = self.held()?;
        // SAFETY: a zeroed plain struct the call fills; the held folder's open handle.
        let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
        (unsafe { GetFileInformationByHandle(h.as_raw_handle() as windows_sys::Win32::Foundation::HANDLE, &mut info) } != 0).then_some(info.dwVolumeSerialNumber)
    }

    /// The lock file `name` held: made new by the folder's handle (no sharing, delete-on-close,
    /// the name itself, never a link's target). Something there already is either someone's held
    /// lock (a sharing violation: Err 32), one being let go or looked at by another process
    /// (retried), or a leftover the machinery may clear (`clear_leftover`): only an empty file
    /// with one name, or an empty folder or a link at the name (the link itself), never a file
    /// with anything in it or another name. What will not go in 20 tries is named broken
    /// (`InvalidData`), never taken for held.
    fn hold(&self, name: &str) -> std::io::Result<Held> {
        debug_assert!(plain_name(name).is_ok(), "the machinery builds only plain names: {name}");
        let h = self.held().ok_or_else(not_there)?;
        for _ in 0..20 {
            match nt_open(h, name, DELETE | READ_ATTRIBUTES, 0, NT_CREATE, NT_NON_DIRECTORY | NT_DELETE_ON_CLOSE) {
                Ok(f) => return Ok(Held(f)),
                Err(e) if exists(&e) || e.raw_os_error() == Some(ACCESS_DENIED) => {}
                Err(e) => return Err(e),
            }
            match clear_leftover(h, name) {
                Ok(()) => continue,
                // Held by its owner (no sharing: a look that shares everything is refused too) ...
                Err(e) if e.raw_os_error() == Some(SHARING_VIOLATION) && is_held_at(h, name) => return Err(e),
                // ... or only open for a moment: another process's look, a lock being let go.
                Err(e) if matches!(e.raw_os_error(), Some(SHARING_VIOLATION | ACCESS_DENIED)) => std::thread::sleep(Duration::from_millis(15)),
                Err(e) => return Err(e),
            }
        }
        Err(broken("something that would not go"))
    }

    /// Whether someone holds the lock file `name` (`is_held_at`); nobody in a folder not there.
    fn is_held(&self, name: &str) -> bool {
        self.held().is_some_and(|h| is_held_at(h, name))
    }
}

/// An operation's refusal in the held folder as an I/O error.
fn at_io(e: cli_guard::AtError) -> std::io::Error {
    use cli_guard::AtError as A;
    match e {
        A::Io(e) => e,
        A::Missing => std::io::Error::from(std::io::ErrorKind::NotFound),
        A::Exists => std::io::Error::from_raw_os_error(183),
        A::Busy => std::io::Error::from_raw_os_error(SHARING_VIOLATION),
        other => std::io::Error::new(std::io::ErrorKind::InvalidData, format!("{}: not one of the runs folder's own plain files", other.word())),
    }
}

fn not_there() -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::NotFound, "the runs folder is not there")
}

/// One plain name in the runs folder, by the guard's rule for a new name
/// (`cli_guard::check_new_name`: no separator, so no step into a folder or a junction inside the
/// runs folder; not `.` or `..`, no stream, no trailing dot or space, no bare device name, no
/// shell file), else an error carrying `FolderRefused` with the guard's word. Every name of a
/// `Folder` operation passes it; the machinery's own names are built from a checked id
/// (`is_id`: at `begin`, `hold_id`, `settle`, `end_copy`, `request_name`, `final_state`,
/// `refuse_start`, `take_over`'s child line) and fixed suffixes, and pass it too (asserted).
fn plain_name(name: &str) -> std::io::Result<()> {
    cli_guard::check_new_name(OsStr::new(name)).map_err(|r| std::io::Error::new(std::io::ErrorKind::InvalidInput, FolderRefused { state: r.word() }))
}

/// `name` in the held folder opened or made through the folder's handle (NtCreateFile with the
/// folder as its root: the name is never resolved from a path), as itself (FILE_OPEN_REPARSE_POINT
/// always: never a link's target). Only one plain name of the machinery's own (no separator, no
/// stream, no `..`).
fn nt_open(folder: &cli_guard::Held, name: &str, access: u32, share: u32, disposition: u32, options: u32) -> std::io::Result<std::fs::File> {
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::{AsRawHandle, FromRawHandle};
    use windows_sys::Wdk::Foundation::OBJECT_ATTRIBUTES;
    use windows_sys::Wdk::Storage::FileSystem::NtCreateFile;
    use windows_sys::Win32::Foundation::{HANDLE, OBJ_CASE_INSENSITIVE, RtlNtStatusToDosError, UNICODE_STRING};
    use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;
    plain_name(name)?;
    let w: Vec<u16> = OsStr::new(name).encode_wide().collect();
    let bytes = (w.len() * 2) as u16;
    let us = UNICODE_STRING { Length: bytes, MaximumLength: bytes, Buffer: w.as_ptr() as *mut u16 };
    let oa = OBJECT_ATTRIBUTES { Length: size_of::<OBJECT_ATTRIBUTES>() as u32, RootDirectory: folder.as_raw_handle() as HANDLE, ObjectName: &us, Attributes: OBJ_CASE_INSENSITIVE, SecurityDescriptor: std::ptr::null(), SecurityQualityOfService: std::ptr::null() };
    // SAFETY: a zeroed plain struct the call fills.
    let mut io: IO_STATUS_BLOCK = unsafe { std::mem::zeroed() };
    let mut h: HANDLE = std::ptr::null_mut();
    // SAFETY: the name and attributes live across the call; the handle is owned by the File below.
    let status = unsafe { NtCreateFile(&mut h, access | SYNCHRONIZE, &oa, &mut io, std::ptr::null(), 0x80, share, disposition, options | NT_OPEN_REPARSE_POINT | NT_SYNC_IO, std::ptr::null(), 0) };
    if status < 0 {
        // SAFETY: a plain conversion of a status code.
        return Err(std::io::Error::from_raw_os_error(unsafe { RtlNtStatusToDosError(status) } as i32));
    }
    // SAFETY: a handle NtCreateFile just made, owned from here by the File.
    Ok(unsafe { std::fs::File::from_raw_handle(h as _) })
}

/// An open file's attributes and reparse tag (0 for none). A file system that does not answer the
/// tag query (FAT32 and exFAT answer error 87, measured on a FAT32 stick; some servers 1 or 50)
/// gives the attributes from FileBasicInfo, tag 0: such a volume holds no reparse point. A reparse
/// bit there all the same (a failing NTFS disk answering 87) is the surrogate bit alone: a link of
/// no known kind, never a plain file or folder. Any other failure stays a failure.
fn attr_tag(f: &std::fs::File) -> std::io::Result<(u32, u32)> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{FILE_ATTRIBUTE_TAG_INFO, FileAttributeTagInfo, GetFileInformationByHandleEx};
    let h = f.as_raw_handle() as windows_sys::Win32::Foundation::HANDLE;
    let mut info = FILE_ATTRIBUTE_TAG_INFO { FileAttributes: 0, ReparseTag: 0 };
    // SAFETY: an open handle and a plain struct of the size given.
    if unsafe { GetFileInformationByHandleEx(h, FileAttributeTagInfo, (&mut info as *mut FILE_ATTRIBUTE_TAG_INFO).cast(), size_of::<FILE_ATTRIBUTE_TAG_INFO>() as u32) } != 0 {
        return Ok((info.FileAttributes, if info.FileAttributes & ATTR_REPARSE != 0 { info.ReparseTag } else { 0 }));
    }
    // The tag query's own error, read right after it.
    attr_untagged(h, std::io::Error::last_os_error())
}

/// `attr_tag` once the tag query failed with `e`: from FileBasicInfo for the answers of a file
/// system without the query (1, 50, 87); `e` itself for any other.
fn attr_untagged(h: windows_sys::Win32::Foundation::HANDLE, e: std::io::Error) -> std::io::Result<(u32, u32)> {
    use windows_sys::Win32::Storage::FileSystem::{FILE_BASIC_INFO, FileBasicInfo, GetFileInformationByHandleEx};
    if !matches!(e.raw_os_error(), Some(1 | 50 | 87)) {
        return Err(e);
    }
    // SAFETY: plain data, filled by the call.
    let mut b: FILE_BASIC_INFO = unsafe { std::mem::zeroed() };
    // SAFETY: an open handle and a plain struct of the size given.
    if unsafe { GetFileInformationByHandleEx(h, FileBasicInfo, (&mut b as *mut FILE_BASIC_INFO).cast(), size_of::<FILE_BASIC_INFO>() as u32) } == 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok((b.FileAttributes, if b.FileAttributes & ATTR_REPARSE != 0 { SURROGATE } else { 0 }))
}

/// An open file (opened with DELETE access) marked deleted: gone when its last handle closes.
fn dispose(f: &std::fs::File) -> std::io::Result<()> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{FILE_DISPOSITION_INFO, SetFileInformationByHandle};
    let d = FILE_DISPOSITION_INFO { DeleteFile: 1 };
    // SAFETY: the open handle (DELETE) and the struct of the size given (4: FileDispositionInfo).
    if unsafe { SetFileInformationByHandle(f.as_raw_handle() as _, 4, (&d as *const FILE_DISPOSITION_INFO).cast(), size_of::<FILE_DISPOSITION_INFO>() as u32) } == 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// A leftover at a lock's name in the held folder cleared, when it is one: an empty folder or a
/// link (the link itself: opened as itself by the folder's handle and marked deleted on that
/// handle, which never touches what it leads to; a folder with something in it is refused), or an
/// empty file with one name (a read-only mark cleared first; opened as itself with no sharing and
/// marked deleted through that handle). Anything else is named an error (`InvalidData`) and left as
/// it is. A held lock answers a sharing violation.
fn clear_leftover(h: &cli_guard::Held, name: &str) -> std::io::Result<()> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{BY_HANDLE_FILE_INFORMATION, FILE_BASIC_INFO, GetFileInformationByHandle, SetFileInformationByHandle};
    let seen = match cli_guard::stat_at(h, OsStr::new(name)) {
        Ok(e) => e,
        Err(cli_guard::AtError::Missing) => return Ok(()),
        Err(e) => return Err(at_io(e)),
    };
    if seen.attributes & ATTR_DIRECTORY != 0 || seen.is_link() {
        // The link itself, or an empty folder: never what a link leads to, never a folder's
        // contents (a folder that is not empty is not deleted). Judged again on the handle.
        let f = nt_open(h, name, DELETE | READ_ATTRIBUTES, 7, NT_OPEN, 0)?;
        let (a, tag) = attr_tag(&f)?;
        if a & ATTR_DIRECTORY == 0 && tag & SURROGATE == 0 {
            // Something else took the name meanwhile: looked at again.
            return Err(std::io::Error::from_raw_os_error(ACCESS_DENIED));
        }
        return dispose(&f).map_err(|e| if e.raw_os_error() == Some(145) { broken("a folder with something in it") } else { e });
    }
    let f = nt_open(h, name, DELETE | READ_ATTRIBUTES | WRITE_ATTRIBUTES, 0, NT_OPEN, NT_NON_DIRECTORY)?;
    let fh = f.as_raw_handle() as windows_sys::Win32::Foundation::HANDLE;
    // SAFETY: a zeroed plain struct the call fills; an open handle.
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    if unsafe { GetFileInformationByHandle(fh, &mut info) } == 0 {
        return Err(std::io::Error::last_os_error());
    }
    let size = (u64::from(info.nFileSizeHigh) << 32) | u64::from(info.nFileSizeLow);
    if info.dwFileAttributes & (ATTR_DIRECTORY | ATTR_REPARSE) != 0 || info.nNumberOfLinks != 1 || size != 0 {
        return Err(broken("a file with something in it, or another name"));
    }
    if info.dwFileAttributes & ATTR_READONLY != 0 {
        // Zero times leave them as they are; FILE_ATTRIBUTE_NORMAL (0x80) when nothing else is set.
        let rest = info.dwFileAttributes & !ATTR_READONLY;
        let basic = FILE_BASIC_INFO { CreationTime: 0, LastAccessTime: 0, LastWriteTime: 0, ChangeTime: 0, FileAttributes: if rest == 0 { 0x80 } else { rest } };
        // SAFETY: the open handle (FILE_WRITE_ATTRIBUTES) and the struct of the size given (0: FileBasicInfo).
        if unsafe { SetFileInformationByHandle(fh, 0, (&basic as *const FILE_BASIC_INFO).cast(), size_of::<FILE_BASIC_INFO>() as u32) } == 0 {
            return Err(std::io::Error::last_os_error());
        }
    }
    dispose(&f)
}

/// The read-only mark of the machinery's own file `name` in the held folder cleared by its handle
/// (opened as itself, attributes only, shared every way), when it is a plain file with one name
/// and that mark: for a replace where the file system has no FILE_RENAME_IGNORE_READONLY_ATTRIBUTE
/// (`rename_open_with` on FAT and exFAT). The attributes it had (to put back if the replace still
/// fails: `put_read_only_back`) when it was cleared; a folder, a link, a file with another name
/// or anything that cannot be asked is left as it is (None).
fn clear_read_only(h: &cli_guard::Held, name: &str) -> Option<u32> {
    let (a, _) = plain_attributes(h, name).filter(|(a, _)| a & ATTR_READONLY != 0)?;
    // FILE_ATTRIBUTE_NORMAL (0x80) when nothing else is set.
    let rest = a & !ATTR_READONLY;
    set_attributes(h, name, if rest == 0 { 0x80 } else { rest }).then_some(a)
}

/// The read-only mark `clear_read_only` took from `name` put back (`a`: the attributes it had),
/// when it is still a plain file with one name and no mark (the file left as it was found).
fn put_read_only_back(h: &cli_guard::Held, name: &str, a: u32) {
    if plain_attributes(h, name).is_some_and(|(now, _)| now & ATTR_READONLY == 0) {
        set_attributes(h, name, a);
    }
}

/// A plain file's attributes and link count in the held folder (opened as itself, attributes
/// only, shared every way): None for a folder, a link, a file with another name, or no answer.
fn plain_attributes(h: &cli_guard::Held, name: &str) -> Option<(u32, u32)> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{BY_HANDLE_FILE_INFORMATION, GetFileInformationByHandle};
    let f = nt_open(h, name, READ_ATTRIBUTES, 7, NT_OPEN, NT_NON_DIRECTORY).ok()?;
    // SAFETY: a zeroed plain struct the call fills; an open handle.
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    if unsafe { GetFileInformationByHandle(f.as_raw_handle() as windows_sys::Win32::Foundation::HANDLE, &mut info) } == 0 {
        return None;
    }
    let a = info.dwFileAttributes;
    (a & (ATTR_DIRECTORY | ATTR_REPARSE) == 0 && info.nNumberOfLinks == 1).then_some((a, info.nNumberOfLinks))
}

/// `name`'s attributes in the held folder set to `a` through a handle on it as itself (times
/// left as they are); whether that was done.
fn set_attributes(h: &cli_guard::Held, name: &str, a: u32) -> bool {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{FILE_BASIC_INFO, SetFileInformationByHandle};
    let Ok(f) = nt_open(h, name, READ_ATTRIBUTES | WRITE_ATTRIBUTES, 7, NT_OPEN, NT_NON_DIRECTORY) else { return false };
    let basic = FILE_BASIC_INFO { CreationTime: 0, LastAccessTime: 0, LastWriteTime: 0, ChangeTime: 0, FileAttributes: a };
    // SAFETY: the open handle (FILE_WRITE_ATTRIBUTES) and the struct of the size given (0: FileBasicInfo).
    unsafe { SetFileInformationByHandle(f.as_raw_handle() as _, 0, (&basic as *const FILE_BASIC_INFO).cast(), size_of::<FILE_BASIC_INFO>() as u32) != 0 }
}

/// Whether someone holds the lock file `name` in the held folder (`Folder::hold`): an open for
/// reading by the folder's handle (sharing everything: this look never blocks anyone) meets a
/// sharing violation, or the file is being let go (delete pending, a moment). A folder, a link or
/// a read-only file at the name is held by nobody (`hold` clears or names it), and so is a file
/// there that opens.
fn is_held_at(h: &cli_guard::Held, name: &str) -> bool {
    for _ in 0..4 {
        match nt_open(h, name, GENERIC_READ, 7, NT_OPEN, 0) {
            Ok(_) => return false,
            Err(e) if e.raw_os_error() == Some(SHARING_VIOLATION) => return true,
            Err(e) if e.raw_os_error() == Some(ACCESS_DENIED) => match cli_guard::stat_at(h, OsStr::new(name)) {
                Ok(m) if m.attributes & (ATTR_DIRECTORY | ATTR_REPARSE | ATTR_READONLY) != 0 => return false,
                Ok(_) => std::thread::sleep(Duration::from_millis(10)),
                Err(_) => return false,
            },
            Err(_) => return false,
        }
    }
    true
}

/// The runs folder held as itself for the app's own files there (a record of its own beside the
/// runs: VibeScan's floor), the folder made when `make` (and a missing data folder; a missing
/// folder above it is `io`). A link from the data folder down is `refused` `link`; elevated or
/// not, nothing is ever followed. `Folder::read_capped` and `Folder::write` work through its
/// handle (and `Folder::held` hands it to the guard's other `*_at` operations). `not_found` when it
/// is not there and not made. Holds the folder while the value lives (keep it short).
#[allow(clippy::result_large_err)] // a refusal is the module's error shape, handed straight on
pub fn runs_folder(cfg: &Config, make: bool) -> Result<Folder, Refusal> {
    match Folder::open(&cfg.dir, make) {
        Ok(f) if f.own.is_some() => Ok(f),
        Ok(_) => Err(unusable(&cfg.dir, cli_guard::WalkRefusal::Missing { at: 0 }, false)),
        Err(e) => Err(unusable(&cfg.dir, e, make)),
    }
}

/// The name of an app-level lock: `lock-<kind>-<key>.lock`, the key as hex of its bytes (never a
/// path the caller gives). None for a kind that is not a word, or a key empty or over 100 bytes.
fn lock_name(kind: &str, key: &[u8]) -> Option<String> {
    (word_ok(kind) && kind.len() <= 20 && !key.is_empty() && key.len() <= 100).then(|| {
        let hex: String = key.iter().map(|b| format!("{b:02x}")).collect();
        format!("lock-{kind}-{hex}.lock")
    })
}

/// What a file or folder is, whatever path names it: its volume's serial and its file id (24
/// bytes, `FileIdInfo`; on a file system that does not answer that (FAT, exFAT, some servers) the
/// 32-bit serial and the 64-bit file index, padded to the same length; the path followed through
/// links). The key for `hold_file` when the lock is per file or folder: one lock however the path
/// is spelled (case, short names, a long path). It opens `path`: only a path the app's path rule
/// (the guard) has already passed.
pub fn identity_key(path: &Path) -> std::io::Result<Vec<u8>> {
    use std::os::windows::fs::OpenOptionsExt;
    let f = std::fs::OpenOptions::new().access_mode(READ_ATTRIBUTES).share_mode(7).custom_flags(BACKUP_SEMANTICS).open(path)?;
    handle_key(&f)
}

/// `identity_key` of a file already open (its handle has FILE_READ_ATTRIBUTES).
fn handle_key(f: &std::fs::File) -> std::io::Result<Vec<u8>> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{BY_HANDLE_FILE_INFORMATION, FILE_ID_INFO, FileIdInfo, GetFileInformationByHandle, GetFileInformationByHandleEx};
    let h = f.as_raw_handle() as windows_sys::Win32::Foundation::HANDLE;
    // SAFETY: a zeroed plain struct the call fills, of the size given; an open handle.
    let mut info: FILE_ID_INFO = unsafe { std::mem::zeroed() };
    if unsafe { GetFileInformationByHandleEx(h, FileIdInfo, (&mut info as *mut FILE_ID_INFO).cast(), size_of::<FILE_ID_INFO>() as u32) } != 0 {
        let mut key = info.VolumeSerialNumber.to_le_bytes().to_vec();
        key.extend_from_slice(&info.FileId.Identifier);
        return Ok(key);
    }
    // SAFETY: as above.
    let mut old: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    if unsafe { GetFileInformationByHandle(h, &mut old) } == 0 {
        return Err(std::io::Error::last_os_error());
    }
    let mut key = u64::from(old.dwVolumeSerialNumber).to_le_bytes().to_vec();
    key.extend_from_slice(&((u64::from(old.nFileIndexHigh) << 32) | u64::from(old.nFileIndexLow)).to_le_bytes());
    key.extend_from_slice(&[0u8; 8]);
    Ok(key)
}

/// Whether a key from `handle_key` can tell one file from another: not when its file id (the part
/// after the volume's serial) is all zeros, which some servers report for every file, so every
/// file there would look like every other.
fn usable_key(key: &[u8]) -> bool {
    key.get(8..).is_some_and(|id| id.iter().any(|&b| b != 0))
}

/// The file at `path` deleted only when it is still the very file `key` names (`handle_key`):
/// opened as itself (a link at the name is never followed), its identity asked on that same
/// handle, and marked deleted through it. Whatever else is at the name now, or nothing, is left as
/// it is; so is a file someone holds open without sharing deletion, and any file when either key
/// cannot tell files apart (`usable_key`).
fn delete_if_same(path: &Path, key: &[u8]) -> bool {
    use std::os::windows::fs::OpenOptionsExt;
    if !usable_key(key) {
        return false;
    }
    let Ok(f) = std::fs::OpenOptions::new().access_mode(DELETE | READ_ATTRIBUTES).share_mode(7).custom_flags(OPEN_REPARSE_POINT).open(path) else { return false };
    handle_key(&f).is_ok_and(|k| usable_key(&k) && k == key) && dispose(&f).is_ok()
}

/// A run file's place as a key: its folder's identity and its name as the folder spells it (the
/// long name, when the file is there: a short name and its long name are one place), upper-cased
/// unit for unit by Windows' invariant mapping (`LCMapStringEx`, `LCMAP_UPPERCASE`, no linguistic
/// casing: the simple one-to-one mapping file names compare by, so `ß` stays `ß`), so one place has
/// one key however it is spelled, and a folder swapped in under the same path has another. It opens
/// the folder: only a place the app's rule has passed.
fn place_key(file: &Path) -> std::io::Result<Vec<u8>> {
    let (Some(dir), Some(given)) = (file.parent().filter(|d| !d.as_os_str().is_empty()), file.file_name()) else {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, "not a file's place"));
    };
    let mut key = identity_key(dir)?;
    let name = long_name(file).unwrap_or_else(|| given.to_os_string());
    // FNV-1a over the upper-cased name: short, and the same for every spelling Windows takes.
    let h = upper_units(&name).into_iter().fold(0xcbf2_9ce4_8422_2325u64, |h, c| (h ^ u64::from(c)).wrapping_mul(0x100_0000_01b3));
    key.extend_from_slice(&h.to_le_bytes());
    Ok(key)
}

/// A name upper-cased unit for unit (`LCMapStringEx` with the invariant locale and
/// `LCMAP_UPPERCASE`: one unit in, one unit out); as it is when Windows does not answer.
fn upper_units(name: &OsStr) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Globalization::{LCMAP_UPPERCASE, LCMapStringEx};
    let w: Vec<u16> = name.encode_wide().collect();
    if w.is_empty() || w.len() > i32::MAX as usize {
        return w;
    }
    let mut out = vec![0u16; w.len()];
    // LOCALE_NAME_INVARIANT is the empty string.
    let invariant = [0u16];
    // SAFETY: a NUL-terminated locale name, the source and a destination of the lengths given; no
    // version, reserved or sort handle.
    let n = unsafe { LCMapStringEx(invariant.as_ptr(), LCMAP_UPPERCASE, w.as_ptr(), w.len() as i32, out.as_mut_ptr(), out.len() as i32, std::ptr::null(), std::ptr::null(), 0) };
    if n as usize == w.len() { out } else { w }
}

/// A file's own long name (`GetLongPathNameW`), when it is there.
fn long_name(file: &Path) -> Option<OsString> {
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
    use windows_sys::Win32::Storage::FileSystem::GetLongPathNameW;
    let w: Vec<u16> = file.as_os_str().encode_wide().chain([0]).collect();
    let mut buf = vec![0u16; 32 * 1024];
    // SAFETY: a NUL-terminated path; a buffer and its length in units.
    let n = unsafe { GetLongPathNameW(w.as_ptr(), buf.as_mut_ptr(), buf.len() as u32) } as usize;
    (n > 0 && n < buf.len()).then(|| PathBuf::from(OsString::from_wide(&buf[..n]))).and_then(|p| p.file_name().map(|n| n.to_os_string()))
}

/// Two paths name one run file's place (`place_key`).
fn same_place(a: &Path, b: &Path) -> bool {
    place_key(a).ok().is_some_and(|k| place_key(b).ok() == Some(k))
}

/// An app-level lock (per job, per source disk): `<runs folder>\lock-<kind>-<key>.lock`, named
/// by the module (the key's bytes as hex: a disk serial, a job id, an `identity_key`), held for as long as the
/// returned value lives, no sharing, delete-on-close. Never a file the caller names, so nothing
/// of anyone's is ever deleted. Fails with a sharing violation while another process holds it;
/// InvalidInput for a kind that is not a word or a key empty or over 100 bytes.
pub fn hold_file(cfg: &Config, kind: &str, key: &[u8]) -> std::io::Result<Held> {
    let name = lock_name(kind, key).ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, "not a lock kind or key"))?;
    Folder::open(&cfg.dir, true).map_err(walk_io)?.hold(&name)
}

/// Whether another process holds the app-level lock of this kind and key (`hold_file`).
pub fn file_held(cfg: &Config, kind: &str, key: &[u8]) -> bool {
    lock_name(kind, key).is_some_and(|n| Folder::look(&cfg.dir).is_held(&n))
}

/// Whether the run of this id is alive: its copy holds `<id>.lock`.
pub fn held(cfg: &Config, id: &str) -> bool {
    is_id(id) && Folder::look(&cfg.dir).is_held(&format!("{id}.lock"))
}

/// The run's lock taken by its copy, for its whole life (not an id: InvalidInput; held by
/// another process: a sharing violation; a leftover that is not one of ours: InvalidData; a runs
/// folder that is a link, or under one from the data folder down: an error naming the walk's word).
pub fn hold_id(cfg: &Config, id: &str) -> std::io::Result<Held> {
    if !is_id(id) {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, "not a run id"));
    }
    hold_id_in(&Folder::open(&cfg.dir, true).map_err(walk_io)?, id)
}

fn hold_id_in(f: &Folder, id: &str) -> std::io::Result<Held> {
    f.hold(&format!("{id}.lock"))
}

/// The ids of the runs alive now (each holds its lock), in order.
pub fn live_ids(cfg: &Config) -> Vec<String> {
    live_ids_in(&Folder::look(&cfg.dir))
}

fn live_ids_in(f: &Folder) -> Vec<String> {
    let mut v: Vec<String> = f.names().into_iter().filter_map(|n| n.strip_suffix(".lock").filter(|id| is_id(id)).map(str::to_string)).collect();
    v.retain(|id| f.is_held(&format!("{id}.lock")));
    v.sort();
    v
}

fn slot(cfg: &Config, n: usize) -> PathBuf {
    cfg.dir.join(format!("slot-{n}.lock"))
}

/// Why no slot could be taken.
#[derive(Debug)]
pub enum SlotError {
    /// At the cap: the live run ids.
    Busy(Vec<String>),
    /// A slot's name holds something that is not one of the machinery's lock files (a file with
    /// something in it): named, never taken for a live run.
    Broken(PathBuf),
}

/// One of the `cap` slots, held for the copy's life. A leftover at a slot's name (an empty file,
/// an empty folder, a link) is cleared; something else there is `Broken`. A runs folder that
/// cannot be held as itself (a link from the data folder down) is `Broken` with the runs folder.
/// (A foreground run takes `foreground_slot`, which also says why the folder was refused.)
pub fn take_slot(cfg: &Config) -> Result<Held, SlotError> {
    match Folder::open(&cfg.dir, true) {
        Ok(f) => take_slot_in(&f, cfg),
        Err(_) => Err(SlotError::Broken(cfg.dir.clone())),
    }
}

fn take_slot_in(f: &Folder, cfg: &Config) -> Result<Held, SlotError> {
    let mut bad = None;
    for n in 0..cfg.cap {
        match f.hold(&format!("slot-{n}.lock")) {
            Ok(h) => return Ok(h),
            Err(e) if e.raw_os_error() == Some(SHARING_VIOLATION) => {}
            Err(_) => bad = bad.or(Some(slot(cfg, n))),
        }
    }
    Err(match bad {
        Some(p) => SlotError::Broken(p),
        None => SlotError::Busy(live_ids_in(f)),
    })
}

/// Whether a slot is free now (`start`'s look before it starts a copy; the copy's own
/// `take_slot` is the cap that holds, and `start` waits for it).
pub fn free_slot(cfg: &Config) -> bool {
    free_slot_in(&Folder::look(&cfg.dir), cfg)
}

fn free_slot_in(f: &Folder, cfg: &Config) -> bool {
    (0..cfg.cap).any(|n| !f.is_held(&format!("slot-{n}.lock")))
}

/// The refusal at the cap.
fn busy(ids: Vec<String>) -> Refusal {
    Refusal::new("busy", "As many runs as this app allows are going on already.").state("cap").items(ids)
}

/// A slot's refusal in the module's shape: `busy` at the cap (with the live ids), `io`
/// `slot_broken` for a slot name holding something else.
fn slot_refusal(e: SlotError) -> Refusal {
    match e {
        SlotError::Busy(ids) => busy(ids),
        SlotError::Broken(p) => Refusal::new("io", "A slot file of the runs folder is not one of ours.").state("slot_broken").path(&p),
    }
}

/// What a foreground run holds for its time (`foreground_slot`): one of the cap's slots, and the
/// runs folder held as itself. Both let go when it goes.
#[derive(Debug)]
#[must_use = "the slot is let go the moment this value goes"]
pub struct Foreground {
    #[allow(dead_code)]
    slot: Held,
    #[allow(dead_code)]
    pins: Folder,
}

/// One of the cap's slots for a FOREGROUND run (a test the app runs while its caller waits): the
/// cap counts it, so no background run starts beside it beyond the cap, and a second foreground
/// run at a cap of one is `busy`. The same entry as every other: the config checked (`io`
/// `bad_config`), the runs folder (and a missing data folder) made and held as itself, a link from
/// the data folder down refused (`refused` `link`), elevated or not; then the slot (`busy` `cap`
/// with the live ids; `io` `slot_broken` for a slot name holding something else). Keep the value
/// for the run's time.
#[allow(clippy::result_large_err)] // a refusal is the module's error shape, handed straight on
pub fn foreground_slot(cfg: &Config) -> Result<Foreground, Refusal> {
    let pins = cfg.ready_made()?;
    let slot = take_slot_in(&pins, cfg).map_err(slot_refusal)?;
    Ok(Foreground { slot, pins })
}

// ---------- the copy's place: slot, lock, announcement, refusal ----------

/// What a copy holds while it runs: its slot and its lock, the runs folder held as itself (it
/// cannot be renamed, removed or swapped for a link over a long run), once announced its run
/// file's place lock, and (elevated) the run file's folder pinned (`pin`); all let go when it ends,
/// however. Keep it until after the run's last save and `finish`: dropping it early lets another
/// copy of the same id begin.
#[derive(Debug)]
#[must_use = "keep the run's slot and lock until after its last save and finish"]
pub struct Taken {
    /// Held, never read: let go when the value goes.
    #[allow(dead_code)]
    slot: Held,
    #[allow(dead_code)]
    lock: Held,
    pins: Folder,
    place: Option<(Vec<u8>, Held, Option<std::fs::File>)>,
    elevated: bool,
    id: String,
}

impl Taken {
    /// The copy announces itself (its file's place passed the app's output rule: `take_over`): it
    /// pins the file's folder when elevated, takes its run file's place lock (`lock-place-<key>.lock`,
    /// `place_key`: held by another live copy, a sharing violation, and nothing is written), then
    /// writes `<id>.taken`: its pid and start, and the file's absolute place with its key, the
    /// module's one record of where the run's file lives. `start` and `resume` answer ok only
    /// when that names the child they started. A test's stand-in for a copy calls it with the
    /// stand-in's pid.
    pub fn announce(&mut self, pid: u32, started: Option<i64>, file: &Path) -> std::io::Result<()> {
        let file = std::path::absolute(file)?;
        // Elevated: the folder held first, so the key is the folder's that stays.
        let folder = match (self.elevated, file.parent()) {
            (true, Some(dir)) => Some(pin(dir, true).map_err(|e| std::io::Error::other(Unpinned(e)))?),
            _ => None,
        };
        let key = place_key(&file)?;
        if self.place.as_ref().map(|p| &p.0) != Some(&key) {
            let name = lock_name("place", &key).ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, "not a lock kind or key"))?;
            let held = self.pins.hold(&name)?;
            self.place = Some((key.clone(), held, folder));
        }
        let hex: String = key.iter().map(|b| format!("{b:02x}")).collect();
        self.pins.put(&format!("{}.taken", self.id), format!("{pid} {}\n{}\n{hex}", started.unwrap_or(0), file.display()).as_bytes())
    }
}

/// A copy's first steps for the run `id`: the runs folder made and held as itself (a link from the
/// data folder down: `refused`, `link`), a slot (at the cap: `busy`; a slot name holding something
/// else: `io`, `slot_broken`), then the run's lock (held by another process: `refused`,
/// `running`; a leftover that is not ours: `io`, `lock_broken`). Every refusal is written to
/// `<id>.refused` for `start` to answer. Not announced yet (`Taken::announce`).
#[allow(clippy::result_large_err)] // a refusal is the module's error shape, handed straight on
pub fn begin(cfg: &Config, id: &str) -> Result<Taken, Refusal> {
    #[allow(clippy::result_large_err)]
    let r = (|| {
        if !is_id(id) {
            return Err(bad_name());
        }
        // The runs folder held for the copy's life.
        let pins = cfg.ready_made()?;
        let slot = take_slot_in(&pins, cfg).map_err(slot_refusal)?;
        let lock = hold_id_in(&pins, id).map_err(|e| match (e.raw_os_error(), e.kind()) {
            (Some(SHARING_VIOLATION), _) => Refusal::new("refused", "That run is already going on.").state("running"),
            (_, std::io::ErrorKind::InvalidData) => Refusal::new("io", "The run's lock file is not one of ours.").state("lock_broken").path(&named(cfg, id, "lock")),
            _ => Refusal::new("io", "The run's lock could not be taken.").detail(e.to_string()),
        })?;
        Ok(Taken { slot, lock, pins, place: None, elevated: cfg.elevated, id: id.to_string() })
    })();
    if let Err(e) = &r {
        refuse_start(cfg, id, e);
    }
    r
}

/// The copy's refusal for `start` (or `resume`) to answer: `<id>.refused` with this process's pid,
/// the code and the state word, and on a second line the refusal's `value` when it has one
/// (control characters dropped, cut at a character so that the whole file stays within 64 bytes,
/// which a reader of the first line alone ignores). For the app's own reasons too (a source disk
/// locked, a path gone, no such app), before it takes over; `start` answers with our fixed
/// sentence, that state and that value. Written only into a runs folder that is there (`start`
/// makes it before it starts a copy), through its handle: a refused copy typed by hand makes
/// nothing.
pub fn refuse_start(cfg: &Config, id: &str, r: &Refusal) {
    if !is_id(id) {
        return;
    }
    refuse_in(&Folder::look(&cfg.dir), id, r);
}

fn refuse_in(f: &Folder, id: &str, r: &Refusal) {
    if f.own.is_none() {
        return;
    }
    let state = r.state.as_deref().filter(|s| word_ok(s)).unwrap_or("-");
    let code = CODES.iter().find(|c| **c == r.code).copied().unwrap_or("io");
    let mut text = format!("{} {code} {state}", std::process::id());
    if let Some(v) = r.value.as_deref() {
        let v = capped_value(v, (SMALL_CAP as usize).saturating_sub(text.len() + 1));
        if !v.is_empty() {
            text.push('\n');
            text.push_str(&v);
        }
    }
    let _ = f.put_once(&format!("{id}.refused"), text.as_bytes());
}

/// A refused value as `<id>.refused` carries it, and as it is read back (the file may be anyone's
/// planting): control characters and format characters (general category Cf: bidirectional
/// overrides, zero-width marks, the BOM, tags) dropped, trimmed, at most `room` bytes (cut at a
/// character, trimmed again).
fn capped_value(v: &str, room: usize) -> String {
    let clean: String = v.chars().filter(|c| !c.is_control() && !format_char(*c)).collect();
    let mut s = clean.trim();
    if s.len() > room {
        let mut end = room;
        while !s.is_char_boundary(end) {
            end -= 1;
        }
        s = s[..end].trim_end();
    }
    s.to_string()
}

/// A format character: Unicode general category Cf (as of Unicode 15.1).
fn format_char(c: char) -> bool {
    matches!(c as u32,
        0x00AD | 0x0600..=0x0605 | 0x061C | 0x06DD | 0x070F | 0x0890..=0x0891 | 0x08E2 | 0x180E | 0x200B..=0x200F | 0x202A..=0x202E | 0x2060..=0x2064 | 0x2066..=0x206F | 0xFEFF | 0xFFF9..=0xFFFB
        | 0x110BD | 0x110CD | 0x13430..=0x1343F | 0x1BCA0..=0x1BCA3 | 0x1D173..=0x1D17A | 0xE0001 | 0xE0020..=0xE007F)
}

/// A record read: pid, start, place, key.
type Record = (u32, Option<i64>, Option<PathBuf>, Option<String>);

/// A record (`<id>.taken`, a reservation) in the runs folder: a regular file of at most
/// `RECORD_CAP` bytes read through the folder's handle, its first line two numbers (pid and
/// start), its second a path (absolute, else none), its third (a copy's record) that place's key in
/// hex.
fn record(f: &Folder, name: &str) -> Option<Record> {
    let t = String::from_utf8(f.read(name, RECORD_CAP)?).ok()?;
    let mut lines = t.lines();
    let mut it = lines.next()?.split_whitespace();
    let pid = it.next()?.parse::<u32>().ok()?;
    let started = it.next()?.parse::<i64>().ok()?;
    let place = lines.next().map(str::trim).filter(|p| !p.is_empty()).map(PathBuf::from).filter(|p| p.is_absolute());
    let key = lines.next().map(str::trim).filter(|k| !k.is_empty() && k.len() <= 200 && k.bytes().all(|b| b.is_ascii_hexdigit())).map(str::to_string);
    Some((pid, (started != 0).then_some(started), place, key))
}

/// Two numbers in a record: pid and start.
fn pid_start(f: &Folder, name: &str) -> Option<(u32, Option<i64>)> {
    record(f, name).map(|(p, s, _, _)| (p, s))
}

/// The place a copy recorded for `id`, as text (nothing opened but the record).
fn recorded_place(f: &Folder, id: &str) -> Option<PathBuf> {
    record(f, &format!("{id}.taken")).and_then(|r| r.2)
}

/// Where the run of `id` keeps its file: the place its copy recorded in `<id>.taken`, first put
/// through the app's output rule (`Host::check_output`: a path read from a file is never opened
/// before it), then checked against the key recorded with it (its folder's volume serial and file
/// id, and its name: a folder swapped in under that path is refused `moved`); else the runs
/// folder's `<id>.json` (a run no copy has taken). The module's one answer to that question:
/// `status <id>`, `stop`, `runs`, `settle` and `resume` never take a caller's path for it.
fn place_of<H: Host>(cfg: &Config, host: &H, f: &Folder, id: &str) -> Result<PathBuf, H::Err> {
    let Some((_, _, place, key)) = record(f, &format!("{id}.taken")) else { return Ok(json(cfg, id)) };
    let (Some(place), Some(key)) = (place, key) else {
        return Err(host.refuse(Refusal::new("io", "The run's record of its file cannot be read.").state("record_broken").path(&named(cfg, id, "taken"))));
    };
    host.check_output(&place)?;
    match place_key(&place) {
        Ok(k) if k.iter().map(|b| format!("{b:02x}")).collect::<String>() == key => Ok(place),
        // The folder is gone: so is the file (a read says not_found, nothing is written).
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(place),
        _ => Err(host.refuse(Refusal::new("refused", "The run file's folder is no longer the one the run was started in.").state("moved").path(&place))),
    }
}

/// The copy that announced itself for `id` (`<id>.taken`).
fn taken_in(f: &Folder, id: &str) -> Option<(u32, Option<i64>)> {
    pid_start(f, &format!("{id}.taken"))
}

/// A copy's refusal for `id` written by the process `pid`: its code, state and value (its
/// first line read as three words, the second, when there, as the value).
fn refused_by(f: &Folder, id: &str, pid: u32) -> Option<(&'static str, Option<String>, Option<String>)> {
    let t = f.text(&format!("{id}.refused"))?;
    let mut lines = t.lines();
    let mut it = lines.next()?.split_whitespace();
    (it.next()?.parse::<u32>().ok()? == pid).then_some(())?;
    let word = it.next()?;
    let code = CODES.iter().find(|c| **c == word).copied()?;
    let state = it.next().filter(|s| *s != "-" && word_ok(s)).map(str::to_string);
    // Cleaned as the writer cleans it: a planted file's control or format characters never pass.
    let value = lines.next().map(|v| capped_value(v, SMALL_CAP as usize)).filter(|v| !v.is_empty());
    Some((code, state, value))
}

/// The runs folder's own run file of `id` when `file` is it (its folder is the runs folder, by
/// text, either spelling of a verbatim prefix, letters in any case): the name, to be written
/// through the folder's handle. Any other place is the caller's (`--out`), written by its path.
fn in_runs<'a>(dir: &Path, file: &'a Path) -> Option<&'a str> {
    let plain = |p: &Path| {
        let s = p.as_os_str().to_string_lossy().to_string();
        s.strip_prefix(r"\\?\").map(str::to_string).unwrap_or(s).trim_end_matches('\\').to_lowercase()
    };
    let name = file.file_name()?.to_str()?;
    let parent = file.parent()?;
    (!parent.as_os_str().is_empty() && plain(parent) == plain(dir)).then_some(name)
}

fn bad_name() -> Refusal {
    Refusal::new("refused", "That is not a run id or a request word.").state("bad_name")
}

// ---------- requests to a run, and its end ----------

fn request_path(cfg: &Config, id: &str, word: &str) -> Option<PathBuf> {
    request_name(id, word).map(|n| cfg.dir.join(n))
}

fn request_name(id: &str, word: &str) -> Option<String> {
    (is_id(id) && word_ok(word) && word.len() <= 20).then(|| format!("{id}.ask-{word}"))
}

/// A fresh nonce: 16 hex digits.
fn nonce() -> String {
    use std::hash::{BuildHasher, Hasher};
    let mut h = std::collections::hash_map::RandomState::new().build_hasher();
    h.write_u128(SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).map_or(0, |d| d.as_nanos()));
    h.write_u32(std::process::id());
    format!("{:016x}", h.finish())
}

/// The answer files of a request, from the runs folder's listing: `(name, nonce, answer, age)`.
fn answers_in(f: &Folder, id: &str, word: &str) -> Vec<(String, String, String, Option<Duration>)> {
    let prefix = format!("{id}.ask-{word}.");
    f.entries()
        .into_iter()
        .filter_map(|e| {
            let n = e.name.to_str()?.to_string();
            let mid = n.strip_prefix(&prefix)?.strip_suffix(".answer")?.to_string();
            let (nn, a) = nonce_answer(&mid)?;
            let age = e.modified.and_then(|t| SystemTime::now().duration_since(t).ok());
            Some((n.clone(), nn.to_string(), a.to_string(), age))
        })
        .collect()
}

/// A request for the run of `id`: `<id>.ask-<word>` holding a fresh nonce and `body` (a time, or
/// nothing; at most `BODY_CAP` bytes, else refused `bad_body`), made new through the runs folder's
/// handle (a runs folder that cannot be held as itself is refused as `Config::ready` refuses it).
/// Its nonce comes back: the answer to it names it. `exclusive`: one at a time (a second while one
/// waits is refused `busy` `pending`). Not exclusive (asking twice to stop is asking once): a
/// waiting request is left as it is (None: this asker reads any answer to the word). Answers older
/// than `ANSWER_WAIT_MS` (nobody waits for them any more) go; a younger one is someone's.
pub fn request<H: Host>(cfg: &Config, host: &H, id: &str, word: &str, body: &str, exclusive: bool) -> Result<Option<String>, H::Err> {
    if request_name(id, word).is_none() {
        return Err(host.refuse(bad_name()));
    }
    let f = Folder::open(&cfg.dir, true).map_err(|e| host.refuse(unusable(&cfg.dir, e, true)))?;
    request_in(cfg, host, &f, id, word, body, exclusive)
}

#[allow(clippy::too_many_arguments)] // `request`'s own, and the folder it works in
fn request_in<H: Host>(cfg: &Config, host: &H, f: &Folder, id: &str, word: &str, body: &str, exclusive: bool) -> Result<Option<String>, H::Err> {
    let (Some(name), Some(path)) = (request_name(id, word), request_path(cfg, id, word)) else { return Err(host.refuse(bad_name())) };
    if body.len() > BODY_CAP || body.contains(['\r', '\n']) {
        return Err(host.refuse(Refusal::new("refused", "That request holds more than a request may.").state("bad_body")));
    }
    let io = |e: std::io::Error| host.refuse(Refusal::new("io", "The request could not be written.").path(&path).detail(e.to_string()));
    for (n, _, _, age) in answers_in(f, id, word) {
        if age.is_some_and(|a| a.as_millis() as u64 > ANSWER_WAIT_MS * 3) {
            f.delete(&n);
        }
    }
    let n = nonce();
    match f.create_new(&name) {
        Ok(mut file) => file.write_all(format!("{n}\n{body}").as_bytes()).and_then(|_| file.sync_all()).map(|_| Some(n)).map_err(io),
        Err(e) if exists(&e) => {
            if exclusive {
                Err(host.refuse(Refusal::new("busy", "A request of this kind is still waiting for that run to take it.").path(&path).state("pending")))
            } else {
                Ok(None)
            }
        }
        Err(e) => Err(io(e)),
    }
}

/// The run's side: whether a request of `word` waits (a regular file; it stays until answered).
pub fn pending(cfg: &Config, id: &str, word: &str) -> bool {
    pending_in(&Folder::look(&cfg.dir), id, word)
}

fn pending_in(f: &Folder, id: &str, word: &str) -> bool {
    request_name(id, word).is_some_and(|n| f.held().is_some_and(|h| cli_guard::stat_at(h, OsStr::new(&n)).is_ok_and(|e| e.is_plain_file())))
}

/// A waiting request, as the run takes it: its body, or None when the file is not one a request
/// may be (over the cap, no nonce): the run then answers it as it answers a body it cannot read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Request {
    pub body: Option<String>,
}

/// The run's side: a waiting request (a regular file), None when there is none. It stays until
/// `answer`.
pub fn take(cfg: &Config, id: &str, word: &str) -> Option<Request> {
    let f = Folder::look(&cfg.dir);
    if !pending_in(&f, id, word) {
        return None;
    }
    let body = f.text(&request_name(id, word)?).and_then(|t| {
        let (n, b) = t.split_once('\n').unwrap_or((t.as_str(), ""));
        hex_ok(n.trim(), NONCE_LEN).then(|| b.trim().to_string())
    });
    Some(Request { body })
}

/// The run's side: a request answered with one word, the request renamed to
/// `<id>.ask-<word>.<nonce>-<answer>.answer` (its nonce as the asker wrote it; zeros when it had
/// none) through the runs folder's handle; when that cannot be done the request goes, so it is
/// never taken twice.
pub fn answer(cfg: &Config, id: &str, word: &str, answer: &str) {
    answer_in(&Folder::look(&cfg.dir), id, word, answer);
}

fn answer_in(f: &Folder, id: &str, word: &str, answer: &str) {
    let Some(from) = request_name(id, word) else { return };
    if !word_ok(answer) {
        f.delete(&from);
        return;
    }
    let n = f.text(&from).and_then(|t| t.lines().next().map(str::trim).filter(|n| hex_ok(n, NONCE_LEN)).map(str::to_string)).unwrap_or_else(|| "0".repeat(NONCE_LEN));
    let to = format!("{id}.ask-{word}.{n}-{answer}.answer");
    f.delete(&to);
    if f.rename(&from, &to).is_err() {
        f.delete(&from);
    }
}

/// The words of every request waiting for `id`.
fn waiting(f: &Folder, id: &str) -> Vec<String> {
    let prefix = format!("{id}.ask-");
    f.names().into_iter().filter_map(|n| n.strip_prefix(&prefix).filter(|w| word_ok(w)).map(str::to_string)).collect()
}

/// The run's side, as it ends (before its process exits): its final state in `<id>.state`, then
/// every request still waiting answered (`stop` with the state, every other with `ended`). A
/// request that comes after this, before the lock goes, gets the state from `<id>.state`.
pub fn finish(cfg: &Config, id: &str, state: RunState) {
    if !is_id(id) {
        return;
    }
    let f = Folder::look(&cfg.dir);
    let _ = f.put_once(&format!("{id}.state"), state.word().as_bytes());
    for w in waiting(&f, id) {
        if pending_in(&f, id, &w) {
            answer_in(&f, id, &w, if w == "stop" { state.word() } else { "ended" });
        }
    }
}

/// The state a run ended in, by its `<id>.state` (a regular file holding a state word).
pub fn final_state(cfg: &Config, id: &str) -> Option<RunState> {
    final_state_in(&Folder::look(&cfg.dir), cfg, id)
}

fn final_state_in(f: &Folder, cfg: &Config, id: &str) -> Option<RunState> {
    if !is_id(id) {
        return None;
    }
    f.text(&format!("{id}.state")).and_then(|s| cfg.state(&s))
}

/// What came of a request (`ask`).
#[derive(Clone, Debug, PartialEq)]
pub enum Asked {
    /// The run's answer.
    Answer(String),
    /// The run has ended (before the request, or after it without answering it): the state it
    /// ended in. One shape for every timing around a run's end.
    Ended(RunState),
    /// No answer within the wait: the request stays for when the run looks again. Its state as
    /// the run file says (wherever its copy recorded it; None when it cannot be read), and how
    /// long that file has been quiet.
    NoAnswer { state: Option<RunState>, quiet_ms: Option<u64> },
}

/// A request to the run of `id`, worked from the id alone, and its answer (waits up to
/// `ANSWER_WAIT_MS`). A run whose copy holds its lock is never taken for ended (a resumed run's
/// file may still say paused). A run that is not alive: `Ended` with its final state (its
/// `<id>.state`, or the file of a run no copy took), else `refused` `gone` (it was taken by a copy
/// that ended without finishing) or `not_found`. The run file is read only for its state, and a
/// file that cannot be read (too big, damaged) does not stop the request. An exclusive asker
/// reads only the answer that names its own nonce, and removes it.
pub fn ask<H: Host>(cfg: &Config, host: &H, id: &str, word: &str, body: &str, exclusive: bool) -> Result<Asked, H::Err> {
    let Some(name) = request_name(id, word) else { return Err(host.refuse(bad_name())) };
    let pins = cfg.ready().map_err(|r| host.refuse(r))?;
    let lock = format!("{id}.lock");
    let file = place_of(cfg, host, &pins, id).ok();
    let rf = || file.as_ref().and_then(|f| read_run(cfg, host, f).ok());
    // Not alive, or finished (its final state written, its process about to exit): over.
    if !pins.is_held(&lock) || final_state_in(&pins, cfg, id).is_some() {
        return over(cfg, host, &pins, id, rf());
    }
    let mine = request_in(cfg, host, &pins, id, word, body, exclusive)?;
    let read_answer = || {
        answers_in(&pins, id, word).into_iter().find(|(_, n, _, _)| !exclusive || mine.as_ref() == Some(n)).map(|(p, _, a, _)| {
            if mine.is_some() && exclusive {
                pins.delete(&p);
            }
            a
        })
    };
    let mut waited = 0;
    loop {
        if let Some(a) = read_answer() {
            return Ok(Asked::Answer(a));
        }
        if !pins.is_held(&lock) || final_state_in(&pins, cfg, id).is_some() {
            if let Some(a) = read_answer() {
                return Ok(Asked::Answer(a));
            }
            if exclusive {
                pins.delete(&name);
            }
            return over(cfg, host, &pins, id, rf());
        }
        if waited >= ANSWER_WAIT_MS {
            let now = rf();
            return Ok(Asked::NoAnswer { state: now.as_ref().map(|r| r.state), quiet_ms: now.as_ref().and_then(RunFile::quiet_ms) });
        }
        host.pause(POLL_MS);
        waited += POLL_MS;
    }
}

/// A run that is not alive: ended (its `<id>.state`; or, for a run no copy ever announced, its
/// run file's state), gone (a copy took it and ended without finishing: a resumed run's file may
/// still say an old ended state), or no such run.
fn over<H: Host>(cfg: &Config, host: &H, f: &Folder, id: &str, rf: Option<RunFile>) -> Result<Asked, H::Err> {
    let untaken = taken_in(f, id).is_none();
    if let Some(s) = final_state_in(f, cfg, id).or_else(|| rf.as_ref().filter(|r| untaken && !r.going).map(|r| r.state)) {
        return Ok(Asked::Ended(s));
    }
    if rf.is_some() || f.exists(&format!("{id}.json")) || !untaken {
        return Err(host.refuse(gone()));
    }
    Err(host.refuse(Refusal::new("not_found", "There is no run of that id.")))
}

fn gone() -> Refusal {
    Refusal::new("refused", "That run's process has ended without finishing its run file.").state("gone")
}

/// `stop <id>`: the stop request, and the state the run ended in, in one shape (`Answer` with the
/// state word): its answer, or its final state when it had already ended or ended without taking
/// the request. Two stops at once both get it.
pub fn stop<H: Host>(cfg: &Config, host: &H, id: &str) -> Result<Asked, H::Err> {
    Ok(match ask(cfg, host, id, "stop", "", false)? {
        Asked::Ended(s) => Asked::Answer(s.word().to_string()),
        a => a,
    })
}

// ---------- a dead copy's run, a hung copy ----------

/// What an app's `settle` rewrite makes of a dead copy's run: its new state and the whole
/// document, or None to leave it as it is.
pub type Settled = Option<(RunState, Vec<u8>)>;

/// What `settle` did.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Settle {
    /// The run file rewritten now, in this state (also its `<id>.state`).
    Rewritten(RunState),
    /// The run had ended already: its final state, or the ended state its file says.
    Ended(RunState),
    /// Left as it is: the app's rewrite said None.
    Left,
}

/// A run whose copy is gone, settled (F22): the module takes the run's lock itself (proof that no
/// copy holds it: `refused` `running` otherwise; a lock name that is not ours: `io`
/// `lock_broken`). A run with a final state (`<id>.state`: it finished, maybe without its last
/// save) is left as it is and that state answered. Else its run file, at the one place the module
/// knows for it (`place_of`; never a caller's path), read through the app's reader (it must name
/// this id), and when it says a going state handed to `rewrite`, which makes the settled document
/// (an app's `interrupted`, `failed`: an ended state of this app, else `internal`
/// `bad_settle`): the app's output rule passed, it is saved whole and its state becomes
/// `<id>.state` (`Settle::Rewritten`). `Settle::Ended`: it had ended (its `<id>.state`, or the
/// ended state its file says); `Settle::Left`: `rewrite` said None. Elevated, the file's folder is
/// held open from before the read to after the write (and its key checked again once held).
pub fn settle<H: Host>(cfg: &Config, host: &H, id: &str, rewrite: &dyn Fn(&RunFile) -> Settled) -> Result<Settle, H::Err> {
    if !is_id(id) {
        return Err(host.refuse(bad_name()));
    }
    let pins = cfg.ready_made().map_err(|r| host.refuse(r))?;
    let lock = hold_id_in(&pins, id).map_err(|e| {
        host.refuse(match (e.raw_os_error(), e.kind()) {
            (Some(SHARING_VIOLATION), _) => Refusal::new("refused", "That run is still going on.").state("running"),
            (_, std::io::ErrorKind::InvalidData) => Refusal::new("io", "The run's lock file is not one of ours.").state("lock_broken").path(&named(cfg, id, "lock")),
            _ => Refusal::new("io", "The run's lock could not be taken.").detail(e.to_string()),
        })
    })?;
    if let Some(s) = final_state_in(&pins, cfg, id) {
        return Ok(Settle::Ended(s));
    }
    let file = place_of(cfg, host, &pins, id)?;
    let _folder = match file.parent().filter(|_| cfg.elevated && in_runs(&cfg.dir, &file).is_none()) {
        Some(dir) => match pin(dir, true) {
            Ok(f) => {
                place_of(cfg, host, &pins, id)?;
                Some(f)
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(host.refuse(Refusal::new("io", "The run file's folder could not be held.").path(dir).detail(e.to_string()))),
        },
        None => None,
    };
    let rf = read_run(cfg, host, &file)?;
    if rf.id.as_deref() != Some(id) {
        return Err(host.refuse(Refusal::new("refused", "That is not a run file of this app.").path(&file).state("not_run_file")));
    }
    if !rf.going {
        return Ok(Settle::Ended(rf.state));
    }
    let Some((state, bytes)) = rewrite(&rf) else { return Ok(Settle::Left) };
    if cfg.is_going(state) || cfg.state(state.word()) != Some(state) {
        return Err(host.refuse(Refusal::new("internal", "The app settled a run in a state that is not an ended one of its own.").state("bad_settle").detail(state.word())));
    }
    host.check_output(&file)?;
    // The runs folder's own run file through its handle; a `--out` file by its path.
    let written = match in_runs(&cfg.dir, &file) {
        Some(name) => pins.put(name, &bytes),
        None => write_whole(&file, &bytes),
    };
    written.map_err(|e| host.refuse(Refusal::new("io", "The run file could not be written.").path(&file).detail(e.to_string())))?;
    let _ = pins.put_once(&format!("{id}.state"), state.word().as_bytes());
    drop(lock);
    Ok(Settle::Rewritten(state))
}

/// A copy that hangs, ended from outside: the process `<id>.taken` names, only if it still runs
/// with that start (a reused pid is another process) AND its image is this very exe (one file by
/// volume serial and file id, however its path is spelled; never another program), and never
/// this process itself. The check is made on a query handle, which holds the process (its pid
/// can name no other while it is open); the handle that ends it is proved the same process
/// (`CompareObjectHandles`). Waits up to 5 s for it to end; its slot and lock go with it (then
/// `settle`). `not_found` (`gone`): no copy took it, or it has ended; `refused` (`not_ours`): the
/// pid now names another process; `refused` (`other_build`): it is that process, but its exe is
/// not this very file (an update put a new exe in place while the old copy ran: the strict check
/// stays, end it by its pid or let it end); `refused` (`needs_admin`): Windows refuses this
/// process the copy (an elevated companion's run). A copy that ends while it is checked is Ok.
pub fn end_copy<H: Host>(cfg: &Config, host: &H, id: &str) -> Result<(), H::Err> {
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use windows_sys::Win32::Foundation::{CompareObjectHandles, HANDLE, WAIT_OBJECT_0};
    use windows_sys::Win32::System::Threading::{OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE, PROCESS_TERMINATE, TerminateProcess, WaitForSingleObject};
    if !is_id(id) {
        return Err(host.refuse(bad_name()));
    }
    let pins = cfg.ready().map_err(|r| host.refuse(r))?;
    let not_found = || host.refuse(Refusal::new("not_found", "No copy of that run is going on.").state("gone"));
    let needs_admin = || host.refuse(Refusal::new("refused", "That run's process can only be ended by an elevated companion.").state("needs_admin"));
    let not_ended = || host.refuse(Refusal::new("io", "The run's process could not be ended.").state("not_ended"));
    let Some((pid, Some(started))) = taken_in(&pins, id) else { return Err(not_found()) };
    if pid == std::process::id() || !pins.is_held(&format!("{id}.lock")) {
        return Err(not_found());
    }
    let open = |access: u32| {
        // SAFETY: a handle opened here and owned by the value returned (closed once, when it goes).
        let h = unsafe { OpenProcess(access, 0, pid) };
        if h.is_null() { Err(std::io::Error::last_os_error()) } else { Ok(unsafe { OwnedHandle::from_raw_handle(h as _) }) }
    };
    let denied = |e: &std::io::Error| e.raw_os_error() == Some(ACCESS_DENIED);
    let q = match open(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE) {
        Ok(q) => q,
        Err(e) if denied(&e) => return Err(needs_admin()),
        Err(_) => return Err(not_found()),
    };
    let qh = q.as_raw_handle() as HANDLE;
    // SAFETY: the query handle, open (SYNCHRONIZE); 0 ms: only a look.
    let gone_now = || unsafe { WaitForSingleObject(qh, 0) } == WAIT_OBJECT_0;
    if start_of(qh) != Some(started) {
        return if gone_now() { Ok(()) } else { Err(host.refuse(Refusal::new("refused", "That run's process is no longer this program.").state("not_ours"))) };
    }
    let (image, me) = (image_of(qh), std::env::current_exe().ok());
    if !image.as_ref().zip(me.as_ref()).is_some_and(|(a, b)| same_image(a, b)) {
        if gone_now() {
            return Ok(());
        }
        // Another build of this program only when its exe has this exe's name (an update put a new
        // file in place); any other image is another program.
        let named_so = image.as_ref().zip(me.as_ref()).is_some_and(|(a, b)| a.file_name().zip(b.file_name()).is_some_and(|(x, y)| x.to_string_lossy().eq_ignore_ascii_case(&y.to_string_lossy())));
        return Err(host.refuse(if named_so {
            Refusal::new("refused", "That run's process runs another build of this program.").state("other_build")
        } else {
            Refusal::new("refused", "That run's process is no longer this program.").state("not_ours")
        }));
    }
    let t = match open(PROCESS_TERMINATE | PROCESS_SYNCHRONIZE) {
        Ok(t) => t,
        Err(_) if gone_now() => return Ok(()),
        Err(e) if denied(&e) => return Err(needs_admin()),
        Err(_) => return Err(not_ended()),
    };
    let th = t.as_raw_handle() as HANDLE;
    // SAFETY: two open handles.
    if unsafe { CompareObjectHandles(qh, th) } == 0 {
        return Err(host.refuse(Refusal::new("refused", "That run's process is no longer this program.").state("not_ours")));
    }
    // SAFETY: the handle opened with PROCESS_TERMINATE, owned by `t`.
    if unsafe { TerminateProcess(th, 1) } == 0 {
        let e = std::io::Error::last_os_error();
        return if gone_now() { Ok(()) } else if denied(&e) { Err(needs_admin()) } else { Err(not_ended()) };
    }
    // SAFETY: the query handle, open (SYNCHRONIZE).
    if unsafe { WaitForSingleObject(qh, 5000) } == WAIT_OBJECT_0 { Ok(()) } else { Err(not_ended()) }
}

/// A process's image (its exe's full path), from its handle.
fn image_of(h: windows_sys::Win32::Foundation::HANDLE) -> Option<PathBuf> {
    use std::os::windows::ffi::OsStringExt;
    use windows_sys::Win32::System::Threading::QueryFullProcessImageNameW;
    let mut buf = vec![0u16; 32 * 1024];
    let mut n = buf.len() as u32;
    // SAFETY: a process handle; a buffer and its length in units (updated to the length written).
    (unsafe { QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &mut n) } != 0).then(|| PathBuf::from(OsString::from_wide(&buf[..n as usize])))
}

/// Two exe paths name one file: the same volume serial and file id (`identity_key`), however
/// each path is spelled (case, short names, a verbatim prefix).
fn same_image(a: &Path, b: &Path) -> bool {
    identity_key(a).ok().is_some_and(|k| identity_key(b).ok() == Some(k))
}

// ---------- saves ----------

/// Every save of a run file holds this, a panic's `failed` mark too.
static SAVES: Mutex<()> = Mutex::new(());
/// Set by a panic's mark: no save follows it.
static FROZEN: AtomicBool = AtomicBool::new(false);
/// The run this process owns (set once its copy has taken it over).
static LIVE: Mutex<Option<LiveRun>> = Mutex::new(None);

/// The run this process owns: its file, runs folder and id, its place's key as announced (each
/// save checks it before the file is moved in), and whether a save found the place gone (none
/// follows).
#[derive(Clone)]
struct LiveRun {
    file: PathBuf,
    dir: PathBuf,
    id: String,
    key: Option<Vec<u8>>,
    lost: bool,
}

/// A save refused: the run file's folder is no longer the one the run was announced in (a
/// junction swapped in under it). The error's words start with its state word.
#[derive(Debug)]
struct PlaceMoved;

impl std::fmt::Display for PlaceMoved {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str("place_moved: the run file's folder is no longer the one the run was announced in, so nothing more is saved there")
    }
}

impl std::error::Error for PlaceMoved {}

/// An elevated copy could not hold its run file's folder (`Taken::announce`).
#[derive(Debug)]
struct Unpinned(std::io::Error);

impl std::fmt::Display for Unpinned {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "place_unpinned: {}", self.0)
    }
}

impl std::error::Error for Unpinned {}

fn moved(e: &std::io::Error) -> bool {
    e.get_ref().is_some_and(|x| x.is::<PlaceMoved>())
}

fn saves() -> std::sync::MutexGuard<'static, ()> {
    SAVES.lock().unwrap_or_else(|e| e.into_inner())
}

fn live_run() -> Option<LiveRun> {
    LIVE.lock().map(|g| g.clone()).unwrap_or_else(|e| e.into_inner().clone())
}

/// The run file this process owns from now on (a panic marks it failed): its place's key taken
/// now (right after the announcement, its folder pinned when elevated), for every save to check.
pub fn set_live(cfg: &Config, id: &str, file: &Path) {
    let key = place_key(file).ok();
    *LIVE.lock().unwrap_or_else(|e| e.into_inner()) = Some(LiveRun { file: file.to_path_buf(), dir: cfg.dir.clone(), id: id.to_string(), key, lost: false });
}

/// The run file this process owns.
pub fn live() -> Option<PathBuf> {
    live_run().map(|l| l.file)
}

thread_local! {
    /// This thread is writing the live run file (`save_live`): once a panic has frozen the saves,
    /// such a write never renames anything into place (`frozen_out`) ...
    static LIVE_SAVE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// ... unless it is the panic's own mark.
    static MARKING: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// A live save refused because a panic marked the run failed meanwhile.
#[derive(Debug)]
struct Frozen;

impl std::fmt::Display for Frozen {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str("frozen: a panic marked the run failed, so this save does not land")
    }
}

impl std::error::Error for Frozen {}

/// Checked before every rename that puts a file in place: a save of the live run file that was
/// already past the freeze when a panic came (a slow flush outlasting the mark's wait) never
/// lands its going document over the failed mark.
fn frozen_out() -> std::io::Result<()> {
    if FROZEN.load(Ordering::SeqCst) && LIVE_SAVE.with(|c| c.get()) && !MARKING.with(|c| c.get()) {
        return Err(std::io::Error::other(Frozen));
    }
    Ok(())
}

/// Sets a thread-local flag for as long as it lives.
struct Flag(&'static std::thread::LocalKey<std::cell::Cell<bool>>);

impl Flag {
    fn set(key: &'static std::thread::LocalKey<std::cell::Cell<bool>>) -> Flag {
        key.with(|c| c.set(true));
        Flag(key)
    }
}

impl Drop for Flag {
    fn drop(&mut self) {
        self.0.with(|c| c.set(false));
    }
}

/// A save of the live file: through the runs folder, its place's key checked before the move;
/// a place found gone is said once and nothing more is saved there.
fn save_live(l: &LiveRun, bytes: &[u8]) -> std::io::Result<()> {
    if l.lost {
        return Err(std::io::Error::other(PlaceMoved));
    }
    let _live = Flag::set(&LIVE_SAVE);
    let r = write_via(&l.file, bytes, Some((&l.dir, &l.id)), l.key.as_deref());
    if r.as_ref().is_err_and(moved)
        && let Some(g) = LIVE.lock().unwrap_or_else(|e| e.into_inner()).as_mut().filter(|g| g.file == l.file)
    {
        g.lost = true;
    }
    r
}

/// A run file rewritten whole, unless a panic has marked it failed. The process's own run file
/// is written through a temporary file in its runs folder (`temp_for`).
pub fn save(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let _g = saves();
    if FROZEN.load(Ordering::SeqCst) {
        return Ok(());
    }
    match live_run().filter(|l| l.file == path) {
        Some(l) => save_live(&l, bytes),
        None => write_whole(path, bytes),
    }
}

/// How long a panic's mark waits for a save already under way (`panic_mark`).
const MARK_WAIT_MS: u64 = 1_000;
/// How long, once a panic froze the saves, a refused replace is tried again (`rename_open_with`).
const FROZEN_BUDGET_MS: u64 = 250;

/// From a panic hook: the run's saves frozen (none follows, and one already under way never
/// renames its file into place after this: `frozen_out`), then, unless the run had ended already
/// (its `<id>.state` holds a state word: a panic after `finish`, in a Drop or at shutdown, leaves
/// a done run done), the live run file (if any) gets `doc` (the app's failed document) and `<id>.state` says
/// failed, each written once with a quarter second of retries. Bounded: at most a second waiting
/// for a save under way (a save that panicked holds the lock for good), then the two writes, about
/// a second and a half in all plus the disk's own time to flush two small files.
pub fn panic_mark(doc: &[u8]) {
    let mut g = None;
    for _ in 0..MARK_WAIT_MS / 50 {
        if let Ok(held) = SAVES.try_lock() {
            g = Some(held);
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    FROZEN.store(true, Ordering::SeqCst);
    if let Some(l) = live_run() {
        let f = Folder::look(&l.dir);
        let state = format!("{}.state", l.id);
        // Ended already when its `<id>.state` holds a state word (a damaged one is no end).
        if !f.text(&state).is_some_and(|s| word_ok(&s)) {
            let _marking = Flag::set(&MARKING);
            let _ = save_live(&l, doc);
            let _ = f.put(&state, b"failed");
        }
    }
    drop(g);
}

/// A path in its verbatim form (`\\?\C:\...`, `\\?\UNC\...`), NUL-terminated: long paths work.
fn verbatim(p: &Path) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    let abs = std::path::absolute(p).unwrap_or_else(|_| p.to_path_buf());
    let w: Vec<u16> = abs.as_os_str().encode_wide().collect();
    let starts = |s: &str| w.starts_with(&s.encode_utf16().collect::<Vec<u16>>());
    let mut out: Vec<u16> = if starts(r"\\?\") || starts(r"\\.\") {
        w
    } else if starts(r"\\") {
        r"\\?\UNC\".encode_utf16().chain(w[2..].iter().copied()).collect()
    } else {
        r"\\?\".encode_utf16().chain(w).collect()
    };
    out.push(0);
    out
}

/// A path in the kernel's form (`\??\C:\...`, `\??\UNC\...`; no NUL), for a rename by handle.
fn nt_path(p: &Path) -> Vec<u16> {
    let mut v = verbatim(p);
    v.pop();
    // `\\?\` and `\\.\` both stand for the kernel's `\??\`.
    if v.len() >= 4 {
        v[1] = b'?' as u16;
        v[2] = b'?' as u16;
    }
    v
}

/// `from` moved to `to`: replacing a file there only with `replace`, else refused
/// (ERROR_ALREADY_EXISTS) when the name is taken. A link at `to` is replaced, never followed.
pub fn move_file(from: &Path, to: &Path, replace: bool) -> std::io::Result<()> {
    use windows_sys::Win32::Storage::FileSystem::{MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, MoveFileExW};
    let (f, t) = (verbatim(from), verbatim(to));
    let flags = MOVEFILE_WRITE_THROUGH | if replace { MOVEFILE_REPLACE_EXISTING } else { 0 };
    // SAFETY: two NUL-terminated paths.
    if unsafe { MoveFileExW(f.as_ptr(), t.as_ptr(), flags) } != 0 { Ok(()) } else { Err(std::io::Error::last_os_error()) }
}

/// An open file (opened with DELETE access) renamed by its handle (`NtSetInformationFile`,
/// FILE_RENAME_INFORMATION) to `name`: a plain name in the held folder `root`, or, with no root,
/// a whole path in the kernel's form (`nt_path`). With `replace`, POSIX semantics where the file
/// system has them (a reader holding the old file open, sharing deletion as every reader here
/// does, does not make the rename fail), else a plain replace; a link at the name loses its name
/// and is never followed. Without it a name already there is `AlreadyExists` (ERROR 183).
fn rename_open(f: &std::fs::File, root: Option<&cli_guard::Held>, name: &[u16], replace: bool) -> std::io::Result<()> {
    rename_open_with(f, root, name, replace, 0)
}

/// FILE_RENAME_IGNORE_READONLY_ATTRIBUTE: a read-only file at the name is replaced (as a name: its
/// attributes, and any other name it has, are left as they are). For the machinery's own files.
const RENAME_IGNORE_READONLY: u32 = 0x40;

/// How long, in pauses, a replace refused for a moment (access denied, a sharing violation on a
/// plain file) is tried again before the save is an error. Two seconds: a scanner's look at a
/// file just written takes far longer while other builds load the machine (100 ms in all failed
/// there once), and a run saves only every few seconds, so waiting this long costs it nothing.
const REPLACE_BUDGET_MS: u64 = 2_000;

/// `rename_open` with `extra` flags for the POSIX attempt.
fn rename_open_with(f: &std::fs::File, root: Option<&cli_guard::Held>, name: &[u16], replace: bool, extra: u32) -> std::io::Result<()> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Wdk::Storage::FileSystem::{FILE_RENAME_INFORMATION, FILE_RENAME_POSIX_SEMANTICS, FILE_RENAME_REPLACE_IF_EXISTS, FileRenameInformation, FileRenameInformationEx, NtSetInformationFile};
    use windows_sys::Win32::Foundation::{HANDLE, RtlNtStatusToDosError};
    use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;
    let header = std::mem::offset_of!(FILE_RENAME_INFORMATION, FileName);
    let size = header + (name.len() + 1) * 2;
    let held = root;
    let root: HANDLE = root.map_or(std::ptr::null_mut(), |h| h.as_raw_handle() as HANDLE);
    let attempt = |class: i32, flags: u32| -> std::io::Result<()> {
        let mut buf = vec![0u64; size.div_ceil(8)];
        let info = buf.as_mut_ptr() as *mut FILE_RENAME_INFORMATION;
        // SAFETY: an 8-byte aligned buffer large enough for the header and the name with its NUL.
        unsafe {
            (*info).Anonymous.Flags = flags;
            (*info).RootDirectory = root;
            (*info).FileNameLength = (name.len() * 2) as u32;
            std::ptr::copy_nonoverlapping(name.as_ptr(), std::ptr::addr_of_mut!((*info).FileName) as *mut u16, name.len());
        }
        // SAFETY: a zeroed plain struct the call fills.
        let mut io: IO_STATUS_BLOCK = unsafe { std::mem::zeroed() };
        // SAFETY: the open file (with DELETE access), a status block and the buffer of the size given.
        let status = unsafe { NtSetInformationFile(f.as_raw_handle() as HANDLE, &mut io, info as *const _, size as u32, class) };
        // SAFETY: a plain conversion of a status code.
        if status >= 0 { Ok(()) } else { Err(std::io::Error::from_raw_os_error(unsafe { RtlNtStatusToDosError(status) } as i32)) }
    };
    frozen_out()?;
    if !replace {
        return attempt(FileRenameInformation, 0);
    }
    // A replace can be refused for a moment while something else has the old file open without
    // delete sharing (a scanner looking at a file just written; shown under load: access denied
    // once in thousands of saves; longer on a machine under heavy load): tried again with growing
    // pauses (2, 4, 8 ... 100 ms) for about two seconds in all (`REPLACE_BUDGET_MS`; a quarter
    // second once a panic froze the saves, so the mark stays bounded) before it is an error. Not
    // when the name holds a folder or a link (looked at as itself, never followed): that is
    // refused at once. A live save frozen out meanwhile stops before its next try.
    let budget = if FROZEN.load(Ordering::SeqCst) { FROZEN_BUDGET_MS } else { REPLACE_BUDGET_MS };
    let in_the_way = || match held {
        Some(h) => cli_guard::stat_at(h, OsStr::new(&String::from_utf16_lossy(name))).is_ok_and(|e| e.attributes & ATTR_DIRECTORY != 0 || e.is_link()),
        None => {
            use std::os::windows::ffi::OsStringExt;
            use std::os::windows::fs::MetadataExt;
            // The kernel's `\??\` back to the verbatim `\\?\`.
            let mut v = name.to_vec();
            if v.len() >= 4 {
                v[1] = b'\\' as u16;
            }
            std::fs::symlink_metadata(PathBuf::from(OsString::from_wide(&v))).is_ok_and(|m| m.is_dir() || m.file_type().is_symlink() || m.file_attributes() & ATTR_REPARSE != 0)
        }
    };
    // The plain replace over a read-only file or a folder: NTFS answers access denied, FAT32 (no
    // POSIX rename there: the extended class answers 87) a name collision, both measured; read as
    // NTFS's answer (a replace that was asked for is never "the name is taken").
    let plain = || attempt(FileRenameInformation, 1).map_err(|e| if matches!(e.raw_os_error(), Some(80 | 183)) { std::io::Error::from_raw_os_error(ACCESS_DENIED) } else { e });
    let (mut pause, mut slept) = (2u64, 0u64);
    // Where the file system has no extended class (FAT, exFAT: no POSIX rename, so no
    // FILE_RENAME_IGNORE_READONLY_ATTRIBUTE either), a read-only file of the machinery's own at the
    // name, with one name, has its mark cleared by its handle once (`clear_read_only`), as the
    // flag would have let NTFS replace it.
    // A name that is no valid UTF-16 text (a lone surrogate) is never cleared: a lossy spelling
    // (U+FFFD) could name a sibling. The mark is put back when the replace still fails.
    let mut tried = false;
    let mut cleared: Option<(String, u32)> = None;
    let r = loop {
        let mut classic = false;
        let posix = || {
            attempt(FileRenameInformationEx, FILE_RENAME_REPLACE_IF_EXISTS | FILE_RENAME_POSIX_SEMANTICS | extra)
        };
        let r = posix().or_else(|e| match e.raw_os_error() {
            Some(NOT_SAME_DEVICE) => Err(e),
            c => {
                classic = matches!(c, Some(1 | 50 | 87 | 124));
                plain()
            }
        });
        if let (Err(e), Some(h)) = (&r, held)
            && e.raw_os_error() == Some(ACCESS_DENIED)
            && classic
            && extra & RENAME_IGNORE_READONLY != 0
            && !tried
        {
            tried = true;
            if let Ok(n) = String::from_utf16(name)
                && let Some(a) = clear_read_only(h, &n)
            {
                cleared = Some((n, a));
                continue;
            }
        }
        match r {
            Err(e) if matches!(e.raw_os_error(), Some(ACCESS_DENIED | SHARING_VIOLATION)) && slept < budget && !in_the_way() => {
                std::thread::sleep(Duration::from_millis(pause));
                slept += pause;
                pause = (pause * 2).min(100);
                if let Err(e) = frozen_out() {
                    break Err(e);
                }
            }
            r => break r,
        }
    };
    if r.is_err()
        && let (Some((n, a)), Some(h)) = (&cleared, held)
    {
        put_read_only_back(h, n, *a);
    }
    r
}

/// Whether an error says the name was taken (ERROR_FILE_EXISTS, ERROR_ALREADY_EXISTS).
pub fn taken(e: &std::io::Error) -> bool {
    matches!(e.raw_os_error(), Some(80 | 183))
}

/// A new file next to `stem`'s name: `<stem>.<pid>.tmp` (or `-<n>`), made new, never someone's;
/// opened for writing and for its own renaming (`rename_open`) or deletion.
fn new_temp(stem: &Path) -> std::io::Result<(PathBuf, std::fs::File)> {
    use std::os::windows::fs::OpenOptionsExt;
    let pid = std::process::id();
    let mut n = 0;
    loop {
        let tmp = stem.with_extension(if n == 0 { format!("{pid}.tmp") } else { format!("{pid}-{n}.tmp") });
        match std::fs::OpenOptions::new().write(true).create_new(true).access_mode(GENERIC_WRITE | DELETE | READ_ATTRIBUTES).open(&tmp) {
            Ok(f) => return Ok((tmp, f)),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists && n < 20 => n += 1,
            Err(e) => return Err(e),
        }
    }
}

/// A new file in the runs folder for run `id`: `<id>.<pid>.tmp` (or `-<n>`), made new through its
/// handle (`Folder::create_new`); its path as the config spells the folder, and its handle.
fn temp_in(f: &Folder, dir: &Path, id: &str) -> std::io::Result<(PathBuf, std::fs::File)> {
    let pid = std::process::id();
    let mut n = 0;
    loop {
        let name = if n == 0 { format!("{id}.{pid}.tmp") } else { format!("{id}.{pid}-{n}.tmp") };
        match f.create_new(&name) {
            Ok(file) => return Ok((dir.join(name), file)),
            Err(e) if exists(&e) && n < 20 => n += 1,
            Err(e) => return Err(e),
        }
    }
}

/// A new file beside `path` (`<stem>.<pid>.tmp`): its path and handle.
pub fn temp_beside(path: &Path) -> std::io::Result<(PathBuf, std::fs::File)> {
    new_temp(path)
}

/// The volume a path lies on (its serial number), as the file system says once it is opened.
fn volume(p: &Path) -> Option<u32> {
    use std::os::windows::{fs::OpenOptionsExt, io::AsRawHandle};
    use windows_sys::Win32::Storage::FileSystem::{BY_HANDLE_FILE_INFORMATION, GetFileInformationByHandle};
    let f = std::fs::OpenOptions::new().access_mode(READ_ATTRIBUTES).custom_flags(BACKUP_SEMANTICS).open(p).ok()?;
    // SAFETY: a zeroed plain struct the call fills; an open handle.
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    (unsafe { GetFileInformationByHandle(f.as_raw_handle() as windows_sys::Win32::Foundation::HANDLE, &mut info) } != 0).then_some(info.dwVolumeSerialNumber)
}

/// Whether the held runs folder seems to be on `dest`'s volume (by serial: a cloned disk can share
/// one, so a move that then fails with ERROR_NOT_SAME_DEVICE is tried again beside `dest`).
fn same_volume(f: &Folder, dest: &Path) -> bool {
    f.volume().is_some_and(|v| dest.parent().and_then(volume) == Some(v))
}

/// A temporary file for what run `id` will put at `dest`: in the runs folder (`<id>.<pid>.tmp`,
/// made through its handle), where a killed process's leftover is the prune's, when that folder
/// seems to be on `dest`'s volume (by serial: a cloned disk can share one, so a move that then
/// fails with ERROR_NOT_SAME_DEVICE is tried again beside `dest`: `write_via`); beside `dest`
/// otherwise, and when the runs folder cannot be held as itself.
pub fn temp_for(cfg: &Config, id: &str, dest: &Path) -> std::io::Result<(PathBuf, std::fs::File)> {
    if is_id(id)
        && let Ok(f) = Folder::open(&cfg.dir, true)
        && same_volume(&f, dest)
    {
        return temp_in(&f, &cfg.dir, id);
    }
    new_temp(dest)
}

/// `bytes` written to a new file (its open handle, with DELETE access), on the disk, then renamed
/// by that handle over `path` (with `key`, only while `path`'s place still has that key:
/// `PlaceMoved` otherwise); on any error the temporary file is deleted by its handle.
fn write_and_move(mut f: std::fs::File, path: &Path, bytes: &[u8], key: Option<&[u8]>) -> std::io::Result<()> {
    let r = f.write_all(bytes).and_then(|_| f.sync_all());
    let r = r.and_then(|_| match key {
        Some(k) if place_key(path).ok().as_deref() != Some(k) => Err(std::io::Error::other(PlaceMoved)),
        _ => Ok(()),
    });
    let r = r.and_then(|_| rename_open(&f, None, &nt_path(path), true));
    if r.is_err() {
        let _ = dispose(&f);
    }
    r
}

/// `bytes` at `path`, whole or not at all. With `via` (the runs folder and the run's id): the runs
/// folder's own run file is written through the folder's handle (its place's key checked first);
/// a file elsewhere through a temporary file made in the runs folder by its handle when it seems
/// to be on the same volume, else beside; then on the disk and renamed over (with `key`, only
/// while `path`'s place still has it); a move refused as another volume is done again from beside
/// `path`. A runs folder that cannot be held as itself writes nothing.
fn write_via(path: &Path, bytes: &[u8], via: Option<(&Path, &str)>, key: Option<&[u8]>) -> std::io::Result<()> {
    if let Some((dir, id)) = via {
        let f = Folder::open(dir, true).map_err(walk_io)?;
        if let Some(name) = in_runs(dir, path) {
            if let Some(k) = key
                && place_key(path).ok().as_deref() != Some(k)
            {
                return Err(std::io::Error::other(PlaceMoved));
            }
            return f.put(name, bytes);
        }
        if is_id(id) && same_volume(&f, path) {
            let (_, file) = temp_in(&f, dir, id)?;
            match write_and_move(file, path, bytes, key) {
                Err(e) if e.raw_os_error() == Some(NOT_SAME_DEVICE) => {}
                r => return r,
            }
        }
    }
    let (_, file) = new_temp(path)?;
    write_and_move(file, path, bytes, key)
}

/// `bytes` at `path`, whole or not at all: written beside it, on the disk, then renamed over it by
/// the temporary file's handle. By path: for a file the CALLER chose (its folder judged by the
/// caller). The app's own files in the runs folder go through `runs_folder` instead.
pub fn write_whole(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    write_via(path, bytes, None, None)
}

// ---------- start, resume, and the copy's take-over ----------

/// What `start` needs from the app beside the config.
pub struct Detach<'a> {
    /// `start --out`: the run file's place instead of the runs folder (absolute, else refused),
    /// and whether it may replace a file there (`--overwrite`). The app has checked it already.
    /// A live run's place (its copy holds the place lock, or the file there names a run whose
    /// copy holds its lock, whatever state it says) is refused `live_run`.
    pub place: Option<(&'a Path, bool)>,
    /// The local time now as `YYYYMMDD-HHMMSS` (the id's start).
    pub stamp: String,
    /// The run file's first document (state waiting, no pid), for this id and file.
    pub first: &'a dyn Fn(&str, &Path) -> Vec<u8>,
    /// The copy's own arguments after `<child> <id> <file>`: the command word, then the app's.
    pub args: &'a dyn Fn(&str, &Path) -> Vec<OsString>,
}

/// A run started: its id, its run file and its copy's pid and start.
#[derive(Clone, Debug, PartialEq)]
pub struct Started {
    pub id: String,
    pub file: PathBuf,
    pub pid: u32,
    pub pid_started: Option<i64>,
}

/// The copy started for run `id`, until it has announced itself (`<id>.taken` naming this child:
/// then Ok), or refused (`<id>.refused` written by this child: that refusal with its state and
/// value, `busy` with the live ids at the cap), or ended without either (`io` `ended_at_start`,
/// or `busy` when no slot is free), or `TAKEOVER_WAIT_MS` pass (`io` `not_begun`). Its handle is
/// held while this asks, so its pid names it alone. Every look goes through the runs folder's
/// handle.
fn spawn_and_wait<H: Host>(cfg: &Config, host: &H, id: &str, args: &[OsString]) -> Result<Process, H::Err> {
    let f = Folder::look(&cfg.dir);
    let (refused, lock) = (format!("{id}.refused"), format!("{id}.lock"));
    f.delete(&refused);
    let p = host.spawn(args, &cfg.dir).map_err(|e| host.refuse(Refusal::new("io", "The background run could not be started.").detail(e)))?;
    let announced = || taken_in(&f, id).is_some_and(|(pid, st)| pid == p.pid && (p.started.is_none() || st.is_none() || st == p.started)) && f.is_held(&lock);
    let refusal = || {
        refused_by(&f, id, p.pid).map(|(code, state, value)| {
            f.delete(&refused);
            if code == "busy" {
                return busy(live_ids_in(&f));
            }
            let mut r = Refusal::new(code, "The background run did not begin.");
            if let Some(s) = state {
                r = r.state(s);
            }
            if let Some(v) = value {
                r = r.value(v);
            }
            r
        })
    };
    let mut waited = 0;
    loop {
        if announced() {
            return Ok(p);
        }
        if let Some(r) = refusal() {
            return Err(host.refuse(r));
        }
        if !p.running().unwrap_or_else(|| host.alive(p.pid, p.started)) {
            if announced() {
                return Ok(p);
            }
            if let Some(r) = refusal() {
                return Err(host.refuse(r));
            }
            return Err(host.refuse(if free_slot_in(&f, cfg) { Refusal::new("io", "The background run ended before it began.").state("ended_at_start") } else { busy(live_ids_in(&f)) }));
        }
        if waited >= TAKEOVER_WAIT_MS {
            return Err(host.refuse(Refusal::new("io", "The background run did not begin in time.").state("not_begun")));
        }
        host.pause(50);
        waited += 50;
    }
}

/// A plain name's UTF-16 units.
fn wide(s: &str) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    OsStr::new(s).encode_wide().collect()
}

/// `start`'s reservation and its temporary run file let go: both deleted by their own handles.
fn let_go(booked: &std::fs::File, tmp: Option<&std::fs::File>) {
    if let Some(t) = tmp {
        let _ = dispose(t);
    }
    let _ = dispose(booked);
}

/// `start <command> [args]`, once the app has checked the arguments: `busy` at the cap (with the
/// live run ids); `refused` `live_run` when the place is a live run's (its place lock held, or
/// its file naming a live run in any state; two starts onto one place at once: the second copy
/// meets the first's place lock and refuses `live_run`); `refused` `relative_place` for a place
/// that is not absolute; a runs folder that cannot be held as itself as `Config::ready` refuses it.
/// Else the runs folder made, held and pruned, the id reserved (`<id>.tmp`, made new by the
/// folder's handle, with this process's pid and start and then the name of its temporary run
/// file: always in the runs folder), the run file written under that temporary name (in the runs
/// folder when it is on the place's volume, else beside the place), the copy started, and only
/// once it has announced itself is the file renamed into place by its handle (in the runs folder
/// never replacing; at `--out` only with `--overwrite`) and ok answered, after a last look that
/// the copy still holds the run's lock or has already finished. A copy's refusal is answered as
/// its own; whatever was at the place stays as it was. A copy whose `start` was killed removes
/// that temporary file.
pub fn start<H: Host>(cfg: &Config, host: &H, d: Detach) -> Result<Started, H::Err> {
    let look = cfg.ready().map_err(|r| host.refuse(r))?;
    if let Some((p, _)) = d.place {
        if !p.is_absolute() {
            return Err(host.refuse(Refusal::new("refused", "The run file's place must be a full path.").state("relative_place").path(p)));
        }
        // The app's rule first, before anything looks at the place. Then: a copy holds the place,
        // or the file there names a live run (any state) or a run kept to be taken up again (a
        // paused, resumable job: replacing it would lose it).
        host.check_output(p)?;
        let live = place_key(p).is_ok_and(|k| lock_name("place", &k).is_some_and(|n| look.is_held(&n)))
            || (p.exists() && read_run(cfg, host, p).is_ok_and(|rf| rf.id.as_deref().is_some_and(|id| is_id(id) && look.is_held(&format!("{id}.lock"))) || Config::listed(cfg.kept, rf.state)));
        if live {
            return Err(host.refuse(Refusal::new("refused", "The run file's place belongs to a run that is still going on.").state("live_run").path(p)));
        }
    }
    if !free_slot_in(&look, cfg) {
        return Err(host.refuse(busy(live_ids_in(&look))));
    }
    let pins = cfg.ready_made().map_err(|r| host.refuse(r))?;
    drop(look);
    prune_in(&pins, cfg, SystemTime::now());
    let me = format!("{} {}", std::process::id(), own_start().unwrap_or(0));
    let mut got = None;
    for _ in 0..8 {
        let id = new_id(cfg, &d.stamp);
        let reservation = named(cfg, &id, "tmp");
        match pins.create_new(&format!("{id}.tmp")) {
            Ok(mut f) => {
                if let Err(e) = book(&mut f, &me, None) {
                    let_go(&f, None);
                    return Err(host.refuse(Refusal::new("io", "The run file could not be written.").path(&reservation).detail(e.to_string())));
                }
                got = Some((id, reservation, f));
                break;
            }
            Err(e) if exists(&e) => continue,
            Err(e) => return Err(host.refuse(Refusal::new("io", "The run file could not be written.").path(&reservation).detail(e.to_string()))),
        }
    }
    let Some((id, reservation, mut booked)) = got else {
        return Err(host.refuse(Refusal::new("io", "No free run id could be found.")));
    };
    let file = d.place.map_or_else(|| json(cfg, &id), |(p, _)| p.to_path_buf());
    let made = if same_volume(&pins, &file) { temp_in(&pins, &cfg.dir, &id) } else { new_temp(&file) };
    let (tmp, mut f) = match made {
        Ok(t) => t,
        Err(e) => {
            let_go(&booked, None);
            return Err(host.refuse(Refusal::new("io", "The run file could not be written.").path(&file).detail(e.to_string())));
        }
    };
    // The temporary file's real name in the reservation: a copy whose `start` was killed removes it.
    if let Err(e) = book(&mut booked, &me, Some(&tmp)) {
        let_go(&booked, Some(&f));
        return Err(host.refuse(Refusal::new("io", "The run file could not be written.").path(&reservation).detail(e.to_string())));
    }
    if let Err(e) = f.write_all(&(d.first)(&id, &file)).and_then(|_| f.sync_all()) {
        let_go(&booked, Some(&f));
        return Err(host.refuse(Refusal::new("io", "The run file could not be written.").path(&tmp).detail(e.to_string())));
    }
    let mut args: Vec<OsString> = vec![cfg.child.into(), id.as_str().into(), file.as_os_str().to_owned()];
    args.extend((d.args)(&id, &file));
    let p = match spawn_and_wait(cfg, host, &id, &args) {
        Ok(p) => p,
        Err(e) => {
            let_go(&booked, Some(&f));
            return Err(e);
        }
    };
    let replace = d.place.is_some_and(|(_, r)| r);
    // In the runs folder: renamed by both handles, never replacing. At `--out`: by the temporary
    // file's handle to the place's whole path.
    let moved = match d.place {
        None => rename_open(&f, pins.held(), &wide(&format!("{id}.json")), false),
        Some(_) => rename_open(&f, None, &nt_path(&file), replace),
    };
    // Ok: the second temporary file when the first could not be renamed there (else the first).
    let moved = match moved {
        Err(e) if e.raw_os_error() == Some(NOT_SAME_DEVICE) => {
            // The runs folder only seemed to be on the place's volume: written again beside it.
            let _ = dispose(&f);
            match new_temp(&file) {
                Ok((t, mut f2)) => {
                    // The reservation names this temporary file now.
                    let r = book(&mut booked, &me, Some(&t)).and_then(|_| f2.write_all(&(d.first)(&id, &file))).and_then(|_| f2.sync_all());
                    let r = r.and_then(|_| rename_open(&f2, None, &nt_path(&file), replace));
                    if r.is_err() {
                        let _ = dispose(&f2);
                    }
                    r.map(|_| Some(f2))
                }
                Err(e) => Err(e),
            }
        }
        r => r.map(|_| None),
    };
    let second = match moved {
        Ok(second) => second,
        Err(e) => {
            let r = if !replace && taken(&e) {
                Refusal::new("refused", "Something appeared at the run file's place while the run was being started.").state("appeared")
            } else {
                Refusal::new("io", "The run file could not be put in place.").detail(e.to_string())
            };
            let_go(&booked, Some(&f));
            return Err(host.refuse(r.path(&file)));
        }
    };
    // The identity of the file this call put at the place, taken from its own handle: a clean-up
    // below deletes that file only, never whatever else is at the name by then. Its handle is not
    // kept, so the copy opens the file as it always has. An id that cannot tell files apart is
    // not kept: the file is then left at the place.
    let mine = handle_key(second.as_ref().unwrap_or(&f)).ok().filter(|k| usable_key(k));
    drop(second);
    drop(f);
    let_go(&booked, None);
    drop(booked);
    // The copy waits for its file while this process lives; a copy that gave up meanwhile (this
    // process stalled past its wait) has let go of the lock: no ok for it. A copy that already
    // ran and finished in that moment has its final state: ok, its file stays. With `--out`, the
    // file this call made is taken back only while it is still at the place (its identity
    // matches); a file replaced there since stays (with `--overwrite` the old file is gone).
    if !pins.is_held(&format!("{id}.lock")) && final_state_in(&pins, cfg, &id).is_none() {
        match d.place {
            None => pins.delete(&format!("{id}.json")),
            Some(_) => {
                if let Some(k) = &mine {
                    delete_if_same(&file, k);
                }
            }
        }
        return Err(host.refuse(Refusal::new("io", "The background run did not begin in time.").state("not_begun")));
    }
    Ok(Started { id, file, pid: p.pid, pid_started: p.started })
}

/// A resume: a copy started again for run `id`, on the run file at the one place the module knows
/// for it (`place_of`: where its last copy recorded it, else the runs folder's; never a caller's
/// path), when that file is in a state the app calls resumable and the run's copy is gone; ok
/// once the new copy has announced itself (it then holds a slot, the run's lock and its place
/// lock, and has taken the file over with `take_over(.., true)`; the id stays). `busy` at the
/// cap, `refused` when the run is alive (`running`) or not resumable (its state), `moved` when its
/// folder is no longer the one recorded; a copy's own refusal is answered as its own (two resumes
/// of one id: one ok, the other `refused` `running`).
pub fn resume<H: Host>(cfg: &Config, host: &H, id: &str, args: &[OsString]) -> Result<Started, H::Err> {
    let pins = cfg.ready().map_err(|r| host.refuse(r))?;
    if !is_id(id) {
        return Err(host.refuse(bad_name()));
    }
    if pins.is_held(&format!("{id}.lock")) {
        return Err(host.refuse(Refusal::new("refused", "That run is already going on.").state("running")));
    }
    let file = place_of(cfg, host, &pins, id)?;
    let file = file.as_path();
    let rf = read_run(cfg, host, file)?;
    if rf.id.as_deref() != Some(id) || !Config::listed(cfg.resumable, rf.state) {
        return Err(host.refuse(Refusal::new("refused", "That run cannot be resumed.").state(rf.state.word())));
    }
    if !free_slot_in(&pins, cfg) {
        return Err(host.refuse(busy(live_ids_in(&pins))));
    }
    let mut line: Vec<OsString> = vec![cfg.child.into(), id.into(), file.as_os_str().to_owned()];
    line.extend(args.iter().cloned());
    let p = spawn_and_wait(cfg, host, id, &line)?;
    Ok(Started { id: id.to_string(), file: file.to_path_buf(), pid: p.pid, pid_started: p.started })
}

/// The copy's command line, read: `<child> <id> <file> <command> [args]` (the child word already
/// taken off by the app's dispatch).
#[derive(Clone, Debug, PartialEq)]
pub struct Child {
    pub id: String,
    pub file: PathBuf,
    pub command: String,
    pub rest: Vec<OsString>,
}

/// The copy's arguments after the child word; None when they are not what `start` hands over.
pub fn child(args: &[OsString]) -> Option<Child> {
    let id = args.first()?.to_str().filter(|s| is_id(s))?.to_string();
    let file = PathBuf::from(args.get(1)?);
    let command = args.get(2)?.to_str()?.to_string();
    Some(Child { id, file, command, rest: args[3..].to_vec() })
}

/// The `start` that reserved an id, as its reservation (`<id>.tmp`) says: alive, a reservation
/// there but not readable as one (being written: taken for alive, for at most
/// `TAKEOVER_WAIT_MS`), or gone (no reservation, or its process has ended).
#[derive(Clone, Copy, PartialEq)]
enum Starter {
    Alive,
    Unread,
    Gone,
}

fn starter<H: Host>(f: &Folder, host: &H, id: &str) -> Starter {
    let name = format!("{id}.tmp");
    match record(f, &name) {
        Some((pid, st, _, _)) if host.alive(pid, st) => Starter::Alive,
        Some(_) => Starter::Gone,
        None if f.exists(&name) => Starter::Unread,
        None => Starter::Gone,
    }
}

/// A `start` that is gone: its reservation goes, and the temporary run file it named there (only a
/// name `start` makes: `<stem>.<its pid>[-n].tmp` in the runs folder, deleted by the folder's
/// handle, or beside the place).
fn drop_dead_start<H: Host>(cfg: &Config, host: &H, f: &Folder, c: &Child) {
    let reservation = format!("{}.tmp", c.id);
    if let Some((pid, _, tmp, _)) = record(f, &reservation).filter(|r| !host.alive(r.0, r.1)) {
        if let Some(t) = tmp.filter(|t| [cfg.dir.join(&c.id), c.file.clone()].iter().any(|stem| start_temp(stem, pid, t))) {
            match in_runs(&cfg.dir, &t) {
                Some(n) => f.delete(n),
                None => {
                    let _ = std::fs::remove_file(&t);
                }
            }
        }
        f.delete(&reservation);
    }
}

/// The copy takes its place, then its run file: the app's output rule on the file first; for a
/// new run, at once, that the file is the one `start` prepared (`waiting`, this id, no pid) or a
/// live `start` is preparing it (its reservation names a living process), else `not_prepared`
/// before anything is taken or recorded (a hand-typed `_detached` leaves no `<id>.taken`, and no
/// `<id>.refused` for an id with no file of its own); then `begin` (a slot, the run's lock), for a
/// resume the checks that the file is the run's recorded place (`place_of`, by key: else
/// `not_run_file`) and in a resumable state (its old requests, answers and `<id>.state` go;
/// `<id>.refused` stays, a losing copy's answer), for a new run that no copy recorded another
/// place for this id; then it announces itself (its place lock, then `<id>.taken`: `start`
/// answers ok now; the place lock held by another live copy: `live_run`). For a new run the file
/// must then be the one `start` prepared, waited for while the `start` that reserved the id still
/// runs (up to `STARTER_WAIT_MS`; `TAKEOVER_WAIT_MS` while its reservation cannot be read; not at
/// all once it is gone: a `start` found dead leaves its reservation and the temporary file it named
/// there, both removed, and this copy's own `<id>.taken` goes). Anything else is refused (written to
/// `<id>.refused` for `start`) and left as it is. From then on a panic marks the file failed
/// (`set_live`). The app's own checks come before this, its refusals through `refuse_start`.
pub fn take_over<H: Host>(cfg: &Config, host: &H, c: &Child, resume: bool) -> Result<Taken, H::Err> {
    let refuse = |r: Refusal| {
        refuse_start(cfg, &c.id, &r);
        host.refuse(r)
    };
    let not_prepared = || Refusal::new("refused", "The background run takes over only a run file that start prepared.").path(&c.file).state("not_prepared");
    // `<id>.refused` only where someone may be waiting for it: a `start` still alive (or its
    // reservation being written), or an id with files of its own (a resume's run).
    let answerable = |f: &Folder| is_id(&c.id) && (["json", "taken"].iter().any(|x| f.exists(&format!("{}.{x}", c.id))) || starter(f, host, &c.id) != Starter::Gone);
    host.check_output(&c.file).inspect_err(|_| {
        let look = Folder::look(&cfg.dir);
        if answerable(&look) {
            refuse_in(&look, &c.id, &Refusal::new("refused", "The run file's place was refused.").state("place_refused"));
        }
    })?;
    let prepared = || read_run(cfg, host, &c.file).is_ok_and(|r| r.state == RunState::Waiting && r.id.as_deref() == Some(c.id.as_str()) && r.pid.is_none() && r.doc.pointer("/result/run/pid") == Some(&serde_json::Value::Null));
    if !resume && is_id(&c.id) {
        let look = cfg.ready().map_err(|r| host.refuse(r))?;
        if !prepared() && starter(&look, host, &c.id) == Starter::Gone {
            drop_dead_start(cfg, host, &look, c);
            let r = not_prepared();
            if answerable(&look) {
                refuse_in(&look, &c.id, &r);
            }
            return Err(host.refuse(r));
        }
    }
    let mut taken = begin(cfg, &c.id).map_err(|r| host.refuse(r))?;
    let recorded = place_of(cfg, host, &taken.pins, &c.id).inspect_err(|_| refuse_start(cfg, &c.id, &Refusal::new("refused", "The run file's place was refused.").state("place_refused")))?;
    let fresh = !taken.pins.exists(&format!("{}.taken", c.id));
    if !(same_place(&recorded, &c.file) || (!resume && fresh)) {
        return Err(refuse(Refusal::new("refused", "That is not the run's own file.").path(&c.file).state("not_run_file")));
    }
    if resume {
        let rf = read_run(cfg, host, &c.file).inspect_err(|_| refuse_start(cfg, &c.id, &Refusal::new("refused", "That is not a run file of this app.").state("not_run_file")))?;
        if rf.id.as_deref() != Some(c.id.as_str()) || !Config::listed(cfg.resumable, rf.state) {
            return Err(refuse(Refusal::new("refused", "That run cannot be resumed.").path(&c.file).state(rf.state.word())));
        }
        let prefix = format!("{}.", c.id);
        for n in taken.pins.names() {
            if n.starts_with(&prefix) && (n[prefix.len()..].starts_with("ask-") || n.ends_with(".state")) {
                taken.pins.delete(&n);
            }
        }
        // The old end must be gone: else a resumed copy that dies would read as that end, and a
        // panic's mark would leave it (it skips a run whose `<id>.state` is there).
        if taken.pins.exists(&format!("{}.state", c.id)) {
            return Err(refuse(Refusal::new("io", "The run's earlier final state could not be cleared, so it is not resumed.").path(&named(cfg, &c.id, "state"))));
        }
    }
    taken.announce(std::process::id(), own_start(), &c.file).map_err(|e| {
        refuse(if e.get_ref().is_some_and(|x| x.is::<Unpinned>()) {
            Refusal::new("io", "The run file's folder could not be held for the run.").state("place_unpinned").path(&c.file).detail(e.to_string())
        } else if e.raw_os_error() == Some(SHARING_VIOLATION) {
            Refusal::new("refused", "The run file's place belongs to a run that is still going on.").state("live_run").path(&c.file)
        } else {
            Refusal::new("io", "The run could not be announced.").detail(e.to_string())
        })
    })?;
    if !resume {
        let mut waited = 0;
        while !prepared() {
            let s = starter(&taken.pins, host, &c.id);
            if s == Starter::Gone || waited >= if s == Starter::Alive { STARTER_WAIT_MS } else { TAKEOVER_WAIT_MS } {
                // A last look: `start` puts the file in place before it lets go of its reservation.
                if prepared() {
                    break;
                }
                drop_dead_start(cfg, host, &taken.pins, c);
                // This copy's own record goes with it: no stray place for `runs` to count.
                taken.pins.delete(&format!("{}.taken", c.id));
                return Err(refuse(not_prepared()));
            }
            host.pause(100);
            waited += 100;
        }
    }
    set_live(cfg, &c.id, &c.file);
    Ok(taken)
}

/// `start`'s reservation written whole through its handle: its pid and start, and the absolute
/// name of its temporary run file when it has one.
fn book(f: &mut std::fs::File, me: &str, tmp: Option<&Path>) -> std::io::Result<()> {
    use std::io::{Seek, SeekFrom};
    let text = match tmp {
        Some(t) => format!("{me}\n{}", std::path::absolute(t)?.display()),
        None => me.to_string(),
    };
    // Written over from the start, then cut to its length: a failure leaves the old record whole
    // or longer, never empty.
    f.seek(SeekFrom::Start(0))?;
    f.write_all(text.as_bytes())?;
    f.set_len(text.len() as u64)
}

/// Whether `t` is a temporary file `start` (pid `pid`) made for `stem` (`new_temp`).
fn start_temp(stem: &Path, pid: u32, t: &Path) -> bool {
    let (Some(base), Some(name)) = (stem.with_extension("").file_name().and_then(|n| n.to_str()).map(str::to_string), t.file_name().and_then(|n| n.to_str())) else { return false };
    let rest = name.strip_prefix(&format!("{base}.{pid}")).and_then(|r| r.strip_suffix(".tmp"));
    t.parent() == stem.parent() && rest.is_some_and(|r| r.is_empty() || r.strip_prefix('-').is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit())))
}

// ---------- the detached process ----------

/// One argument as Windows' parsers (CommandLineToArgvW, the C runtime) read it back: in quotes
/// when it has a space, tab, quote or nothing; backslashes doubled only before a quote.
pub fn quote_arg(a: &OsStr, out: &mut Vec<u16>) {
    use std::os::windows::ffi::OsStrExt;
    let w: Vec<u16> = a.encode_wide().collect();
    let (bs, q) = (b'\\' as u16, b'"' as u16);
    if !w.is_empty() && !w.iter().any(|&c| c == b' ' as u16 || c == b'\t' as u16 || c == b'\n' as u16 || c == 0x0B || c == q) {
        out.extend(&w);
        return;
    }
    out.push(q);
    let mut run = 0;
    for &c in &w {
        if c == bs {
            run += 1;
        } else {
            if c == q {
                out.extend(std::iter::repeat_n(bs, run + 1));
            }
            run = 0;
        }
        out.push(c);
    }
    out.extend(std::iter::repeat_n(bs, run));
    out.push(q);
}

/// A command line, NUL-terminated: the exe in quotes (CreateProcess reads the program name
/// without escapes), then each argument quoted as Windows reads it back.
pub fn command_line(exe: &Path, args: &[OsString]) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    let mut line: Vec<u16> = Vec::new();
    line.push(b'"' as u16);
    line.extend(exe.as_os_str().encode_wide());
    line.push(b'"' as u16);
    for a in args {
        line.push(b' ' as u16);
        quote_arg(a, &mut line);
    }
    line.push(0);
    line
}

/// A process's start (its creation time) as ms since 1970, from its handle.
fn start_of(h: windows_sys::Win32::Foundation::HANDLE) -> Option<i64> {
    use windows_sys::Win32::Foundation::FILETIME;
    use windows_sys::Win32::System::Threading::GetProcessTimes;
    let z = || FILETIME { dwLowDateTime: 0, dwHighDateTime: 0 };
    let (mut c, mut e, mut k, mut u) = (z(), z(), z(), z());
    // SAFETY: a process handle; four plain structs the call fills.
    if unsafe { GetProcessTimes(h, &mut c, &mut e, &mut k, &mut u) } == 0 {
        return None;
    }
    let ticks = ((c.dwHighDateTime as i64) << 32) | c.dwLowDateTime as i64;
    Some(ticks / 10_000 - 11_644_473_600_000)
}

/// This process's own start, ms since 1970 (a run file's `pid_started`).
pub fn own_start() -> Option<i64> {
    use windows_sys::Win32::System::Threading::GetCurrentProcess;
    // SAFETY: the pseudo handle of this process needs no closing.
    start_of(unsafe { GetCurrentProcess() })
}

/// Whether the process of this id still runs (its exit code is STILL_ACTIVE) and, when
/// `started` is given, is the one that started then (a reused pid is another process). A process
/// that cannot be opened (gone, or its id not known) is not running.
pub fn process_alive(pid: u32, started: Option<i64>) -> bool {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::{GetExitCodeProcess, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION};
    // SAFETY: a handle opened here, closed once; the out value is ours.
    unsafe {
        let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if h.is_null() {
            return false;
        }
        let mut code = 0u32;
        let ok = GetExitCodeProcess(h, &mut code) != 0 && code == 259;
        let same = started.is_none_or(|s| start_of(h) == Some(s));
        CloseHandle(h);
        ok && same
    }
}

/// This exe (the console companion) started again with `args`: no console (DETACHED_PROCESS), no
/// window, its own process group, out of the caller's job when the job allows it (so closing the
/// caller's terminal does not end it), no handle of ours inherited (a pipe a caller reads our
/// stdout from stays ours alone, so the caller sees its end when we exit), no busy cursor, and
/// its current folder its exe's own (never the user-writable runs folder: `_dir` is for a test's
/// stand-in). The process, its handle kept until the caller is done asking.
pub fn spawn_detached(args: &[OsString], _dir: &Path) -> Result<Process, String> {
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::FromRawHandle;
    use windows_sys::Win32::Foundation::{CloseHandle, ERROR_ACCESS_DENIED, GetLastError};
    use windows_sys::Win32::System::Threading::{CREATE_BREAKAWAY_FROM_JOB, CREATE_NEW_PROCESS_GROUP, CreateProcessW, DETACHED_PROCESS, PROCESS_INFORMATION, STARTF_FORCEOFFFEEDBACK, STARTUPINFOW};
    let wide = |p: &Path| p.as_os_str().encode_wide().chain(std::iter::once(0)).collect::<Vec<u16>>();
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let app = wide(&exe);
    let line = command_line(&exe, args);
    let cwd = wide(exe.parent().ok_or("the exe has no folder")?);
    // SAFETY: zeroed plain structs, the size field set.
    let mut si: STARTUPINFOW = unsafe { std::mem::zeroed() };
    si.cb = size_of::<STARTUPINFOW>() as u32;
    si.dwFlags = STARTF_FORCEOFFFEEDBACK;
    let base = DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP;
    for flags in [base | CREATE_BREAKAWAY_FROM_JOB, base] {
        let mut cmd = line.clone();
        // SAFETY: a zeroed plain struct the call fills.
        let mut pi: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
        // SAFETY: NUL-terminated application name, writable command line and folder; no handles
        // inherited; null environment (ours) and attributes; the out struct is ours.
        let ok = unsafe { CreateProcessW(app.as_ptr(), cmd.as_mut_ptr(), std::ptr::null(), std::ptr::null(), 0, flags, std::ptr::null(), cwd.as_ptr(), &si, &mut pi) } != 0;
        if ok {
            let started = start_of(pi.hProcess);
            // SAFETY: the thread handle CreateProcessW gave us, closed once; the process handle
            // is owned from here on (closed when the `Process` goes).
            let handle = unsafe {
                CloseHandle(pi.hThread);
                std::os::windows::io::OwnedHandle::from_raw_handle(pi.hProcess as _)
            };
            return Ok(Process { pid: pi.dwProcessId, started, handle: Some(handle) });
        }
        // SAFETY: no arguments.
        let e = unsafe { GetLastError() };
        // A job that does not allow breaking away refuses the first try: the copy then stays in it.
        if e != ERROR_ACCESS_DENIED || flags == base {
            return Err(std::io::Error::from_raw_os_error(e as i32).to_string());
        }
    }
    Err("no way to start it".into())
}
