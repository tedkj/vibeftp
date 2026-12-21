//! VibeFTP-cli.exe's background runs: `start get|apply|plan|tree|undo|recover ...`, `status`, `stop`, `runs`,
//! and the hidden `_detached` copy, on the family's run module (`cli_runs`, shared, never edited
//! here). The owner's direction of 2026-11-25: a transfer may take as long as the window lets it,
//! and a caller with a short timeout must still be able to ask for it.
//!
//! WHAT THE COPY DOES. `start <command> <its line>` answers once a detached copy of this exe holds
//! its place (a slot of the family's cap of 4, the run's lock, its run file); the copy then runs
//! the very command a caller could run in the foreground, by the same code (`cli::body`), with
//! `--max` 24 hours unless the line says less. Its run file is the family envelope of that command
//! with `state` (waiting, running, done, stopped, failed), `run { id, file, pid, pid_started }`,
//! `phase` and `progress { files_done, files_total, bytes_done, bytes_total }`, rewritten whole every
//! 2 seconds by a ticker thread of the copy; at the end it carries `outcome`: the command's own
//! numbers and ids (get: its counts, bytes, parts left, the folder; apply: the batch and plan ids,
//! its counts and bytes; plan: the plan id, kind, rows and bytes; tree: its counts and up to
//! `TREE_ITEMS` items). `stop <id>` asks the run (the module's request); the copy's commands look at
//! it through `cli::run_stop` beside the site's Agents switch, which they still read again every 5
//! seconds: either one sets the engine's cancel flag, and the file in flight is kept as get's part
//! (or settled by apply's own record, which `recover` reads).
//!
//! WHAT IS NEVER TRUSTED. `status` and `runs` rebuild every answer from typed, re-validated fields
//! of the run file (`RunDoc::from_value`): ids by their shape, words from fixed lists, numbers as
//! numbers, the few paths and server paths as string values only, the summary made again from the
//! numbers (it never names a site, a host or a path); an error keeps only its code, a state word
//! VibeFTP declares and a dropped connection's kind from a fixed list, with our own sentence. A run whose copy died is settled as failed
//! (`cli_runs::settle`). Nothing here starts a program: only `cli_runs` does (the detached copy of
//! this exe); nothing here holds a secret (the copy connects through the engine as any command
//! does).

// Core's `Failure` is the error of every step here, handed straight on to the document.
#![allow(clippy::result_large_err)]

use crate::cli::{self as cli, APP, Services, obj};
use crate::cli_core::{self as core, Call, Failure, J, Outcome};
use crate::cli_guard as guard;
use crate::cli_runs::{self, RunState};
use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

/// The background copy's hidden command.
pub const CHILD: &str = "_detached";
/// The commands `start` may run.
pub const STARTABLE: [&str; 6] = ["get", "apply", "plan", "tree", "undo", "recover"];
/// A run file at most (a background tree's items are the biggest part of one).
const RUN_FILE_CAP: u64 = 32 << 20;
/// A background tree's items kept in its run file at most (all are counted).
pub const TREE_ITEMS: usize = 5_000;
/// How often the copy rewrites its run file.
const TICK: Duration = Duration::from_secs(2);
/// How often `run_stop` looks for a stop request.
const STOP_LOOK: Duration = Duration::from_millis(250);
/// A path or server path in a run file at most this many characters.
const PATH_CHARS: usize = cli::ITEM_PATH_CHARS;
/// The phases a run says it is in.
const PHASES: [&str; 10] = ["starting", "connecting", "listing", "downloading", "uploading", "planning", "walking", "undoing", "recovering", "ended"];
/// What a run's file says beside its state: the command was cut short by `--max`, or its answer
/// could not be kept in the run file (the run file says so instead of pointing at an error).
const NOTES: [&str; 2] = ["cut_short", "outcome_lost"];

// ---------- the copy's live state (the commands' hooks) ----------

/// What the copy is doing now, for its ticker's saves.
#[derive(Clone, Debug, Default)]
struct Progress {
    phase: &'static str,
    files_done: u64,
    files_total: u64,
    bytes_done: u64,
    bytes_total: u64,
}

/// The run this process is the copy of (set by `child` for the command's life).
struct Live {
    cfg: cli_runs::Config,
    id: String,
    progress: Mutex<Progress>,
    stop: AtomicBool,
    looked: Mutex<Instant>,
}

static LIVE: Mutex<Option<std::sync::Arc<Live>>> = Mutex::new(None);

fn live() -> Option<std::sync::Arc<Live>> {
    LIVE.lock().unwrap_or_else(|e| e.into_inner()).clone()
}

/// A command's progress (`cli::run_note`): kept for the next save; nothing outside a copy.
pub fn note(phase: &'static str, files_done: u64, files_total: u64, bytes_done: u64, bytes_total: u64) {
    if let Some(l) = live() {
        *l.progress.lock().unwrap_or_else(|e| e.into_inner()) = Progress { phase, files_done, files_total, bytes_done, bytes_total };
    }
}

/// Whether `stop <id>` asked this copy's run to stop (`cli::run_stop`): looked at every 250 ms at
/// most, and once seen it stays. False outside a copy.
pub fn stop_asked() -> bool {
    let Some(l) = live() else { return false };
    if l.stop.load(Ordering::Relaxed) {
        return true;
    }
    let mut at = l.looked.lock().unwrap_or_else(|e| e.into_inner());
    if at.elapsed() < STOP_LOOK {
        return false;
    }
    *at = Instant::now();
    let asked = cli_runs::pending(&l.cfg, &l.id, "stop");
    if asked {
        l.stop.store(true, Ordering::Relaxed);
    }
    asked
}

// ---------- the run module's view of VibeFTP ----------

/// The runs folder, for `refused_copy` and the panic's mark (core's hooks get no services).
pub static RUNS_DIR: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
/// A background run's last saved result (its `result` object, rebuilt), once its copy holds its
/// place: the panic's mark writes it again with state failed.
static LIVE_DOC: Mutex<Option<(String, J)>> = Mutex::new(None);

pub fn config(svc: &Services) -> cli_runs::Config {
    let mut c = cli_runs::Config::new("vibeftp", svc.paths.local_data.join("runs"), CHILD);
    c.read_cap = RUN_FILE_CAP;
    c.elevated = svc.protect_system;
    c
}

struct RunHost<'a> {
    svc: &'a Services,
}

impl cli_runs::Host for RunHost<'_> {
    type Err = Failure;
    fn refuse(&self, r: cli_runs::Refusal) -> Failure {
        from_refusal(r)
    }
    fn read(&self, path: &Path, cap: u64, what: &'static str) -> Result<Vec<u8>, Failure> {
        let c = guard::check_path(path, &self.svc.cwd, &guard::NoPlaces).map_err(|r| core::path_refusal(&APP, what, path, r))?;
        // A run file inside one of VibeFTP's own folders that is not on this PC (`status <file>`
        // with the profile kept on a server): refused by its text, never opened.
        if self.svc.inside_own_off_pc(c.as_path(), &self.svc.own_off_pc()) {
            return Err(core::path_refusal(&APP, what, path, guard::Refusal::OwnFolder));
        }
        read_input(&c, cap)
    }
    fn check_output(&self, path: &Path) -> Result<(), Failure> {
        run_file_place(path, self.svc).map(|_| ())
    }
    fn pause(&self, ms: u64) {
        std::thread::sleep(Duration::from_millis(ms));
    }
    fn spawn(&self, args: &[OsString], dir: &Path) -> Result<cli_runs::Process, String> {
        (self.svc.spawn)(args, dir)
    }
    fn alive(&self, pid: u32, started: Option<i64>) -> bool {
        (self.svc.alive)(pid, started)
    }
}

/// The run module's refusal in core's shape, its state a word VibeFTP declares.
fn from_refusal(r: cli_runs::Refusal) -> Failure {
    let mut f = Failure::new(r.code, r.message);
    if let Some(p) = &r.path {
        f = f.with_path(p);
    }
    f.state = r.state.as_deref().and_then(|s| core::declared_state(&APP, s));
    f.detail = r.detail;
    f.items = r.items.into_iter().map(J::from).collect();
    f.value = r.value;
    f
}

/// A run file read as input, through the path rule already: the guard's capped reader.
fn read_input(c: &guard::Checked, cap: u64) -> Result<Vec<u8>, Failure> {
    use guard::ReadRefusal as R;
    guard::read_capped(c, cap).map_err(|e| {
        let shown = c.shown();
        let p = shown.as_path();
        match e {
            R::Missing => Failure::new("not_found", "There is no such run file.").with_path(p),
            R::Io(io) => Failure::new("io", "The run file could not be read.").with_path(p).with_detail(core::os_words(&io)),
            R::TooBig => Failure::refused("That file is too big to be a run file.", "too_big").with_path(p),
            R::Device => Failure::refused("That names a device, not a file, so it is no run file.", "device").with_path(p),
            R::Link => Failure::refused("That run file is a link, which is never followed.", "link").with_path(p),
            R::Elsewhere => Failure::refused("That run file leads off its drive through a link, which is never followed.", "link_elsewhere").with_path(p),
            R::NotAFile => Failure::refused("That is not a file.", "not_a_file").with_path(p),
        }
    })
}

/// A run file's place as documents show it.
fn shown_place(p: &Path, svc: &Services) -> PathBuf {
    guard::check_path(p, &svc.cwd, &guard::NoPlaces).map(|c| c.shown()).unwrap_or_else(|_| p.to_path_buf())
}

/// A run file's place as a copy takes it over or the module reads a recorded one: the path rule,
/// then the output rule (a file there allowed), except the runs folder's own `<id>.json`. Inside
/// one of VibeFTP's own folders that is not on this PC (a profile kept on a server) it is refused
/// by its text alone (`guard::inside_by_share`), as core refuses `--out` there, so a `_detached`
/// line or a recorded place never opens or writes one.
fn run_file_place(p: &Path, svc: &Services) -> Result<guard::Checked, Failure> {
    let refused = |r: guard::Refusal| core::file_refusal(&APP, "run file", &[".json"], p, r);
    let c = guard::check_path(p, &svc.cwd, &guard::NoPlaces).map_err(refused)?;
    let (protected, off_pc) = guard::protected_on_pc(&svc.own(), svc.protect_system);
    if svc.inside_own_off_pc(c.as_path(), &off_pc) {
        return Err(refused(guard::Refusal::OwnFolder));
    }
    let own_name = c.as_path().file_name().and_then(|n| n.to_str()).and_then(|n| n.strip_suffix(".json")).is_some_and(cli_runs::is_id);
    let runs = svc.paths.local_data.join("runs");
    if own_name && let Some(folder) = c.parent() {
        let is_runs = guard::inside(&folder, std::slice::from_ref(&runs)).map_err(refused)? && guard::contains(&folder, std::slice::from_ref(&runs)).map_err(refused)?;
        if is_runs {
            return match (svc.probe)(&folder) {
                guard::Probe::Folder => Ok(c),
                guard::Probe::Unknown => Err(refused(guard::Refusal::UnknownFolder)),
                guard::Probe::Elsewhere => Err(refused(guard::Refusal::LinkElsewhere)),
                guard::Probe::Missing | guard::Probe::File | guard::Probe::Device => Err(refused(guard::Refusal::NoFolder)),
            };
        }
    }
    guard::check_output(&c, &[".json"], true, &protected, &*svc.probe).map_err(refused)?;
    Ok(c)
}

// ---------- the panic's mark, the refused copy (core's hooks) ----------

/// The run file a panic leaves: the last saved result with state failed and its summary said so.
pub fn mark_failed(at: Option<&str>) {
    let last = match LIVE_DOC.try_lock() {
        Ok(g) => g.clone(),
        Err(std::sync::TryLockError::Poisoned(e)) => e.into_inner().clone(),
        Err(std::sync::TryLockError::WouldBlock) => None,
    };
    if let Some((command, mut result)) = last {
        result.set("summary", format!("The background {command} failed: something went wrong inside VibeFTP."));
        result.set("state", "failed");
        let f = Failure { detail: at.map(str::to_string), ..Failure::new("internal", cli::INTERNAL) };
        cli_runs::panic_mark(core::render(&APP, guard::elevation(), Some(word_of(&command)), Some(&result), Some(&f)).as_bytes());
    }
}

/// Core refused the copy's line before its body ran: `start` hears of it at once.
pub fn refused_copy(args: &[OsString], f: &Failure, _doc: &str) {
    let Some(id) = args.get(1).and_then(|a| a.to_str()).filter(|a| cli_runs::is_id(a)) else { return };
    let Some(dir) = RUNS_DIR.get().cloned() else { return };
    let mut r = cli_runs::Refusal::new(f.code, "The background run did not begin.");
    if let Some(s) = f.state {
        r = r.state(s);
    }
    cli_runs::refuse_start(&cli_runs::Config::new("vibeftp", dir, CHILD), id, &r);
}

fn word_of(s: &str) -> &'static str {
    STARTABLE.iter().copied().find(|w| *w == s).unwrap_or("start")
}

// ---------- the run file's typed document ----------

type V = serde_json::Value;

/// What a run ended with, by command: the command's own numbers and ids (the same names its
/// foreground result uses, so one reader takes both).
#[derive(Clone, Debug, PartialEq)]
enum Out {
    Get { counts: [u64; 7], received: u64, parts_left: u64, files_total: u64, to: String },
    Apply { batch: String, plan: String, done: u64, not_done: u64, sent: u64 },
    Plan { plan: String, kind: &'static str, rows_total: u64, bytes: u64, ready: bool },
    Tree { root: String, counts: [u64; 4], items: Vec<(String, &'static str, u64, Option<String>)>, items_total: u64, truncated: bool, unread_total: u64, too_long: u64 },
    /// undo, recover: the batch and its rows looked at.
    Batch { batch: String, rows_total: u64 },
}

const GET_COUNTS: [&str; 7] = ["downloaded", "resumed", "replaced", "exists", "skipped", "failed", "not_done"];
const TREE_COUNTS: [&str; 4] = ["files", "folders", "links", "bytes"];

fn u(v: &V, k: &str) -> Option<u64> {
    v.get(k)?.as_u64()
}

/// A path-like string: at most `PATH_CHARS` characters, data only.
fn path_text(v: &V) -> Option<String> {
    v.as_str().filter(|s| s.chars().count() <= PATH_CHARS).map(str::to_string)
}

/// An id this command line prints (`p`/`b` and 20 hex digits).
fn id_text(v: &V, lead: char) -> Option<String> {
    v.as_str().filter(|s| crate::cli_put::is_id(s, lead)).map(str::to_string)
}

impl Out {
    /// The outcome read from a result object: the command's own (in the copy) or a run file's
    /// `outcome` (in status): every field typed and checked; None for anything else.
    fn parse(command: &str, r: &V) -> Option<Out> {
        Some(match command {
            "get" => {
                let c = r.get("counts")?;
                let mut counts = [0u64; 7];
                for (k, w) in GET_COUNTS.iter().enumerate() {
                    counts[k] = u(c, w)?;
                }
                Out::Get { counts, received: u(r, "received")?, parts_left: u(r, "parts_left")?, files_total: u(r, "files_total")?, to: path_text(r.get("to")?)? }
            }
            "apply" => {
                let c = r.get("counts")?;
                Out::Apply { batch: id_text(r.get("batch")?, 'b')?, plan: id_text(r.get("plan")?, 'p')?, done: u(c, "done")?, not_done: u(c, "not_done")?, sent: u(r, "sent")? }
            }
            "plan" => {
                let kind = ["put", "delete", "mkdir", "rename", "chmod"].into_iter().find(|k| r.get("kind").and_then(V::as_str) == Some(*k))?;
                Out::Plan { plan: id_text(r.get("plan")?, 'p')?, kind, rows_total: u(r, "rows_total")?, bytes: u(r, "bytes")?, ready: r.get("ready")?.as_bool()? }
            }
            "tree" => {
                let c = r.get("counts")?;
                let mut counts = [0u64; 4];
                for (k, w) in TREE_COUNTS.iter().enumerate() {
                    counts[k] = u(c, w)?;
                }
                let rows = r.get("items")?.as_array()?;
                let mut items = Vec::new();
                for it in rows.iter().take(TREE_ITEMS) {
                    let ty = ["file", "folder", "link"].into_iter().find(|t| it.get("type").and_then(V::as_str) == Some(*t))?;
                    let modified = match it.get("modified")? {
                        V::Null => None,
                        m => Some(m.as_str().filter(|s| core::parse_rfc3339(s).is_some())?.to_string()),
                    };
                    items.push((path_text(it.get("path")?)?, ty, u(it, "size")?, modified));
                }
                Out::Tree { root: path_text(r.get("root")?)?, counts, items_total: u(r, "items_total")?.max(items.len() as u64), items, truncated: r.get("truncated")?.as_bool()?, unread_total: u(r, "unread_total")?, too_long: match r.get("items_too_long") {
                    None => 0,
                    Some(n) => n.as_u64()?,
                } }
            }
            // A settled or abandoned batch's answer has no rows: 0.
            "undo" | "recover" => Out::Batch { batch: id_text(r.get("batch")?, 'b')?, rows_total: match r.get("rows_total") {
                None => 0,
                Some(n) => n.as_u64()?,
            } },
            _ => return None,
        })
    }

    fn json(&self) -> J {
        match self {
            Out::Get { counts, received, parts_left, files_total, to } => {
                let mut c = J::Obj(Vec::new());
                for (k, w) in GET_COUNTS.iter().enumerate() {
                    c.set(w, counts[k]);
                }
                obj! { "counts" => c, "received" => *received, "parts_left" => *parts_left, "files_total" => *files_total, "to" => to.as_str() }
            }
            Out::Apply { batch, plan, done, not_done, sent } => obj! { "batch" => batch.as_str(), "plan" => plan.as_str(), "counts" => obj! { "done" => *done, "not_done" => *not_done }, "sent" => *sent },
            Out::Plan { plan, kind, rows_total, bytes, ready } => obj! { "plan" => plan.as_str(), "kind" => *kind, "rows_total" => *rows_total, "bytes" => *bytes, "ready" => *ready },
            Out::Tree { root, counts, items, items_total, truncated, unread_total, too_long } => {
                let mut c = J::Obj(Vec::new());
                for (k, w) in TREE_COUNTS.iter().enumerate() {
                    c.set(w, counts[k]);
                }
                let rows = items.iter().map(|(p, t, s, m)| obj! { "path" => p.as_str(), "type" => *t, "size" => *s, "modified" => m.clone() }).collect();
                obj! { "root" => root.as_str(), "counts" => c, "items" => J::Arr(rows), "items_total" => *items_total, "more" => *items_total > items.len() as u64 + *too_long, "truncated" => *truncated, "unread_total" => *unread_total, "items_too_long" => *too_long }
            }
            Out::Batch { batch, rows_total } => obj! { "batch" => batch.as_str(), "rows_total" => *rows_total },
        }
    }

    /// What it came to, in words made from the numbers only.
    fn said(&self) -> String {
        let s = |n: u64| if n == 1 { "" } else { "s" };
        match self {
            Out::Get { counts, received, .. } => {
                let got = counts[0] + counts[1] + counts[2];
                format!("{got} file{} downloaded ({}); {} already here, {} skipped, {} failed, {} not done", s(got), cli::size_words(*received), counts[3], counts[4], counts[5], counts[6])
            }
            Out::Apply { batch, done, not_done, .. } => format!("{done} change{} done, {not_done} not done (batch {batch})", s(*done)),
            Out::Plan { plan, kind, rows_total, .. } => format!("{rows_total} row{} planned ({kind}); apply {plan} carries it out", s(*rows_total)),
            Out::Tree { counts, .. } => format!("{} file{} and {} folder{} walked ({})", counts[0], s(counts[0]), counts[1], s(counts[1]), cli::size_words(counts[3])),
            Out::Batch { batch, rows_total } => format!("{rows_total} row{} of batch {batch} looked at (history and the batch's rows say more)", s(*rows_total)),
        }
    }
}

/// A run file's result, as VibeFTP writes it and rebuilds it.
#[derive(Clone, Debug)]
struct RunDoc {
    command: &'static str,
    state: RunState,
    id: String,
    file: PathBuf,
    pid: Option<u32>,
    pid_started: Option<i64>,
    progress: Progress,
    outcome: Option<Out>,
    /// `cut_short` (ended by `--max`) or `outcome_lost` (its answer did not read back).
    note: Option<&'static str>,
}

impl RunDoc {
    fn summary(&self) -> String {
        let c = self.command;
        let p = &self.progress;
        match (self.state, &self.outcome) {
            (RunState::Waiting, _) => format!("The background {c} is about to begin."),
            (RunState::Running, _) if p.files_total > 0 => format!("The background {c} is going ({}): {} of {} files, {} so far.", p.phase, p.files_done, p.files_total, cli::size_words(p.bytes_done)),
            (RunState::Running, _) => format!("The background {c} is going ({}).", p.phase),
            (_, None) if self.note == Some("outcome_lost") => format!("The background {c} has ended ({}), but its answer could not be kept in the run file (outcome_lost).", self.state.word()),
            (RunState::Done, Some(o)) if self.note == Some("cut_short") => format!("The background {c} was cut short by --max: {}.", o.said()),
            (RunState::Done, Some(o)) => format!("The background {c} has ended: {}.", o.said()),
            (RunState::Done, None) => format!("The background {c} has ended without doing it; error says why."),
            (RunState::Stopped, Some(o)) => format!("The background {c} was stopped: {}.", o.said()),
            (RunState::Stopped, None) => format!("The background {c} was stopped before it was done."),
            (_, Some(o)) => format!("The background {c} failed: {}.", o.said()),
            (_, None) => format!("The background {c} failed before it was done; error says why."),
        }
    }

    /// The summary of a run that ended but whose last save did not land (`cli_runs::RunFile::ended`:
    /// the run module answers the state its final record names, the rest of the document is the
    /// save before): how it ended, then where its numbers come from.
    fn summary_save_lost(&self) -> String {
        let c = self.command;
        let p = &self.progress;
        let how = match self.state {
            RunState::Stopped => "was stopped",
            RunState::Failed => "failed",
            _ => "has ended",
        };
        let numbers = match &self.outcome {
            Some(o) => format!(": {}", o.said()),
            None if p.files_total > 0 => format!(": {} of {} files, {} at that save", p.files_done, p.files_total, cli::size_words(p.bytes_done)),
            None => String::new(),
        };
        format!("The background {c} {how}, but its last save did not land, so the numbers are from the save before it{numbers}.")
    }

    fn json(&self) -> J {
        let mut r = J::result(self.summary(), vec![("state", J::from(self.state.word()))]);
        let (file, lossy) = core::lossy_os(self.file.as_os_str());
        let mut run = obj! { "id" => self.id.as_str(), "file" => file, "pid" => self.pid, "pid_started" => self.pid_started };
        if lossy {
            run.set("lossy", true);
        }
        r.set("run", run);
        r.set("command", self.command);
        r.set("phase", self.progress.phase);
        r.set("progress", obj! { "files_done" => self.progress.files_done, "files_total" => self.progress.files_total, "bytes_done" => self.progress.bytes_done, "bytes_total" => self.progress.bytes_total });
        r.set("outcome", self.outcome.as_ref().map_or(J::Null, Out::json));
        r.set("note", self.note);
        r
    }

    /// A run file's document, rebuilt from its typed fields (every one checked); None when it is
    /// not a VibeFTP run's.
    fn from_value(doc: &V, cfg: &cli_runs::Config) -> Option<RunDoc> {
        if doc.get("app")?.as_str()? != "vibeftp" {
            return None;
        }
        let r = doc.get("result")?;
        let command = STARTABLE.into_iter().find(|c| r.get("command").and_then(V::as_str) == Some(*c))?;
        let m = r.get("run")?;
        let pg = r.get("progress")?;
        let phase = PHASES.into_iter().find(|p| r.get("phase").and_then(V::as_str) == Some(*p))?;
        let outcome = match r.get("outcome")? {
            V::Null => None,
            o => Some(Out::parse(command, o)?),
        };
        Some(RunDoc {
            command,
            state: cfg.state(r.get("state")?.as_str()?)?,
            id: m.get("id")?.as_str().filter(|s| cli_runs::is_id(s))?.to_string(),
            file: PathBuf::from(m.get("file")?.as_str()?),
            pid: match m.get("pid")? {
                V::Null => None,
                p => Some(u32::try_from(p.as_u64()?).ok()?),
            },
            pid_started: match m.get("pid_started")? {
                V::Null => None,
                x => Some(x.as_i64()?),
            },
            progress: Progress { phase, files_done: u(pg, "files_done")?, files_total: u(pg, "files_total")?, bytes_done: u(pg, "bytes_done")?, bytes_total: u(pg, "bytes_total")? },
            outcome,
            note: match r.get("note") {
                None | Some(V::Null) => None,
                Some(n) => Some(NOTES.into_iter().find(|w| n.as_str() == Some(*w))?),
            },
        })
    }
}

/// A run file's own error, rebuilt: its code one of the contract's, our sentence, a state word
/// VibeFTP declares; None (outer) when it has one that is not.
fn rebuilt_error(doc: &V) -> Option<Option<J>> {
    let Some(e) = doc.get("error") else { return Some(None) };
    let code = ["partial", "io", "internal", "refused", "busy", "not_found", "changed", "usage"].into_iter().find(|c| e.get("code").and_then(V::as_str) == Some(*c))?;
    let state = match e.get("state") {
        None => None,
        Some(s) => Some(core::declared_state(&APP, s.as_str()?)?),
    };
    let message = match code {
        "partial" => "The background run ended with part of its work not done; state says why.",
        "internal" => "The background run failed.",
        _ => "The background run did not do what was asked; state says why.",
    };
    let mut j = obj! { "code" => code, "message" => message };
    if let Some(s) = state {
        j.set("state", s);
    }
    // A dropped connection's kind, as the command said it, when it is one of the engine's fixed
    // words for that (anything else in the file is not printed).
    if let Some(d) = e.get("detail").and_then(V::as_str).and_then(|d| CONNECTION_KINDS.into_iter().find(|k| *k == d)) {
        j.set("detail", d);
    }
    Some(Some(j))
}

/// The kinds the engine gives an error of a link that dropped (`AppError::kind` of every error
/// `is_connection_error` takes).
const CONNECTION_KINDS: [&str; 10] = ["connection_dropped", "timed_out", "connection_refused", "not_connected", "io", "ssh", "sftp", "ftp_reply 421", "sftp_status connectionlost", "sftp_status noconnection"];

fn not_run_file(p: &Path) -> Failure {
    Failure::refused("That is not a VibeFTP run file.", "not_run_file").with_path(p)
}

// ---------- start ----------

/// The local time now as `YYYYMMDD-HHMMSS` (a run id's start).
fn stamp(svc: &Services) -> String {
    let now = (svc.now_ms)();
    let off = core::local_offset_min(now.div_euclid(1000)).unwrap_or(0);
    let local = now.div_euclid(1000) + i64::from(off) * 60;
    let (y, m, d) = core::civil_from_days(local.div_euclid(86_400));
    let s = local.rem_euclid(86_400);
    format!("{y:04}{m:02}{d:02}-{:02}{:02}{:02}", s / 3600, s / 60 % 60, s % 60)
}

/// `start <command> <its line>`: the command detached. The copy's line is `_detached <id> <file>`
/// and the command's own line as the table writes it (`cli_core::command_line`: paths made whole
/// against the caller's folder, since the copy starts in its exe's folder; plan put's local paths,
/// which the table takes as text, made whole here the same way).
pub fn start(command: &'static str, call: &Call, svc: &Services) -> Result<J, Failure> {
    let cfg = config(svc);
    let host = RunHost { svc };
    let mut copy = core::command_line(call.parsed(), &svc.cwd);
    if command == "plan" && copy.get(1).is_some_and(|k| k == "put") {
        let n = call.parsed().args.len().saturating_sub(2);
        for v in copy.iter_mut().skip(3).take(n) {
            let p = Path::new(v.as_os_str());
            if !p.is_absolute() {
                let s = v.to_string_lossy();
                if s.starts_with('\\') || s.starts_with('/') || s.get(1..2) == Some(":") {
                    return Err(core::usage(&APP, Some("start"), "start plan put takes each local path whole (C:\\Site\\dist) or relative to the current folder (dist), not relative to a drive's root or another drive's current folder.", Some(v.as_os_str())).into());
                }
                *v = svc.cwd.join(p).into_os_string();
            }
        }
    }
    let out = call.file("--out");
    let shown_out = out.map(|o| o.path.shown());
    let first = |id: &str, file: &Path| {
        let d = RunDoc { command, state: RunState::Waiting, id: id.to_string(), file: shown_out.clone().unwrap_or_else(|| file.to_path_buf()), pid: None, pid_started: None, progress: Progress { phase: "starting", ..Progress::default() }, outcome: None, note: None };
        core::render(&APP, svc.elevated, Some(command), Some(&d.json()), None).into_bytes()
    };
    let args = |_: &str, _: &Path| copy.clone();
    let place = out.map(|o| (o.path.as_path(), call.overwrite));
    let s = cli_runs::start(&cfg, &host, cli_runs::Detach { place, stamp: stamp(svc), first: &first, args: &args })?;
    let file = shown_out.unwrap_or_else(|| s.file.clone());
    let (file_text, lossy) = core::lossy_os(file.as_os_str());
    let mut run = obj! { "id" => s.id.as_str(), "file" => file_text, "pid" => s.pid, "pid_started" => s.pid_started };
    if lossy {
        run.set("lossy", true);
    }
    Ok(J::result(format!("A background {command} has begun; status {} follows it.", s.id), vec![("run", run)]))
}

// ---------- the copy ----------

/// The background copy: `_detached <id> <file> <command> <its line>`. It takes over only the file
/// `start` prepared (a slot and the run's lock, `cli_runs::take_over`), runs the command by the
/// foreground's own code (`run`), saves its run file every `TICK` from a ticker thread, and at the
/// end the command's outcome, its state and its error.
pub fn child(id: String, file: PathBuf, command: &'static str, svc: &Services, run: impl FnOnce() -> Outcome<J>) -> Outcome<J> {
    let cfg = config(svc);
    let host = RunHost { svc };
    let c = cli_runs::Child { id: id.clone(), file: file.clone(), command: command.into(), rest: Vec::new() };
    let taken = match cli_runs::take_over(&cfg, &host, &c, false) {
        Ok(t) => t,
        Err(f) => return Outcome::fail(f),
    };
    let shown = shown_place(&file, svc);
    let (pid, pid_started) = (own_pid(), cli_runs::own_start());
    let base = RunDoc { command, state: RunState::Running, id: id.clone(), file: shown, pid: Some(pid), pid_started, progress: Progress { phase: "connecting", ..Progress::default() }, outcome: None, note: None };
    let l = std::sync::Arc::new(Live { cfg: cfg.clone(), id: id.clone(), progress: Mutex::new(base.progress.clone()), stop: AtomicBool::new(false), looked: Mutex::new(Instant::now() - STOP_LOOK) });
    *LIVE.lock().unwrap_or_else(|e| e.into_inner()) = Some(l.clone());
    let elevated = svc.elevated;
    let save = move |d: &RunDoc, error: Option<&Failure>| {
        let result = d.json();
        *LIVE_DOC.lock().unwrap_or_else(|e| e.into_inner()) = Some((d.command.to_string(), result.clone()));
        let _ = cli_runs::save(&file, core::render(&APP, elevated, Some(d.command), Some(&result), error).as_bytes());
    };
    save(&base, None);
    // The ticker: the run file rewritten whole every TICK with the progress now, until the
    // command ends.
    let done = std::sync::Arc::new(AtomicBool::new(false));
    let ticker = {
        let (done, l, base, save) = (done.clone(), l.clone(), base.clone(), save.clone());
        std::thread::spawn(move || {
            while !done.load(Ordering::Relaxed) {
                let mut slept = Duration::ZERO;
                while slept < TICK && !done.load(Ordering::Relaxed) {
                    std::thread::sleep(Duration::from_millis(100));
                    slept += Duration::from_millis(100);
                }
                if done.load(Ordering::Relaxed) {
                    break;
                }
                let mut d = base.clone();
                d.progress = l.progress.lock().unwrap_or_else(|e| e.into_inner()).clone();
                save(&d, None);
            }
        })
    };
    let out = run();
    done.store(true, Ordering::Relaxed);
    let _ = ticker.join();
    let stopped = l.stop.load(Ordering::Relaxed) || out.error.as_ref().is_some_and(|f| f.state == Some("stopped"));
    // The command's own result, read back from its own rendering (this process's output, never a
    // file): the outcome's typed fields.
    let outcome = out.result.as_ref().and_then(|r| {
        let doc: V = serde_json::from_str(&core::render(&APP, elevated, Some(command), Some(r), None)).ok()?;
        Out::parse(command, doc.get("result")?)
    });
    // A command that answered is done (or stopped), whatever its outcome reads as; one whose
    // answer does not read back says so (outcome_lost), never "error says why" without an error.
    let state = match (out.result.is_some(), stopped) {
        (_, true) => RunState::Stopped,
        (true, false) => RunState::Done,
        (false, false) => RunState::Failed,
    };
    let note = if out.result.is_some() && outcome.is_none() {
        Some("outcome_lost")
    } else if out.error.as_ref().is_some_and(|f| f.state == Some("deadline")) {
        Some("cut_short")
    } else {
        None
    };
    let mut end = base.clone();
    end.state = state;
    end.progress = l.progress.lock().unwrap_or_else(|e| e.into_inner()).clone();
    end.progress.phase = "ended";
    end.outcome = outcome;
    end.note = note;
    save(&end, out.error.as_ref());
    cli_runs::finish(&cfg, &id, state);
    *LIVE.lock().unwrap_or_else(|e| e.into_inner()) = None;
    drop(taken);
    Outcome { result: Some(end.json()), error: out.error }
}

/// This process's id (the command line names no process module).
fn own_pid() -> u32 {
    // SAFETY: a plain query of the calling process.
    unsafe { windows_sys::Win32::System::Threading::GetCurrentProcessId() }
}

// ---------- status, stop, runs ----------

/// A run whose copy is gone, settled: its file rewritten from its own typed fields with state
/// failed and error io `ended_unfinished`.
fn settle_dead(cfg: &cli_runs::Config, host: &RunHost, id: &str) -> Option<cli_runs::Settle> {
    let rewrite = |rf: &cli_runs::RunFile| -> cli_runs::Settled {
        let mut d = RunDoc::from_value(&rf.doc, cfg).filter(|d| d.id == id)?;
        d.state = RunState::Failed;
        let f = Failure::new("io", "The background run's process ended before it finished.").with_state("ended_unfinished");
        Some((RunState::Failed, core::render(&APP, guard::elevation(), Some(d.command), Some(&d.json()), Some(&f)).into_bytes()))
    };
    cli_runs::settle(cfg, host, id, &rewrite).ok()
}

pub fn status(arg: &OsStr, svc: &Services) -> Result<J, Failure> {
    let cfg = config(svc);
    let host = RunHost { svc };
    let mut st = cli_runs::status(&cfg, &host, arg)?;
    let mut settled = false;
    if st.stale()
        && st.run.pid.is_some()
        && let cli_runs::Source::Id(id) = &st.source
        && matches!(settle_dead(&cfg, &host, id), Some(cli_runs::Settle::Rewritten(_)))
    {
        settled = true;
        st = cli_runs::status(&cfg, &host, arg)?;
    }
    let file = if st.source == cli_runs::Source::File { st.file.clone() } else { shown_place(&st.file, svc) };
    let mut d = RunDoc::from_value(&st.run.doc, &cfg).ok_or_else(|| not_run_file(&file))?;
    d.file = file.clone();
    let error = rebuilt_error(&st.run.doc).ok_or_else(|| not_run_file(&file))?;
    let mut result = d.json();
    if st.run.ended.is_some() {
        result.set("summary", d.summary_save_lost());
    }
    if let Some(e) = error {
        result.set("error", e);
    }
    if st.stale() {
        result.set("stale", true);
    }
    if st.run.going {
        result.set("quiet_ms", st.run.quiet_ms());
    }
    if st.source == cli_runs::Source::File {
        result.set("source", "file");
    }
    if settled {
        result.set("settled", true);
    }
    Ok(result)
}

fn stop_said(state: Option<&str>) -> String {
    match state {
        Some(w) => format!("The run has ended: {w}."),
        None => "The run has ended.".to_string(),
    }
}

pub fn stop(id: &str, svc: &Services) -> Outcome<J> {
    let (cfg, host) = (config(svc), RunHost { svc });
    match cli_runs::stop(&cfg, &host, id) {
        Err(f) if f.state == Some("gone") => match settle_dead(&cfg, &host, id) {
            Some(cli_runs::Settle::Rewritten(s) | cli_runs::Settle::Ended(s)) => Outcome::ok(J::result(stop_said(Some(s.word())), vec![("id", J::from(id)), ("state", J::from(s.word())), ("settled", J::from(true))])),
            _ => Outcome::fail(f),
        },
        Err(f) => Outcome::fail(f),
        Ok(cli_runs::Asked::Answer(state)) => {
            let state = cfg.state(&state).map(RunState::word);
            Outcome::ok(J::result(stop_said(state), vec![("id", J::from(id)), ("state", J::from(state))]))
        }
        Ok(cli_runs::Asked::Ended(s)) => Outcome::ok(J::result(stop_said(Some(s.word())), vec![("id", J::from(id)), ("state", J::from(s.word()))])),
        Ok(cli_runs::Asked::NoAnswer { state, quiet_ms }) => Outcome {
            result: Some(J::result("The run was asked to stop and has not finished yet.", vec![("id", J::from(id)), ("state", J::from(state.map(RunState::word))), ("quiet_ms", J::from(quiet_ms))])),
            error: Some(Failure::new("busy", "The run was asked to stop and has not finished within 10 seconds.").with_state("not_finished")),
        },
    }
}

pub fn runs(limit: usize, svc: &Services) -> Result<J, Failure> {
    let cfg = config(svc);
    let host = RunHost { svc };
    let mut going = 0;
    let listing = cli_runs::list_checked(&cfg, &host, limit, |id, file, run, held| {
        let rewritten = run.stale(held) && run.pid.is_some() && matches!(settle_dead(&cfg, &host, id), Some(cli_runs::Settle::Rewritten(_)));
        let run = if rewritten { cli_runs::read_run(&cfg, &host, file).ok()? } else { run };
        let stale = run.stale(cli_runs::held(&cfg, id));
        let d = RunDoc::from_value(&run.doc, &cfg).filter(|d| d.id == id)?;
        going += usize::from(run.going && !stale);
        let summary = if run.ended.is_some() { d.summary_save_lost() } else { d.summary() };
        Some(obj! { "id" => id, "file" => core::lossy_os(shown_place(file, svc).as_os_str()).0, "command" => d.command, "state" => d.state.word(), "stale" => stale, "summary" => summary })
    })?;
    Ok(runs_result(listing, going))
}

/// `runs`' result from the listing. A listing that was `cut` (the runs folder held more entries
/// than one listing reads) saw only some of the runs: its total is at least that many, and the
/// runs it did not read may be newer, so the summary claims neither "no runs" nor "the newest".
pub(crate) fn runs_result(listing: cli_runs::Listing<J>, going: usize) -> J {
    let (rows, total, skipped, more, cut) = (listing.rows, listing.total, listing.skipped, listing.more, listing.cut);
    let s = if total == 1 { "" } else { "s" };
    let summary = match (total, rows.len(), cut) {
        (0, _, false) => "There are no runs.".to_string(),
        (0, _, true) => "The runs folder holds more entries than one listing reads, and none of those read is a run.".to_string(),
        (t, n, false) => format!("{t} run{s}; the newest {n} listed, {going} of them going on."),
        (t, n, true) => format!("At least {t} run{s}; the runs folder holds more entries than one listing reads, so the {n} listed may not be the newest, {going} of them going on."),
    };
    J::result(summary, vec![("runs", J::Arr(rows)), ("runs_total", J::from(total)), ("cut", J::from(cut)), ("more", J::from(more)), ("skipped", J::from(skipped))])
}
