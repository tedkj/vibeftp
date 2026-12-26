//! Persistence: sites.json + known_hosts.json (SSH host keys, FTPS certificates) in the app config dir,
//! passwords in the OS keychain (Windows Credential Manager, macOS Keychain,
//! Secret Service on Linux).
//!
//! Damage safety (VibeWare family lessons, 2026-10-20):
//! - A file that is there but cannot be read right now (another program holds it) is an error,
//!   and nothing is written over it.
//! - A *damaged* file (not JSON at all, cut short, or JSON that is not a list or an object) is
//!   never written over, and never read as an empty list. It is kept aside as `<name>.broken`
//!   (`.broken-2`, ... when an older copy is there: never replaced) and the user is told.
//!   sites.json goes aside on the first change (save or delete) and until then the site list
//!   says why it is empty; known_hosts.json goes aside on the first connect that needs it.
//!   A leading UTF-8 BOM (Notepad's "UTF-8 with BOM") is not damage.
//! - Per entry: a site or pin this build cannot read (a newer VibeFTP's protocol or pin
//!   form, a hand edit gone wrong) is not used, but never dropped and never rewritten: every save
//!   carries it through as it is, and does not make the file read-only. A readable site's fields
//!   this build does not know are kept too (`Site::extra`).
//! - Only a file that is sound JSON but not this build's shape at all (an object where the site
//!   list belongs, a list where the pins belong) is left as it is with every change refused
//!   (`AppError::Unreadable`, naming the file). There is no version marker to check yet.
//! - Every load-modify-save holds `store.lock` in the config folder, a lock across processes:
//!   two windows of this build never drop each other's sites or pins, each change lands on the
//!   newest file by site id or pin key. Nested on one thread it is taken once, never twice,
//!   however the folder is spelled.
//! - Writes go to this process's own temp file, synced, then renamed over the target.

use crate::error::{AppError, Result};
use crate::host::{Event, Host, Paths, Portable};
use crate::types::{millis, Kept, PinnedBefore, Site, SiteList};
use serde::Deserialize;
use serde_json::{Map, Value};
use std::fs;
use std::path::{Path, PathBuf};
use std::collections::HashMap;
use std::sync::{Arc, LazyLock, Mutex, OnceLock};
use std::time::SystemTime;

const SITES: &str = "sites.json";
const HOSTS: &str = "known_hosts.json";
const LOCK: &str = "store.lock";

static SERVICE: OnceLock<String> = OnceLock::new();

/// Why a portable copy has no saved password (`Paths::portable`).
pub const PORTABLE_NO_PASSWORDS: &str = "A portable copy of VibeFTP does not save passwords";

/// A portable copy's connect that needs a password (`AppError::SecretUnavailable`'s why).
pub const PORTABLE_ASKS: &str = "this portable copy does not save passwords";

/// The keychain's service name for saved passwords ("VibeFTP"). A development build pointed at a
/// test profile sets its own before anything is saved, so it never touches the real entries.
pub fn use_keychain_service(name: &str) {
    let _ = SERVICE.set(name.to_string());
}

fn service() -> &'static str {
    SERVICE.get().map(String::as_str).unwrap_or("VibeFTP")
}

/// Live checks of the command line only (feature `dev-keychain`, which only VibeFTP's
/// `dev-hooks` builds switch on; never in a shipped build): every secret is read from a plain
/// file `<dir>\<service>\<site id>` instead of Windows' Credential Manager, and nothing can be
/// saved or deleted there. Called before any secret is touched. True when the keychain now is
/// that store (the caller refuses to go on otherwise).
#[cfg(feature = "dev-keychain")]
pub fn use_file_keychain(dir: &Path) -> bool {
    use keyring_core::api::{CredentialApi, CredentialStore, CredentialStoreApi};
    use std::collections::HashMap;
    const VENDOR: &str = "vibeftp dev file keychain";
    #[derive(Debug)]
    struct Files(PathBuf);
    #[derive(Debug)]
    struct File(Option<PathBuf>, String, String);
    impl CredentialApi for File {
        fn set_secret(&self, _: &[u8]) -> keyring_core::Result<()> {
            Err(keyring_core::Error::NotSupportedByStore("the dev keychain is read-only".into()))
        }
        fn get_secret(&self) -> keyring_core::Result<Vec<u8>> {
            // A site id that is not one plain name is no file of this store.
            match self.0.as_ref().map(fs::read) {
                Some(Ok(b)) => Ok(b),
                _ => Err(keyring_core::Error::NoEntry),
            }
        }
        fn delete_credential(&self) -> keyring_core::Result<()> {
            Err(keyring_core::Error::NotSupportedByStore("the dev keychain is read-only".into()))
        }
        fn get_credential(&self) -> keyring_core::Result<Option<Arc<keyring_core::Credential>>> {
            Ok(None)
        }
        fn get_specifiers(&self) -> Option<(String, String)> {
            Some((self.1.clone(), self.2.clone()))
        }
        fn as_any(&self) -> &dyn std::any::Any {
            self
        }
    }
    impl CredentialStoreApi for Files {
        fn vendor(&self) -> String {
            VENDOR.into()
        }
        fn id(&self) -> String {
            self.0.display().to_string()
        }
        fn build(&self, service: &str, user: &str, _: Option<&HashMap<&str, &str>>) -> keyring_core::Result<keyring_core::Entry> {
            let plain = |s: &str| !s.is_empty() && s.len() <= 200 && s.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.')) && s != "." && s != "..";
            let path = (plain(service) && plain(user)).then(|| self.0.join(service).join(user));
            Ok(keyring_core::Entry::new_with_credential(Arc::new(File(path, service.into(), user.into()))))
        }
        fn as_any(&self) -> &dyn std::any::Any {
            self
        }
    }
    // The platform store is set up first (keyring's own, once), then replaced: keyring never
    // sets it again.
    let _ = keyring::Entry::store_status();
    let store: Arc<CredentialStore> = Arc::new(Files(dir.to_path_buf()));
    keyring_core::set_default_store(store);
    keyring_core::get_default_store().is_some_and(|s| s.vendor() == VENDOR)
}

/// What an edit or delete of a site that is only there as an entry this build cannot read gets.
pub const UNREADABLE_SITE: &str = "That site was changed in a way this VibeFTP can't read (by a newer VibeFTP, or a hand edit); it is kept as it is";

const SITES_LOCKED: &str = "no site can be saved or deleted";
const PINS_LOCKED: &str = "no host key or certificate can be trusted or forgotten";

/// What a JSON file holds.
enum Read {
    Missing,
    /// Sound JSON: a list or an object.
    Value(Value),
    /// Damaged: not JSON (or not UTF-8, or cut short), or JSON that is not a list or an object.
    Damaged(String),
}

/// A file that is there but cannot be read right now is an error: nothing may be written over it.
fn read_json(path: &Path) -> Result<Read> {
    match fs::read(path) {
        Ok(b) => Ok(classify(&b)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Read::Missing),
        Err(e) => Err(AppError::Msg(format!("{} cannot be read right now ({e}); nothing was changed", file_name(path)))),
    }
}

/// A JSON file's text as UTF-8: a leading UTF-8 BOM is read past (Notepad's "UTF-8 with BOM"),
/// a UTF-16 one decoded (its "UTF-16 LE" / "UTF-16 BE"; an odd last byte is
/// dropped, a lone surrogate becomes U+FFFD). Anything else is taken as it is.
fn utf8(bytes: &[u8]) -> std::borrow::Cow<'_, [u8]> {
    let utf16 = |b: &[u8], unit: fn([u8; 2]) -> u16| {
        let units: Vec<u16> = b.as_chunks::<2>().0.iter().map(|c| unit([c[0], c[1]])).collect();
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

/// Damaged means "not JSON at all", never "not what this build expects". A
/// BOM is read past, a UTF-16 file decoded (`utf8`): neither is damage.
fn classify(bytes: &[u8]) -> Read {
    match serde_json::from_slice::<Value>(&utf8(bytes)) {
        Ok(v) if v.is_array() || v.is_object() => Read::Value(v),
        Ok(_) => Read::Damaged("not a JSON list or object".into()),
        Err(e) => Read::Damaged(e.to_string()),
    }
}

/// A file this build cannot read at all: it stays as it is, every change is refused,
/// and the error names it.
fn unreadable(path: &Path, what: &str) -> AppError {
    AppError::Unreadable {
        text: format!(
            "{} is not in a form this VibeFTP can read. It is left as it is, and {what} until it is moved away (VibeFTP then starts a new one).",
            path.display()
        ),
        path: path.to_string_lossy().into_owned(),
    }
}

/// The sites of a list that this build can read, and the entries it cannot, as they are.
fn split_sites(v: Value, path: &Path) -> Result<(Vec<Site>, Vec<Value>)> {
    let Value::Array(items) = v else { return Err(unreadable(path, SITES_LOCKED)) };
    let (mut sites, mut kept) = (Vec::new(), Vec::new());
    for item in items {
        match Site::deserialize(&item) {
            Ok(s) => sites.push(s),
            Err(_) => kept.push(item),
        }
    }
    Ok((sites, kept))
}

/// The id an entry this build cannot read carries, if any.
fn entry_id(v: &Value) -> Option<&str> {
    v.get("id").and_then(Value::as_str)
}

/// The reentrancy guard's key for a folder: the folder itself, not its spelling (a Windows path
/// in another case is the same folder, and its `store.lock` the same lock).
fn lock_key(dir: &Path) -> PathBuf {
    let p = fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
    if cfg!(windows) { PathBuf::from(p.to_string_lossy().to_lowercase()) } else { p }
}

thread_local! {
    /// Config folders (`lock_key`) whose `store.lock` this thread holds (a nested `transact`
    /// must not wait on its own lock: on Windows that never returns).
    static HELD: std::cell::RefCell<Vec<PathBuf>> = const { std::cell::RefCell::new(Vec::new()) };
}

/// A read-only portable copy's changes, by file: what its window saved, read back instead of the
/// file until it closes. Nothing here is ever written to disk.
static MEMORY: LazyLock<Mutex<HashMap<PathBuf, String>>> = LazyLock::new(Default::default);

/// One change at a time on a read-only portable copy's files in memory (it has no lock file to
/// take), nested on one thread as `locked` is.
static MEMORY_TURN: Mutex<()> = Mutex::new(());

struct Held(PathBuf);

impl Drop for Held {
    fn drop(&mut self) {
        HELD.with(|h| {
            let mut h = h.borrow_mut();
            if let Some(i) = h.iter().rposition(|d| *d == self.0) {
                h.remove(i);
            }
        });
    }
}

// Keep lock setup separate from the many different transaction closures. The tuple
// drops Held before the lock itself. A nested transaction borrows the outer lock.
#[inline(never)]
fn take_lock<L>(dir: &Path, acquire: fn(&Path) -> Result<L>) -> Result<Option<(Held, L)>> {
    let key = lock_key(dir);
    if HELD.with(|h| h.borrow().contains(&key)) {
        return Ok(None);
    }
    let lock = acquire(dir)?;
    HELD.with(|h| h.borrow_mut().push(key.clone()));
    Ok(Some((Held(key), lock)))
}

fn in_memory<T>(dir: &Path, f: impl FnOnce() -> Result<T>) -> Result<T> {
    let _held = take_lock(dir, |_| Ok(MEMORY_TURN.lock().unwrap_or_else(|e| e.into_inner())))?;
    f()
}

/// Run `f` holding `store.lock` in `dir` (a lock across processes, released when `f` returns).
/// Nested on the same thread it runs `f` under the lock already held. prefs.json, next to
/// sites.json, takes the same lock for its read-modify-write.
pub fn locked<T>(dir: &Path, f: impl FnOnce() -> Result<T>) -> Result<T> {
    let _held = take_lock(dir, |dir| {
        let lock = fs::OpenOptions::new().create(true).truncate(false).write(true).open(dir.join(LOCK))?;
        lock.lock()?;
        Ok(lock)
    })?;
    f()
}

fn file_name(path: &Path) -> String {
    path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default()
}

fn absent(path: &Path) -> bool {
    matches!(fs::symlink_metadata(path), Err(e) if e.kind() == std::io::ErrorKind::NotFound)
}

/// Where a damaged file is kept: `<name>.broken`, or `.broken-2`, `-3`, ... next to an older copy.
pub fn broken_path(path: &Path) -> PathBuf {
    let name = file_name(path);
    (1..)
        .map(|n| path.with_file_name(if n == 1 { format!("{name}.broken") } else { format!("{name}.broken-{n}") }))
        .find(|p| absent(p))
        .expect("a free name")
}

/// The kept copies of `name` in `dir` (`<name>.broken`, `.broken-2`, ...), newest first, with
/// when each was set aside. A folder that cannot be listed right now is an error, never "no
/// copies".
fn kept_copies_of(dir: &Path, name: &str) -> Result<Vec<(SystemTime, PathBuf)>> {
    let stem = format!("{name}.broken");
    let ours = |n: &str| {
        n.strip_prefix(&stem).is_some_and(|rest| {
            rest.is_empty() || rest.strip_prefix('-').is_some_and(|d| !d.is_empty() && d.bytes().all(|b| b.is_ascii_digit()))
        })
    };
    let mut v: Vec<(SystemTime, PathBuf)> = fs::read_dir(dir)?
        .flatten()
        .filter(|e| ours(&e.file_name().to_string_lossy()))
        .map(|e| (e.metadata().and_then(|m| m.modified()).unwrap_or(SystemTime::UNIX_EPOCH), e.path()))
        .collect();
    v.sort_by_key(|k| std::cmp::Reverse(k.0));
    Ok(v)
}

/// What the notice about a kept copy of `name` says.
/// What the notice says when a damaged file could not be set aside because this copy writes
/// nothing (`Store::keep_aside` on a read-only portable copy).
/// `link`: the data folder that is a link, when that is why (the folder may be writable).
fn left_text(name: &str, link: Option<&Path>) -> String {
    let why = link.map_or_else(|| "This copy's folder cannot be written".to_string(), crate::host::link_text);
    if name == SITES {
        format!("sites.json is damaged. {why}, so the file stays as it is and the site list starts empty in this window.")
    } else {
        format!("known_hosts.json is damaged. {why}, so the file stays as it is. The host keys and certificates you trusted are not known in this window: VibeFTP asks again on each server's connect, so check each fingerprint with the server's owner.")
    }
}

fn aside_text(name: &str, kept: &str) -> String {
    if name == SITES {
        format!("sites.json was damaged and is kept as {kept}. The site list starts over from here; the sites you had are in that file.")
    } else {
        format!(
            "known_hosts.json was damaged and is kept as {kept}. The host keys and certificates you trusted are not known any more: VibeFTP asks again on each server's next connect, so check each fingerprint with the server's owner."
        )
    }
}

/// What a kept copy of a damaged known_hosts.json says about one pin key.
#[derive(Debug, PartialEq)]
enum InCopy {
    /// It names the key: with the pin, when that can be read out of it.
    Named(Option<String>),
    /// It names other keys, not this one.
    Others,
    /// No key can be read out of it at all (zero-filled, cut short in its first key, an
    /// encoding it does not say): this server may have been in it.
    Nothing,
}

/// What a kept copy says about pin `key`. A copy that parses is read as JSON. Otherwise it is
/// searched as text (UTF-16 decoded, `utf8`) for the exact key, quotes included:
/// followed by `:` it is the key, with the pin when a string follows; at the very end of the
/// text (cut right after it) it is the key too, pin unknown; followed by anything else
/// it is a value (a newer build's pin naming the host), not the key.
fn pin_in_copy(bytes: &[u8], key: &str) -> InCopy {
    if let Read::Value(v) = classify(bytes) {
        return match v.get(key) {
            Some(pin) => InCopy::Named(pin.as_str().map(String::from)),
            None => InCopy::Others,
        };
    }
    let bytes = utf8(bytes);
    let text = String::from_utf8_lossy(&bytes);
    let needle = format!("\"{key}\"");
    let mut from = 0;
    while let Some(i) = text[from..].find(&needle) {
        from += i + needle.len();
        let rest = text[from..].trim_start_matches(|c: char| c.is_whitespace() || c == '\0');
        if let Some(value) = rest.strip_prefix(':') {
            let pin = value.trim_start().strip_prefix('"').and_then(|v| v.find('"').map(|end| v[..end].to_string()));
            return InCopy::Named(pin);
        }
        if rest.is_empty() {
            return InCopy::Named(None);
        }
    }
    if names_a_key(&text) { InCopy::Others } else { InCopy::Nothing }
}

/// Whether `text` holds any `"...":` pair (a pin key, read or not).
fn names_a_key(text: &str) -> bool {
    let mut rest = text;
    while let Some(open) = rest.find('"') {
        let after = &rest[open + 1..];
        let Some(close) = after.find('"') else { return false };
        let tail = &after[close + 1..];
        if close > 0 && tail.trim_start().starts_with(':') {
            return true;
        }
        rest = tail;
    }
    false
}

/// How long a kept pin copy that no key can be read out of puts its line on every
/// first-connection prompt.
const UNREAD_COPY_WARNS: std::time::Duration = std::time::Duration::from_secs(30 * 24 * 3600);

pub struct Store {
    dir: PathBuf,
    /// Where a file set aside is reported (a notice the user dismisses), besides the log.
    host: Option<Arc<dyn Host>>,
    /// A portable copy's (`Paths::portable`): no password saved, paths on its drive kept as
    /// `?:\`, and on a folder that cannot be written, changes kept in memory.
    portable: Option<Portable>,
}

/// The sites a change starts from (inside `transact`).
pub struct ForChange {
    pub sites: Vec<Site>,
    /// The entries this build cannot read, as they are: `save_sites` writes them back unchanged.
    pub kept: Vec<Value>,
    /// sites.json was damaged and this call kept it aside as this file (named): the change
    /// starts a new list, so a site that was only in the damaged file is not in it.
    pub set_aside: Option<String>,
}

impl ForChange {
    /// Whether `id` is taken, by a site or by an entry this build cannot read (it names that
    /// entry's password).
    pub fn id_taken(&self, id: &str) -> bool {
        self.sites.iter().any(|s| s.id == id) || self.kept.iter().any(|v| entry_id(v) == Some(id))
    }

    /// Site `id`'s password is gone: an entry this build cannot read with the same id (a
    /// duplicate a sync tool's merge or a hand edit left) no longer claims one. The readable
    /// site owns the keychain entry; the duplicate is kept, with only `has_password`
    /// changed.
    /// Whether that changed anything.
    pub fn password_gone(&mut self, id: &str) -> bool {
        let mut changed = false;
        for v in self.kept.iter_mut().filter(|v| entry_id(v) == Some(id)) {
            if let Some(has) = v.get_mut("has_password").filter(|h| **h == Value::Bool(true)) {
                *has = Value::Bool(false);
                changed = true;
            }
        }
        changed
    }

    /// What an edit or delete of site `id` that is not in `sites` says.
    pub fn missing(&self, id: &str) -> AppError {
        AppError::Msg(match &self.set_aside {
            // A read-only copy leaves the damaged file under its own name (`Store::keep_aside`).
            Some(kept) if kept == SITES => "Your sites file is damaged and could not be set aside because this copy is read-only; this site is not in the list in this window".into(),
            Some(kept) => format!("Your sites file was damaged and kept as {kept}; this site is not in the new list"),
            None if self.kept.iter().any(|v| entry_id(v) == Some(id)) => UNREADABLE_SITE.into(),
            None => "That site no longer exists".into(),
        })
    }
}

impl Store {
    /// `dir`: the app config folder (`Paths::config`).
    pub fn new(dir: &Path) -> Result<Self> {
        fs::create_dir_all(dir)?;
        Ok(Store { dir: dir.to_path_buf(), host: None, portable: None })
    }

    /// The store of these folders. An installed copy's config folder is made now (`new`); a
    /// portable copy's only by its first write, so a copy that only reads leaves nothing behind.
    pub fn at(paths: &Paths) -> Result<Self> {
        match &paths.portable {
            None => Self::new(&paths.config),
            Some(p) => Ok(Store { dir: paths.config.clone(), host: None, portable: Some(p.clone()) }),
        }
    }

    /// A portable copy on a folder that cannot be written: changes go to memory, never to disk.
    fn in_memory(&self) -> bool {
        self.portable.as_ref().is_some_and(|p| p.read_only)
    }

    /// A JSON file of this store: what this window changed in memory (a read-only portable copy),
    /// else the file.
    fn read(&self, path: &Path) -> Result<Read> {
        if self.in_memory()
            && let Some(body) = MEMORY.lock().unwrap().get(path)
        {
            return Ok(classify(body.as_bytes()));
        }
        read_json(path)
    }

    /// A site as this copy uses it: its local paths on the stick's own drive resolved.
    fn split(&self, v: Value, path: &Path) -> Result<(Vec<Site>, Vec<Value>)> {
        let (mut sites, kept) = split_sites(v, path)?;
        if let Some(p) = &self.portable {
            for s in &mut sites {
                Portable::site_paths(s, |x| p.resolve(x));
            }
        }
        Ok((sites, kept))
    }

    /// Report files set aside to `host` too (`Event::Notice`), not only to the log.
    pub fn reporting(mut self, host: Arc<dyn Host>) -> Self {
        self.host = Some(host);
        self
    }

    /// Run a load-modify-save holding the lock across processes (released when it returns).
    /// Nested on one thread, the lock is taken once.
    pub fn transact<T>(&self, f: impl FnOnce() -> Result<T>) -> Result<T> {
        if self.in_memory() {
            return in_memory(&self.dir, f);
        }
        if self.portable.is_some() {
            fs::create_dir_all(&self.dir)?; // a portable copy's first write makes its folder
        }
        locked(&self.dir, f)
    }

    fn tell(&self, text: String, path: String) {
        if let Some(h) = &self.host {
            h.emit(Event::Notice { text, path: Some(path) });
        }
    }

    /// Move a damaged file aside (never over an older copy) and say so: in the log, and to the
    /// user as a notice that stays until dismissed. The kept copy's
    /// modified time becomes the moment it was set aside.
    fn keep_aside(&self, name: &str) -> Result<PathBuf> {
        let p = self.dir.join(name);
        // A copy that writes nothing moves nothing: the damaged file stays where it is and under
        // its own name, and this window goes on from an empty one in memory (a locked stick
        // could not rename it; a data folder that is a link must not be renamed through).
        if self.in_memory() {
            MEMORY.lock().unwrap().insert(p.clone(), if name == SITES { "[]" } else { "{}" }.to_string());
            log::warn!(target: "vibeftp", "{name} is damaged and stays as it is: this copy's folder cannot be written");
            self.tell(left_text(name, self.portable.as_ref().and_then(|x| x.link.as_deref())), p.to_string_lossy().into_owned());
            return Ok(p);
        }
        let to = broken_path(&p);
        fs::rename(&p, &to).map_err(|e| AppError::Msg(format!("{name} is damaged and could not be set aside ({e}); nothing was changed")))?;
        let _ = fs::OpenOptions::new().write(true).open(&to).and_then(|f| f.set_modified(SystemTime::now()));
        log::warn!(target: "vibeftp", "{name} was damaged and is kept as {}", to.display());
        self.tell(aside_text(name, &file_name(&to)), to.to_string_lossy().into_owned());
        Ok(to)
    }

    /// Every kept copy of a damaged sites.json or known_hosts.json in the config folder, with
    /// what its notice says: a window that did not set it aside tells about it too. A
    /// folder that cannot be listed right now is an error.
    pub fn kept_copies(&self) -> Result<Vec<Kept>> {
        let mut all = Vec::new();
        for name in [SITES, HOSTS] {
            for (_, p) in kept_copies_of(&self.dir, name)? {
                let kept = file_name(&p);
                all.push(Kept { text: aside_text(name, &kept), name: kept, path: p.to_string_lossy().into_owned() });
            }
        }
        Ok(all)
    }

    /// The saved sites (not inside `transact`), and how many entries this build cannot read. A
    /// damaged file is an error that says why the list is empty; it stays as it is until the
    /// first change keeps it aside. A file that is not a list is `AppError::Unreadable`.
    pub fn load_sites(&self) -> Result<SiteList> {
        let p = self.dir.join(SITES);
        // (A portable copy's folder that is not there yet holds no temp file either.)
        if absent(&p) && self.dir.is_dir() {
            // Looked again under the lock: another window's first save may have landed while
            // this one waited, and a stale temp file must never go over it.
            self.transact(|| {
                if absent(&p) {
                    self.recover_tmp();
                }
                Ok(())
            })?;
        }
        match self.read(&p)? {
            Read::Missing => Ok(SiteList::default()),
            Read::Value(v) => {
                let (sites, kept) = self.split(v, &p)?;
                if !kept.is_empty() {
                    log::warn!(
                        target: "vibeftp",
                        "sites.json: {} of its {} entries are not in a form this VibeFTP can read; they are kept as they are",
                        kept.len(),
                        kept.len() + sites.len()
                    );
                }
                Ok(SiteList { sites, unreadable: kept.len() })
            }
            // A read-only copy moves nothing, so it never promises a kept copy.
            Read::Damaged(why) if self.in_memory() => Err(AppError::Msg(format!(
                "sites.json is damaged ({why}). It could not be set aside because this copy is read-only, so it stays as it is and the site list starts empty in this window"
            ))),
            Read::Damaged(why) => Err(AppError::Msg(format!(
                "sites.json is damaged ({why}). It stays as it is for now; the next site you save or delete starts a new list, and the old file is kept as sites.json.broken"
            ))),
        }
    }

    /// The sites to change (inside `transact`): a damaged file is kept aside first and the
    /// change starts a new list, never written over the old one. Entries this build cannot
    /// read come along as they are; a file that is not a list is never changed.
    pub fn sites_for_change(&self) -> Result<ForChange> {
        let p = self.dir.join(SITES);
        Ok(match self.read_sites_locked()? {
            Read::Missing => ForChange { sites: vec![], kept: vec![], set_aside: None },
            Read::Value(v) => {
                let (sites, kept) = self.split(v, &p)?;
                ForChange { sites, kept, set_aside: None }
            }
            Read::Damaged(_) => {
                let to = self.keep_aside(SITES)?;
                ForChange { sites: vec![], kept: vec![], set_aside: Some(file_name(&to)) }
            }
        })
    }

    /// The sites as they are (inside `transact`), `None` when there are none or the file is
    /// damaged or not a list: for the automatic updates (last folders), which never move a
    /// damaged file.
    pub fn sites_if_sound(&self) -> Result<Option<ForChange>> {
        Ok(match self.read_sites_locked()? {
            Read::Value(v @ Value::Array(_)) => {
                let (sites, kept) = self.split(v, &self.dir.join(SITES))?;
                Some(ForChange { sites, kept, set_aside: None })
            }
            _ => None,
        })
    }

    /// Inside `transact`.
    fn read_sites_locked(&self) -> Result<Read> {
        let p = self.dir.join(SITES);
        if absent(&p) {
            self.recover_tmp();
        }
        self.read(&p)
    }

    /// A crash between the first temp write and its rename leaves the data in a temp file: the
    /// newest one that parses becomes sites.json (only while there is none).
    fn recover_tmp(&self) {
        // A copy that writes nothing renames nothing either.
        if self.in_memory() {
            return;
        }
        let Ok(rd) = fs::read_dir(&self.dir) else { return };
        let mut tmps: Vec<(SystemTime, PathBuf)> = rd
            .flatten()
            .filter(|e| {
                let n = e.file_name().to_string_lossy().into_owned();
                n.starts_with("sites.json.") && n.ends_with(".tmp")
            })
            .map(|e| (e.metadata().and_then(|m| m.modified()).unwrap_or(std::time::UNIX_EPOCH), e.path()))
            .collect();
        tmps.sort();
        for (_, tmp) in tmps.into_iter().rev() {
            if matches!(read_json(&tmp), Ok(Read::Value(Value::Array(_)))) && fs::rename(&tmp, self.dir.join(SITES)).is_ok() {
                return;
            }
        }
    }

    /// The sites, then the entries this build cannot read, unchanged. Written straight
    /// from the structs, so a site's fields keep their order in the file (`id`, `name` first;
    /// fields this build does not know last), not sorted by name.
    pub fn save_sites(&self, c: &ForChange) -> Result<()> {
        #[derive(serde::Serialize)]
        #[serde(untagged)]
        enum Item<'a> {
            Site(&'a Site),
            Kept(&'a Value),
        }
        // A portable copy keeps the paths on its own drive as ?:\ (they follow the stick).
        let kept_paths: Vec<Site>;
        let sites = match &self.portable {
            Some(p) => {
                kept_paths = c.sites.iter().cloned().map(|mut s| {
                    Portable::site_paths(&mut s, |x| p.keep(x));
                    s
                }).collect();
                &kept_paths
            }
            None => &c.sites,
        };
        let all: Vec<Item> = sites.iter().map(Item::Site).chain(c.kept.iter().map(Item::Kept)).collect();
        self.write_atomic(SITES, &serde_json::to_string_pretty(&all)?)
    }

    /// Write to this process's own sibling temp file and rename it over the target, so a crash
    /// mid-write never leaves a half-written JSON file behind, and another process writing at
    /// the same moment never writes into it.
    fn write_atomic(&self, name: &str, body: &str) -> Result<()> {
        use std::io::Write;
        let target = self.dir.join(name);
        if self.in_memory() {
            MEMORY.lock().unwrap().insert(target, body.to_string());
            return Ok(());
        }
        let tmp = self.dir.join(format!("{name}.{}.tmp", std::process::id()));
        let written = (|| -> std::io::Result<()> {
            let mut f = fs::File::create(&tmp)?;
            f.write_all(body.as_bytes())?;
            f.sync_all()
        })();
        if let Err(e) = written {
            let _ = fs::remove_file(&tmp);
            return Err(e.into());
        }
        // rename replaces on every platform we build for; a scanner holding the
        // file open is the only usual reason it fails, so retry briefly rather
        // than delete the target (which could lose the data if the retry failed).
        let mut last = None;
        for _ in 0..10 {
            match fs::rename(&tmp, &target) {
                Ok(()) => return Ok(()),
                Err(e) => {
                    last = Some(e);
                    std::thread::sleep(std::time::Duration::from_millis(25));
                }
            }
        }
        let _ = fs::remove_file(&tmp);
        Err(last.expect("rename attempted").into())
    }

    /// The pins as the file holds them: a pin this build reads is a string, any other value is
    /// another build's and is left alone. A damaged pin file is never "no pins" behind
    /// the user's back: it is kept aside (a notice says so). A file that is not an object of
    /// pins reads as none, is left as it is, and the user is told.
    fn load_hosts(&self) -> Result<Map<String, Value>> {
        let p = self.dir.join(HOSTS);
        match self.read(&p)? {
            Read::Missing => Ok(Map::new()),
            Read::Value(Value::Object(m)) => Ok(m),
            Read::Value(_) => {
                if let AppError::Unreadable { text, path } = unreadable(&p, PINS_LOCKED) {
                    log::warn!(target: "vibeftp", "{text}");
                    self.tell(text, path);
                }
                Ok(Map::new())
            }
            Read::Damaged(_) => self.transact(|| {
                // Another process may have set it aside (or mended it) meanwhile.
                Ok(match self.read(&p)? {
                    Read::Damaged(_) => {
                        self.keep_aside(HOSTS)?;
                        Map::new()
                    }
                    Read::Value(Value::Object(m)) => m,
                    _ => Map::new(),
                })
            }),
        }
    }

    fn pin(&self, key: &str) -> Result<Option<String>> {
        Ok(self.load_hosts()?.get(key).and_then(Value::as_str).map(String::from))
    }

    /// Whether the host or certificate pinned as `key` was pinned in a kept copy of a damaged
    /// known_hosts.json, and is not pinned now: only then does a first-connection prompt say
    /// the server was trusted before. Newest kept copy first. When no copy names
    /// it but one set aside in the last 30 days holds no readable key at all, any server may
    /// have been in that one: `named: false`, the prompt's general line.
    pub fn pinned_before(&self, key: &str) -> Option<PinnedBefore> {
        if let Ok(Read::Value(Value::Object(m))) = self.read(&self.dir.join(HOSTS))
            && m.contains_key(key)
        {
            return None; // trusted again since
        }
        let mut unread = None;
        for (at, p) in kept_copies_of(&self.dir, HOSTS).unwrap_or_default() {
            let Ok(bytes) = fs::read(&p) else { continue };
            let found = |pin, named| Some(PinnedBefore { file: file_name(&p), at: millis(at), pin, named });
            match pin_in_copy(&bytes, key) {
                InCopy::Named(pin) => return found(pin, true),
                InCopy::Others => {}
                InCopy::Nothing => {
                    let recent = SystemTime::now().duration_since(at).map_or(true, |age| age < UNREAD_COPY_WARNS);
                    if unread.is_none() && recent {
                        unread = found(None, false);
                    }
                }
            }
        }
        unread
    }

    /// One pin changed on the newest file, under the lock. `f` returns false to leave it as is.
    fn change_hosts(&self, f: impl FnOnce(&mut Map<String, Value>) -> Result<bool>) -> Result<()> {
        let p = self.dir.join(HOSTS);
        self.transact(|| {
            let mut hosts = match self.read(&p)? {
                Read::Missing => Map::new(),
                Read::Value(Value::Object(m)) => m,
                Read::Value(_) => return Err(unreadable(&p, PINS_LOCKED)),
                Read::Damaged(_) => {
                    self.keep_aside(HOSTS)?;
                    Map::new()
                }
            };
            if f(&mut hosts)? { self.write_atomic(HOSTS, &serde_json::to_string_pretty(&hosts)?) } else { Ok(()) }
        })
    }

    /// A pin that is another build's (not a string) is never replaced or removed.
    fn own(hosts: &Map<String, Value>, key: &str) -> Result<()> {
        match hosts.get(key) {
            Some(v) if !v.is_string() => Err(AppError::Msg(format!(
                "The saved entry for {key} in known_hosts.json is in a form this VibeFTP can't read (a newer VibeFTP wrote it); it is kept as it is"
            ))),
            _ => Ok(()),
        }
    }

    fn set_pin(&self, key: String, value: &str) -> Result<()> {
        self.change_hosts(|h| {
            Self::own(h, &key)?;
            h.insert(key, Value::String(value.to_string()));
            Ok(true)
        })
    }

    /// A pin is `"<key algorithm> SHA256:…"`, or a bare `"SHA256:…"` from older versions.
    pub fn known_host(&self, host: &str, port: u16) -> Result<Option<String>> {
        self.pin(&format!("{host}:{port}"))
    }

    pub fn remember_host(&self, host: &str, port: u16, fingerprint: &str) -> Result<()> {
        self.set_pin(format!("{host}:{port}"), fingerprint)
    }

    /// Replace a pin with the same key's fuller entry, only if it is still `old` (the user
    /// may have trusted another key meanwhile).
    pub fn upgrade_host(&self, host: &str, port: u16, old: &str, new: &str) -> Result<()> {
        self.change_hosts(|h| {
            Ok(match h.get_mut(&format!("{host}:{port}")) {
                Some(Value::String(v)) if v == old => {
                    *v = new.to_string();
                    true
                }
                _ => false,
            })
        })
    }

    /// FTPS certificate pins live in the same file under their own key, so an SSH pin for the
    /// same host and port is never compared with a certificate (values: `SHA256:…`).
    pub fn known_cert(&self, host: &str, port: u16) -> Result<Option<String>> {
        self.pin(&format!("ftps:{host}:{port}"))
    }

    pub fn remember_cert(&self, host: &str, port: u16, fingerprint: &str) -> Result<()> {
        self.set_pin(format!("ftps:{host}:{port}"), fingerprint)
    }

    /// `Ok(None)`: nothing stored. A keychain that cannot be read is an error, never "no
    /// password": an empty one would go to the server as a failed login.
    pub fn get_password(&self, site_id: &str) -> Result<Option<String>> {
        if self.portable.is_some() {
            return Ok(None); // a portable copy never reads Credential Manager: the window asks
        }
        match keyring::Entry::new(service(), site_id).and_then(|e| e.get_password()) {
            Ok(p) => Ok(Some(p)),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(e) => {
                log::warn!(target: "vibeftp", "Keychain read failed for {site_id}: {e}");
                Err(e.into())
            }
        }
    }

    pub fn set_password(&self, site_id: &str, password: &str) -> Result<()> {
        if self.portable.is_some() {
            return Err(AppError::Msg(format!("{PORTABLE_NO_PASSWORDS}; VibeFTP asks for it when you connect")));
        }
        keyring::Entry::new(service(), site_id)?.set_password(password)?;
        Ok(())
    }

    /// Nothing stored counts as removed; a store that refuses to delete does not.
    pub fn delete_password(&self, site_id: &str) -> Result<()> {
        if self.portable.is_some() {
            return Ok(()); // nothing of a portable copy's is in Credential Manager
        }
        match keyring::Entry::new(service(), site_id)?.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(e) => Err(e.into()),
        }
    }
}
