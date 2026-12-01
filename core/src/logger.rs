//! Forwards protocol-level log lines to the UI as `Event::Log`.
//! FTP control traffic comes from suppaftp's trace logs; SFTP ops are logged
//! by our own code under the `vibeftp` target.

use crate::host::{Event, Host};
use crate::types::LogLine;
use std::sync::{Arc, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

static HOST: OnceLock<Arc<dyn Host>> = OnceLock::new();

/// The secrets live sessions sent to a server (a login password, a key's passphrase), each kept
/// with its percent- and base64-encoded forms under the session it belongs to: masked in every log
/// line (`Forwarder`) and in every error text the engine gives (`AppError`'s Display), so a server
/// that repeats what it was sent (in a banner, a reply, an error) never puts the secret into the
/// window's log panel, a toast, or the command line's output. Always on. A session's secrets go
/// when it ends (`forget`), a failed login's a minute later (`linger`: its error is shown first);
/// every copy is zeroed when it goes.
static SECRETS: std::sync::Mutex<Vec<Secret>> = std::sync::Mutex::new(Vec::new());
/// At most this many sessions' secrets at once (the oldest go first).
const SECRETS_KEPT: usize = 64;
/// Shorter secrets are not masked at all (one or two characters would cut every word they are in).
const SECRET_MIN: usize = 3;
/// A secret shorter than this is masked only as a whole token (bounded by what is not a letter or a
/// digit), so a short common password does not eat ordinary words.
const SECRET_TOKEN_BELOW: usize = 4;

/// A copy of a secret, zeroed when dropped.
struct Wiped(String);

impl Drop for Wiped {
    fn drop(&mut self) {
        // SAFETY: zero bytes are valid UTF-8; the string is dropped right after.
        unsafe { self.0.as_bytes_mut() }.fill(0);
    }
}

/// One session's secret and its encoded forms.
struct Secret {
    owner: String,
    forms: Vec<Wiped>,
    /// Masked as whole tokens only (`SECRET_TOKEN_BELOW`).
    token: bool,
    /// Kept until then (a failed login's), else for as long as its session lives.
    until: Option<std::time::Instant>,
}

fn secrets() -> std::sync::MutexGuard<'static, Vec<Secret>> {
    let mut s = SECRETS.lock().unwrap_or_else(|e| e.into_inner());
    let now = std::time::Instant::now();
    s.retain(|x| x.until.is_none_or(|u| u > now));
    s
}

/// Remember a secret session `owner` is about to send to a server, so every later log line and
/// error text masks it until `forget(owner)`.
pub fn hide(owner: &str, secret: &str) {
    let n = secret.chars().count();
    if n < SECRET_MIN {
        return;
    }
    let mut forms: Vec<String> = Vec::new();
    for f in [secret.to_string(), percent(secret, false), percent(secret, true), base64(secret.as_bytes())] {
        if !forms.contains(&f) {
            forms.push(f);
        }
    }
    let mut s = secrets();
    s.push(Secret { owner: owner.to_string(), forms: forms.into_iter().map(Wiped).collect(), token: n < SECRET_TOKEN_BELOW, until: None });
    keep_cap(&mut s);
}

/// Past `SECRETS_KEPT`, the oldest LINGERING secrets go first (a session already ended, kept only
/// for late replies), a live session's only when none lingers.
fn keep_cap(s: &mut Vec<Secret>) {
    while s.len() > SECRETS_KEPT {
        let i = s.iter().position(|x| x.until.is_some()).unwrap_or(0);
        s.remove(i);
    }
}

/// Lingering secrets whose minute is over go now (zeroed), not only at the next log line or error
/// text: the window asks every second (its sampling tick), so an idle window does not keep a
/// disconnected session's password past its minute.
pub fn expire() {
    drop(secrets());
}

/// Session `owner` ended: its secrets go (zeroed).
pub fn forget(owner: &str) {
    secrets().retain(|x| x.owner != owner);
}

/// Session `owner`'s login failed: its secrets are kept for `for_` more (the error that says so is
/// shown first), then go.
pub fn linger(owner: &str, for_: std::time::Duration) {
    let until = std::time::Instant::now() + for_;
    for x in secrets().iter_mut().filter(|x| x.owner == owner) {
        x.until = Some(until);
    }
}

/// How much of a line is never masked: a protocol line's `< ` or `> `, then a server reply's
/// three-digit code and its separator (`230 `, `211-`): a secret that happens to be `230` must not
/// hide that the login succeeded.
fn head_len(text: &str) -> usize {
    let b = text.as_bytes();
    let mut at = if b.len() >= 2 && matches!(b[0], b'<' | b'>') && b[1] == b' ' { 2 } else { 0 };
    if b.len() >= at + 4 && b[at..at + 3].iter().all(u8::is_ascii_digit) && matches!(b[at + 3], b' ' | b'-') {
        at += 4;
    }
    at
}

/// `text` with every live secret (and its encoded forms) replaced by `***`, the longest first; a
/// line's protocol mark and reply code are kept (`head_len`); a short secret only as a whole token.
pub fn masked(text: &str) -> String {
    let s = secrets();
    if s.is_empty() {
        return text.to_string();
    }
    let mut forms: Vec<(&str, bool)> = s.iter().flat_map(|x| x.forms.iter().map(move |f| (f.0.as_str(), x.token))).collect();
    forms.sort_by_key(|f| std::cmp::Reverse(f.0.len()));
    let h = head_len(text);
    let (head, rest) = text.split_at(h);
    let mut out = rest.to_string();
    for (f, token) in forms {
        if !out.contains(f) {
            continue;
        }
        out = if token { replace_token(&out, f) } else { out.replace(f, "***") };
    }
    format!("{head}{out}")
}

/// `f` replaced by `***` where it stands as a whole token: not right after or before a letter or a
/// digit.
fn replace_token(text: &str, f: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    let mut before: Option<char> = None;
    while let Some(i) = rest.find(f) {
        let prev = rest[..i].chars().next_back().or(before);
        let next = rest[i + f.len()..].chars().next();
        let alnum = |c: Option<char>| c.is_some_and(char::is_alphanumeric);
        out.push_str(&rest[..i]);
        if alnum(prev) || alnum(next) {
            out.push_str(f);
        } else {
            out.push_str("***");
        }
        before = f.chars().next_back();
        rest = &rest[i + f.len()..];
    }
    out.push_str(rest);
    out
}

/// Every byte but the unreserved ones as `%XX` (upper or lower hex), as a URL carries it.
fn percent(s: &str, lower: bool) -> String {
    s.bytes()
        .map(|b| if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') { (b as char).to_string() } else if lower { format!("%{b:02x}") } else { format!("%{b:02X}") })
        .collect()
}

/// Standard base64 with padding.
fn base64(b: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for c in b.chunks(3) {
        let n = (u32::from(c[0]) << 16) | (u32::from(*c.get(1).unwrap_or(&0)) << 8) | u32::from(*c.get(2).unwrap_or(&0));
        for k in 0..4 {
            if k <= c.len() {
                out.push(A[(n >> (18 - 6 * k) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

struct Forwarder;

impl log::Log for Forwarder {
    fn enabled(&self, m: &log::Metadata) -> bool {
        let t = m.target();
        t.starts_with("vibeftp") || t.starts_with("suppaftp")
    }

    fn log(&self, r: &log::Record) {
        if !self.enabled(r.metadata()) {
            return;
        }
        let raw = r.args().to_string();
        let line = if r.target().starts_with("suppaftp") {
            match shape_ftp(&raw) {
                Some(l) => l,
                None => return,
            }
        } else {
            raw
        };
        let Some(host) = HOST.get() else { return };
        let line = masked(&line);
        let line = if line.len() > 4096 {
            let mut cut = 4096;
            while !line.is_char_boundary(cut) {
                cut -= 1;
            }
            format!("{}… ({} bytes)", &line[..cut], line.len())
        } else {
            line
        };
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        host.emit(Event::Log(LogLine {
            ts,
            level: r.level().to_string().to_lowercase(),
            line,
        }));
    }

    fn flush(&self) {}
}

/// Keep only control-channel traffic, mask passwords, tidy the formatting.
fn shape_ftp(raw: &str) -> Option<String> {
    if let Some(cmd) = raw.strip_prefix("CC OUT: ") {
        let cmd = cmd.trim();
        if cmd.to_uppercase().starts_with("PASS ") {
            return Some("> PASS ****".into());
        }
        return Some(format!("> {cmd}"));
    }
    if let Some(resp) = raw.strip_prefix("CC IN: ") {
        let s = resp.trim();
        // The library logs reply lines as byte vectors (`[50, 50, 48, ...]`).
        let text = if s.starts_with('[') && s.ends_with(']') {
            let bytes: Vec<u8> = s[1..s.len() - 1]
                .split(',')
                .filter_map(|n| n.trim().parse::<u8>().ok())
                .collect();
            String::from_utf8_lossy(&bytes).to_string()
        } else {
            s.trim_matches('"').to_string()
        };
        let text = text
            .trim_end_matches(['\r', '\n'])
            .trim_end_matches("\\r\\n")
            .to_string();
        // The same reply line is traced twice (line read + response parse): drop the echo.
        let dup = LAST.with(|last| {
            let mut last = last.borrow_mut();
            if last.as_deref() == Some(text.as_str()) {
                *last = None;
                true
            } else {
                *last = Some(text.clone());
                false
            }
        });
        if dup {
            return None;
        }
        return Some(format!("< {text}"));
    }
    None
}

thread_local! {
    static LAST: std::cell::RefCell<Option<String>> = const { std::cell::RefCell::new(None) };
}

pub fn install(host: Arc<dyn Host>) {
    let _ = HOST.set(host);
    if log::set_boxed_logger(Box::new(Forwarder)).is_ok() {
        log::set_max_level(log::LevelFilter::Trace);
    }
}
