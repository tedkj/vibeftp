use serde::Serialize;

/// The texts that can carry a server's words (a reply, a status, a name) are masked as they are
/// shown (`logger::masked`): a server that echoes a secret it was sent never gets it into a
/// toast, a log line or the command line's output.
#[derive(Debug, thiserror::Error)]
pub enum AppError {
    #[error("{}", crate::logger::masked(.0))]
    Msg(String),
    /// A delete's error that already says how many items it deleted (a walk bound's sentence,
    /// or an error given the count): `ops::delete_on` never adds the count to it again.
    #[error("{}", crate::logger::masked(.0))]
    Tallied(String),
    /// sites.json or known_hosts.json is sound JSON but not in a shape this build can read at
    /// all: it is left as it is and no change is made to it (`path`: the file, for a Show
    /// button).
    #[error("{text}")]
    Unreadable { text: String, path: String },
    #[error("Transfer cancelled")]
    Cancelled,
    #[error("Host key for {host} changed! Expected {expected}, got {actual}")]
    HostKeyChanged {
        host: String,
        expected: String,
        actual: String,
    },
    #[error("Unknown host key for {host}: {fingerprint}")]
    HostKeyUnknown { host: String, fingerprint: String },
    /// The server presented a key of another type than the pinned one, although the pinned type
    /// was asked for first (`sftp::preferred_for`): an upgrade that dropped ssh-rsa looks like
    /// this, and so does an attacker in the middle with a key of their own type, so the UI treats
    /// it as a changed key. `old` is the pin (`"<type> SHA256:…"`), `fingerprint`
    /// the new key's.
    #[error("Host key for {host} changed to a {new_type} key! Expected {old}, got {fingerprint}")]
    HostKeyTypeChanged {
        host: String,
        old: String,
        new_type: String,
        fingerprint: String,
    },
    /// FTPS: a certificate no public authority vouches for and nobody pinned (self-signed,
    /// private CA, another host name). `reason` says which; the UI pins it via `trust_certificate`.
    #[error("Unknown certificate for {host}: {fingerprint} ({reason})")]
    CertUnknown {
        host: String,
        fingerprint: String,
        reason: String,
    },
    #[error("Certificate for {host} changed! Expected {expected}, got {actual}")]
    CertChanged {
        host: String,
        expected: String,
        actual: String,
    },
    /// The site says a password is saved, but the keychain has none (or cannot be read).
    #[error("Saved password unavailable: {}", crate::logger::masked(.0))]
    SecretUnavailable(String),
    /// The edit copy holds bytes the server never got (a failed or cancelled save, or edits
    /// made after watching stopped); downloading would replace them.
    #[error("Unsent edits: {0} has changes that never reached the server")]
    UnsentEdits(String),
    /// An upload that the folder's listing showed as new found the name taken when its first
    /// write was about to start (`now`: what is there, `None` when the server would not say).
    /// The transfer decides about it as about any existing file.
    #[error("{}: another file took this name on the server after its folder was listed", crate::logger::masked(.name))]
    NameTaken { name: String, now: Option<crate::types::Entry> },
    /// A resumed download found the server's file is not the one its offset was chosen for
    /// (`size`, `modified`: what the server says now). Nothing was written.
    #[error("{}: the file on the server changed since it was compared; nothing was written", crate::logger::masked(.name))]
    SourceChanged { name: String, size: Option<u64>, modified: u64 },
    /// An edit of a saved site (`ops::site_edit`) found its entry changed since the edit read it:
    /// nothing was saved.
    #[error("The site was changed since it was read; nothing was saved")]
    SiteChanged,
    /// A listing past the command line's memory budget (`Remote::list_bounded`; the window never
    /// asks for one): the folder.
    #[error("{}: the folder holds more than the command line takes at once", crate::logger::masked(.0))]
    ListTooBig(String),
    /// A step the command line's writer will not take because this server cannot do it without
    /// possibly replacing a file (`no_safe_write`, `no_safe_rename`, `no_exclusive_create`).
    #[error("This server cannot do that safely ({0})")]
    NotSafe(&'static str),
    #[error("Authentication failed")]
    AuthFailed,
    /// An encrypted key file the passphrase given does not open (whatever its format).
    #[error("The passphrase does not open the key")]
    WrongPassphrase,
    #[error("Not connected")]
    NotConnected,
    /// A panic while the FTP link was in use: its state is unknown, so it must be redialled.
    #[error("FTP connection poisoned")]
    Poisoned,
    #[error("{}", crate::logger::masked(&.0.to_string()))]
    Io(#[from] std::io::Error),
    #[error("{}", crate::logger::masked(&.0.to_string()))]
    Ftp(#[from] suppaftp::FtpError),
    #[error("{}", crate::logger::masked(&.0.to_string()))]
    Ssh(#[from] russh::Error),
    #[error("{}", crate::logger::masked(&.0.to_string()))]
    Sftp(#[from] russh_sftp::client::error::Error),
    #[error("{}", crate::logger::masked(&.0.to_string()))]
    Key(#[from] russh::keys::Error),
    #[error("Keychain: {}", crate::logger::masked(&.0.to_string()))]
    Keyring(#[from] keyring::Error),
    #[error("{0}")]
    Json(#[from] serde_json::Error),
}

impl AppError {
    /// An encrypted SSH key that was given no passphrase: decided on the variant and the engine's
    /// own unmasked words, never on the (masked) Display, so no password can change the answer.
    pub fn key_locked(&self) -> bool {
        match self {
            AppError::Key(k) => k.to_string().starts_with("The key is encrypted"),
            AppError::Msg(m) => m.starts_with("The key is encrypted"),
            _ => false,
        }
    }

    /// An edit open refused because the file is being uploaded or opened right now (`edit_open`'s
    /// own words, read unmasked): something to wait for, not a failure.
    pub fn is_busy_refusal(&self) -> bool {
        matches!(self, AppError::Msg(m) if ["is being uploaded right now", "is still being uploaded", "is already being opened"].iter().any(|p| m.contains(p)))
    }

    /// What kind of error this is, from a fixed list of words, with an FTP reply's three-digit code
    /// or an SFTP status's name: never a server's text (VibeFTP-cli.exe's `detail`; the window does
    /// not use it).
    pub fn kind(&self) -> String {
        use std::io::ErrorKind as K;
        let io = |e: &std::io::Error| {
            match e.kind() {
                K::ConnectionRefused => "connection_refused",
                K::ConnectionReset | K::ConnectionAborted | K::BrokenPipe | K::UnexpectedEof => "connection_dropped",
                K::TimedOut | K::WouldBlock => "timed_out",
                K::NotFound => "not_found",
                K::PermissionDenied => "denied",
                K::StorageFull | K::QuotaExceeded => "disk_full",
                K::AlreadyExists => "exists",
                _ => "io",
            }
            .to_string()
        };
        match self {
            AppError::Io(e) => io(e),
            AppError::Ftp(suppaftp::FtpError::ConnectionError(e)) => io(e),
            AppError::Ftp(suppaftp::FtpError::UnexpectedResponse(r)) => format!("ftp_reply {}", r.status.code()),
            AppError::Ftp(suppaftp::FtpError::SecureError(_)) => "tls".into(),
            AppError::Ftp(_) => "ftp".into(),
            AppError::Sftp(russh_sftp::client::error::Error::Status(s)) => format!("sftp_status {:?}", s.status_code).to_lowercase(),
            AppError::Sftp(_) => "sftp".into(),
            AppError::Ssh(_) => "ssh".into(),
            AppError::Key(_) => "key_file".into(),
            AppError::AuthFailed => "login_refused".into(),
            AppError::WrongPassphrase => "passphrase".into(),
            AppError::Cancelled => "cancelled".into(),
            AppError::NotConnected | AppError::Poisoned => "not_connected".into(),
            AppError::SourceChanged { .. } | AppError::SiteChanged => "changed".into(),
            AppError::NameTaken { .. } => "exists".into(),
            AppError::HostKeyChanged { .. } | AppError::HostKeyTypeChanged { .. } => "host_key_changed".into(),
            AppError::HostKeyUnknown { .. } => "host_key_unknown".into(),
            AppError::CertUnknown { .. } => "certificate_unknown".into(),
            AppError::CertChanged { .. } => "certificate_changed".into(),
            AppError::SecretUnavailable(_) | AppError::Keyring(_) => "secret_missing".into(),
            AppError::Json(_) => "json".into(),
            AppError::ListTooBig(_) => "too_many".into(),
            AppError::NotSafe(w) => (*w).into(),
            AppError::Msg(_) | AppError::Tallied(_) | AppError::Unreadable { .. } | AppError::UnsentEdits(_) => "engine".into(),
        }
    }

    /// True when the underlying connection is probably dead and a reconnect
    /// plus retry makes sense.
    pub fn is_connection_error(&self) -> bool {
        use std::io::ErrorKind as K;
        match self {
            AppError::NotConnected | AppError::Poisoned | AppError::Ssh(_) => true,
            AppError::Io(e) => matches!(
                e.kind(),
                K::ConnectionReset
                    | K::ConnectionAborted
                    | K::BrokenPipe
                    | K::UnexpectedEof
                    | K::TimedOut
                    | K::WouldBlock
                    | K::NotConnected
            ),
            // BadResponse also covers "could not parse SIZE" and a data socket closed
            // without close_notify: neither means the control link is dead.
            AppError::Ftp(suppaftp::FtpError::ConnectionError(e)) => matches!(
                e.kind(),
                K::ConnectionReset
                    | K::ConnectionAborted
                    | K::ConnectionRefused
                    | K::BrokenPipe
                    | K::UnexpectedEof
                    | K::TimedOut
                    | K::WouldBlock
                    | K::NotConnected
            ),
            AppError::Ftp(suppaftp::FtpError::UnexpectedResponse(r)) => {
                r.status == suppaftp::Status::NotAvailable
            }
            AppError::Sftp(russh_sftp::client::error::Error::Status(s)) => matches!(
                s.status_code,
                russh_sftp::protocol::StatusCode::ConnectionLost
                    | russh_sftp::protocol::StatusCode::NoConnection
            ),
            AppError::Sftp(_) => true,
            _ => false,
        }
    }
}

impl AppError {
    /// The server turned the login down (or its identity is in question): dialing again with
    /// the same credentials only adds failed logins, which lockout tools count.
    pub fn is_auth_failure(&self) -> bool {
        match self {
            AppError::AuthFailed
            | AppError::HostKeyChanged { .. }
            | AppError::HostKeyUnknown { .. }
            | AppError::HostKeyTypeChanged { .. }
            | AppError::WrongPassphrase
            | AppError::CertChanged { .. }
            | AppError::CertUnknown { .. }
            | AppError::Key(_) => true,
            // 530 is also how some servers say "too many connections" (ProFTPD's
            // MaxClientsPerUser): that one is worth a retry once the old link is gone.
            AppError::Ftp(suppaftp::FtpError::UnexpectedResponse(r)) => {
                r.status == suppaftp::Status::NotLoggedIn && !mentions_capacity(&String::from_utf8_lossy(&r.body))
            }
            _ => false,
        }
    }

    /// A server saying "no more connections now": worth sharing a link, not worth remembering
    /// forever. Transport failures (a blip, a timeout) are not refusals.
    pub fn is_refusal(&self) -> bool {
        use russh::Error as S;
        match self {
            AppError::Ftp(suppaftp::FtpError::UnexpectedResponse(_)) => true,
            // A socket closed, reset or silent before or during the key exchange, as on FTP.
            AppError::Ssh(
                S::IO(_)
                | S::HUP
                | S::Disconnect
                | S::ConnectionTimeout
                | S::KeepaliveTimeout
                | S::InactivityTimeout
                | S::Elapsed(_)
                | S::SendError
                | S::RecvError,
            ) => false,
            AppError::Ssh(_) => true,
            AppError::Ftp(_) | AppError::Io(_) => false,
            e => !e.is_connection_error(),
        }
    }
}

/// Server wording for a connection or session limit.
fn mentions_capacity(msg: &str) -> bool {
    let m = msg.to_ascii_lowercase();
    ["too many", "maximum", "max ", "limit", "clients", "connections", "sessions"].iter().any(|p| m.contains(p))
}

impl AppError {
    /// Disk or quota exhaustion: skipping past it would truncate every remaining file.
    pub fn is_storage_error(&self) -> bool {
        use std::io::ErrorKind as K;
        match self {
            AppError::Io(e) => matches!(e.kind(), K::StorageFull | K::QuotaExceeded | K::ReadOnlyFilesystem),
            AppError::Ftp(suppaftp::FtpError::UnexpectedResponse(r)) => matches!(
                r.status,
                suppaftp::Status::RequestedActionNotTaken | suppaftp::Status::ExceededStorage
            ),
            AppError::Sftp(russh_sftp::client::error::Error::Status(s)) => mentions_storage(&s.error_message),
            _ => false,
        }
    }
}

/// Server wording for a full disk or an exhausted quota (sftpgo: "denying write due to space
/// limit"). Only for status texts that carry no file name: a name could contain these words.
pub fn mentions_storage(msg: &str) -> bool {
    let m = msg.to_ascii_lowercase();
    ["quota", "no space", "disk full", "space limit"].iter().any(|p| m.contains(p))
}

impl From<String> for AppError {
    fn from(s: String) -> Self {
        AppError::Msg(s)
    }
}

impl From<&str> for AppError {
    fn from(s: &str) -> Self {
        AppError::Msg(s.to_string())
    }
}

impl Serialize for AppError {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_string())
    }
}

pub type Result<T> = std::result::Result<T, AppError>;
