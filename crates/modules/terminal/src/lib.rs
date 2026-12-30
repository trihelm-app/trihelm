//! Terminal module: PTY sessions owned by a device, ring-buffer replay and reconnect.
#![allow(clippy::type_complexity)]

use std::collections::{HashMap, VecDeque};
use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use parking_lot::Mutex;
use portable_pty::{Child, CommandBuilder, MasterPty, PtySize, native_pty_system};
use serde_json::Value;
use tokio::sync::broadcast;
use trihelm_core::{
    CallContext, ConfirmKind, Handler, MethodSpec, Module, ModuleCtx, ModuleRegistry,
};
use trihelm_protocol::{
    ERR_CONFLICT, ERR_FORBIDDEN, ERR_INVALID_STATE, ERR_NOT_FOUND, ModuleManifest, RpcError,
    SshProfile, SshProfileCreateRequest, SshProfileDeleteRequest, SshProfileDeleteResponse,
    SshProfileListResponse, TerminalCloseRequest, TerminalControl, TerminalCreateRequest,
    TerminalCreateResponse, TerminalListResponse, TerminalSessionInfo, UiContribution, now_ms,
};

/// Terminal configuration (mirrors `TerminalSettings` in the agent config).
#[derive(Debug, Clone)]
pub struct TerminalConfig {
    pub enabled: bool,
    pub shell: Option<String>,
    pub max_sessions: usize,
    pub detach_ttl_s: u64,
    pub ring_bytes: usize,
    pub cwd: String,
}

impl Default for TerminalConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            shell: None,
            max_sessions: 8,
            detach_ttl_s: 60,
            ring_bytes: 256 * 1024,
            cwd: "/home/admin".into(),
        }
    }
}

const SSH_PROFILES_FILE: &str = "ssh_profiles.json";
const SSH_BIN: &str = "/usr/bin/ssh";
const MAX_PROFILES_FILE_BYTES: u64 = 1024 * 1024;

/// Persistent profile list, loaded lazily from `<data_dir>/ssh_profiles.json`.
#[derive(Default)]
struct ProfileStore {
    data_dir: Option<PathBuf>,
    loaded: bool,
    profiles: Vec<SshProfile>,
}

impl ProfileStore {
    fn path(&self) -> Option<PathBuf> {
        self.data_dir.as_ref().map(|d| d.join(SSH_PROFILES_FILE))
    }

    fn load_if_needed(&mut self) -> Result<(), String> {
        if self.loaded {
            return Ok(());
        }
        let Some(path) = self.path() else {
            self.profiles.clear();
            self.loaded = true;
            return Ok(());
        };
        match fs::symlink_metadata(&path) {
            Ok(meta) => {
                if !meta.file_type().is_file() {
                    return Err(format!("{} не является обычным файлом", path.display()));
                }
                if meta.len() > MAX_PROFILES_FILE_BYTES {
                    return Err("файл профилей SSH слишком большой".into());
                }
                if meta.mode() & 0o077 != 0 {
                    let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
                }
                let bytes = fs::read(&path)
                    .map_err(|e| format!("не удалось прочитать {}: {e}", path.display()))?;
                let profiles: Vec<SshProfile> = serde_json::from_slice(&bytes)
                    .map_err(|e| format!("некорректный JSON профилей SSH: {e}"))?;
                validate_stored_profiles(&profiles)?;
                self.profiles = profiles;
                self.loaded = true;
                Ok(())
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                self.profiles.clear();
                self.loaded = true;
                Ok(())
            }
            Err(e) => Err(format!("не удалось проверить {}: {e}", path.display())),
        }
    }

    /// Atomically replace `ssh_profiles.json` via a 0600 temp file and rename.
    fn persist(&self, profiles: &[SshProfile]) -> Result<(), String> {
        let Some(dir) = &self.data_dir else {
            return Err("каталог данных агента не настроен".into());
        };
        fs::create_dir_all(dir)
            .map_err(|e| format!("не удалось создать {}: {e}", dir.display()))?;
        let path = dir.join(SSH_PROFILES_FILE);
        let mut bytes = serde_json::to_vec_pretty(profiles)
            .map_err(|e| format!("не удалось сериализовать профили SSH: {e}"))?;
        bytes.push(b'\n');
        let tmp = dir.join(format!(".{SSH_PROFILES_FILE}.tmp-{}", uuid::Uuid::new_v4()));
        let write_result = (|| -> std::io::Result<()> {
            let mut opts = fs::OpenOptions::new();
            opts.write(true).create_new(true).mode(0o600);
            let mut file = opts.open(&tmp)?;
            file.write_all(&bytes)?;
            file.sync_all()?;
            Ok(())
        })();
        if let Err(e) = write_result {
            let _ = fs::remove_file(&tmp);
            return Err(format!("не удалось записать временный файл профилей: {e}"));
        }
        if let Err(e) = fs::rename(&tmp, &path) {
            let _ = fs::remove_file(&tmp);
            return Err(format!("не удалось заменить {}: {e}", path.display()));
        }
        if let Ok(dir_file) = fs::File::open(dir) {
            let _ = dir_file.sync_all();
        }
        Ok(())
    }
}

fn store_error(message: String) -> RpcError {
    RpcError::internal(format!("Профили SSH: {message}"))
}

fn validate_profile_id(id: &str) -> Result<(), RpcError> {
    if id.is_empty()
        || id.len() > 64
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(RpcError::invalid_params(
            "Некорректный идентификатор профиля SSH",
        ));
    }
    Ok(())
}

fn validate_profile_name(name: &str) -> Result<(), RpcError> {
    if name.is_empty()
        || name.chars().count() > 64
        || name.trim().is_empty()
        || name
            .chars()
            .any(|c| c.is_control() || (c.is_whitespace() && c != ' '))
    {
        return Err(RpcError::invalid_params(
            "Имя профиля: от 1 до 64 печатных символов",
        ));
    }
    Ok(())
}

fn validate_profile_host(host: &str) -> Result<(), RpcError> {
    if host.is_empty()
        || host.len() > 254
        || host.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(RpcError::invalid_params("Некорректный хост SSH"));
    }
    if host.parse::<std::net::Ipv6Addr>().is_ok() || host.parse::<std::net::Ipv4Addr>().is_ok() {
        return Ok(());
    }
    let trimmed = host.strip_suffix('.').unwrap_or(host);
    if trimmed.is_empty() || trimmed.len() > 253 {
        return Err(RpcError::invalid_params("Некорректный хост SSH"));
    }
    // Dotted-numeric input must be a valid IPv4 literal, not a malformed address.
    if trimmed.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
        return Err(RpcError::invalid_params("Некорректный IPv4-адрес хоста"));
    }
    for label in trimmed.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(RpcError::invalid_params("Некорректное DNS-имя хоста"));
        }
    }
    Ok(())
}

fn validate_profile_port(port: u16) -> Result<(), RpcError> {
    if port == 0 {
        return Err(RpcError::invalid_params(
            "Порт SSH должен быть от 1 до 65535",
        ));
    }
    Ok(())
}

fn validate_profile_user(user: &str) -> Result<(), RpcError> {
    if user.is_empty()
        || user.len() > 32
        || user.starts_with('-')
        || !user
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(RpcError::invalid_params(
            "Пользователь SSH: [A-Za-z0-9._-], от 1 до 32 символов",
        ));
    }
    Ok(())
}

fn validate_profile_key_path_syntax(key_path: &str) -> Result<(), RpcError> {
    if key_path.is_empty() || key_path.len() > 4096 {
        return Err(RpcError::invalid_params("Некорректный путь к ключу SSH"));
    }
    if key_path.chars().any(|c| {
        c.is_control()
            || c.is_whitespace()
            || matches!(
                c,
                ';' | '&'
                    | '|'
                    | '$'
                    | '`'
                    | '>'
                    | '<'
                    | '('
                    | ')'
                    | '{'
                    | '}'
                    | '['
                    | ']'
                    | '*'
                    | '?'
                    | '!'
                    | '\''
                    | '"'
                    | '\\'
                    | '~'
                    | '#'
                    | '^'
                    | '%'
            )
    }) {
        return Err(RpcError::invalid_params(
            "Путь к ключу SSH содержит недопустимые символы",
        ));
    }
    if !Path::new(key_path).is_absolute() {
        return Err(RpcError::invalid_params(
            "Путь к ключу SSH должен быть абсолютным",
        ));
    }
    Ok(())
}

fn validate_profile_key_path_file(key_path: &str) -> Result<(), RpcError> {
    validate_profile_key_path_syntax(key_path)?;
    let meta = fs::metadata(key_path)
        .map_err(|_| RpcError::invalid_params("Файл ключа SSH не найден или недоступен"))?;
    if !meta.is_file() {
        return Err(RpcError::invalid_params(
            "Путь к ключу SSH должен указывать на обычный файл",
        ));
    }
    let euid = nix::unistd::Uid::effective().as_raw();
    if meta.uid() != euid {
        return Err(RpcError::invalid_params(
            "Файл ключа SSH должен принадлежать пользователю агента",
        ));
    }
    fs::File::open(key_path)
        .map_err(|_| RpcError::invalid_params("Файл ключа SSH недоступен для чтения"))?;
    Ok(())
}

fn validate_profile_create(req: &SshProfileCreateRequest) -> Result<(), RpcError> {
    validate_profile_name(&req.name)?;
    validate_profile_host(&req.host)?;
    validate_profile_port(req.port)?;
    validate_profile_user(&req.user)?;
    if let Some(key_path) = &req.key_path {
        validate_profile_key_path_file(key_path)?;
    }
    Ok(())
}

fn validate_profile_structure(profile: &SshProfile) -> Result<(), String> {
    validate_profile_id(&profile.id).map_err(|e| e.message)?;
    validate_profile_name(&profile.name).map_err(|e| e.message)?;
    validate_profile_host(&profile.host).map_err(|e| e.message)?;
    validate_profile_port(profile.port).map_err(|e| e.message)?;
    validate_profile_user(&profile.user).map_err(|e| e.message)?;
    if let Some(key_path) = &profile.key_path {
        validate_profile_key_path_syntax(key_path).map_err(|e| e.message)?;
    }
    Ok(())
}

fn validate_stored_profiles(profiles: &[SshProfile]) -> Result<(), String> {
    let mut ids = std::collections::HashSet::new();
    for profile in profiles {
        validate_profile_structure(profile)?;
        if !ids.insert(profile.id.as_str()) {
            return Err(format!(
                "дубликат идентификатора профиля SSH: {}",
                profile.id
            ));
        }
    }
    Ok(())
}

fn ssh_argv_for(profile: &SshProfile, bin: &str) -> Vec<String> {
    let mut argv = vec![
        bin.to_string(),
        "-tt".to_string(),
        "-p".to_string(),
        profile.port.to_string(),
        "-o".to_string(),
        "StrictHostKeyChecking=accept-new".to_string(),
        "-o".to_string(),
        "ServerAliveInterval=30".to_string(),
        "-o".to_string(),
        "ServerAliveCountMax=3".to_string(),
    ];
    if let Some(key_path) = &profile.key_path {
        argv.push("-i".to_string());
        argv.push(key_path.clone());
    }
    argv.push("-l".to_string());
    argv.push(profile.user.clone());
    argv.push(profile.host.clone());
    argv
}

/// Program and argument vector used to open an SSH session for a saved profile.
/// Arguments are passed directly to `portable-pty`; no shell interpolation happens.
pub fn ssh_argv(profile: &SshProfile) -> Vec<String> {
    ssh_argv_for(profile, SSH_BIN)
}

/// Event broadcast from a session to attached WebSocket clients.
#[derive(Debug, Clone)]
pub enum SessionEvent {
    /// Output bytes; `seq_start` is the absolute stream offset of `data[0]`.
    Data {
        seq_start: u64,
        data: Vec<u8>,
    },
    Exited {
        code: Option<i32>,
    },
}

/// Result of attaching to a session: replay bytes + live receiver.
pub struct Attachment {
    pub info: TerminalSessionInfo,
    /// Bytes to send before live data (possibly empty).
    pub replay: Vec<u8>,
    /// Absolute stream offset of the first replay byte.
    pub replay_start_seq: u64,
    /// Stream offset after replay; live events start at this offset or later.
    pub current_seq: u64,
    /// True when the requested cursor was older than the ring buffer.
    pub stale: bool,
    /// Attachment epoch; pass it to [`TerminalModule::detach`] so a stale socket cannot detach a newer attachment.
    pub epoch: u64,
    /// True if the process has already exited.
    pub exited: bool,
    pub exit_code: Option<i32>,
    pub events: broadcast::Receiver<SessionEvent>,
    input: Arc<dyn Fn(&[u8]) -> Result<(), String> + Send + Sync>,
    resize: Arc<dyn Fn(u16, u16) -> Result<(), String> + Send + Sync>,
}

impl Attachment {
    pub fn write_input(&self, data: &[u8]) -> Result<(), String> {
        (self.input)(data)
    }

    pub fn resize(&self, cols: u16, rows: u16) -> Result<(), String> {
        (self.resize)(cols, rows)
    }
}

struct SessionState {
    info: TerminalSessionInfo,
    device_id: String,
    ring: VecDeque<u8>,
    ring_capacity: usize,
    /// Total bytes ever produced (also the next seq).
    total_written: u64,
    attached: bool,
    attach_epoch: u64,
    /// Last time the session became unattached; set at creation so never-attached
    /// sessions also expire after `detach_ttl_s`.
    detached_at: Option<u64>,
    exited: bool,
    exit_code: Option<i32>,
    closed: bool,
    /// Process group leader PID, cleared as soon as the child is reaped.
    pid: Option<u32>,
    /// `/proc/<pid>/stat` start time used to avoid signaling a recycled PID.
    pid_start_time: Option<u64>,
}

struct Session {
    state: Mutex<SessionState>,
    events: broadcast::Sender<SessionEvent>,
    writer: Mutex<Box<dyn Write + Send>>,
    master: Mutex<Box<dyn MasterPty + Send>>,
}

fn proc_start_time(pid: u32) -> Option<u64> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let (_, rest) = stat.rsplit_once(')')?;
    // Fields after `comm` start at field 3 (state); starttime is field 22 (index 19).
    rest.split_whitespace().nth(19)?.parse().ok()
}

/// Signal the process group only if the PID still belongs to the tracked process.
fn signal_pid(pid: u32, expected_start_time: Option<u64>, force: bool) {
    match expected_start_time {
        Some(expected) => {
            if proc_start_time(pid) != Some(expected) {
                return;
            }
        }
        None => {
            if !PathBuf::from(format!("/proc/{pid}")).exists() {
                return;
            }
        }
    }
    let pgid = nix::unistd::Pid::from_raw(pid as i32);
    let sig = if force {
        nix::sys::signal::Signal::SIGKILL
    } else {
        nix::sys::signal::Signal::SIGTERM
    };
    // Kill the whole process group first; fall back to the single process.
    if nix::sys::signal::killpg(pgid, sig).is_err() {
        let _ = nix::sys::signal::kill(pgid, sig);
    }
}

impl Session {
    fn write_input(&self, data: &[u8]) -> Result<(), String> {
        let mut w = self.writer.lock();
        w.write_all(data).map_err(|e| e.to_string())?;
        w.flush().map_err(|e| e.to_string())
    }

    fn resize(&self, cols: u16, rows: u16) -> Result<(), String> {
        if cols == 0 || rows == 0 {
            return Err("размер терминала должен быть больше нуля".into());
        }
        let master = self.master.lock();
        master
            .resize(PtySize {
                rows,
                cols,
                pixel_width: 0,
                pixel_height: 0,
            })
            .map_err(|e| e.to_string())?;
        drop(master);
        let mut st = self.state.lock();
        st.info.cols = cols;
        st.info.rows = rows;
        Ok(())
    }

    fn mark_exited(&self, code: Option<i32>) {
        let mut st = self.state.lock();
        if st.exited {
            return;
        }
        st.exited = true;
        st.info.exited = true;
        st.exit_code = code;
        st.info.exit_code = code;
        st.pid = None;
        st.pid_start_time = None;
        let _ = self.events.send(SessionEvent::Exited { code });
    }

    fn terminate(&self, force: bool) {
        // Hold the state lock across the check and signal so wait/completion cannot
        // clear the PID in between; the stored start time rejects recycled PIDs.
        let st = self.state.lock();
        if st.exited {
            return;
        }
        let Some(pid) = st.pid else {
            return;
        };
        signal_pid(pid, st.pid_start_time, force);
    }
}

#[derive(Default)]
struct SessionTable {
    sessions: HashMap<String, Arc<Session>>,
    reserved: usize,
}

/// Reserves one `max_sessions` slot while the PTY and threads are being created.
struct Reservation {
    sessions: Arc<Mutex<SessionTable>>,
    committed: bool,
}

impl Reservation {
    fn acquire(sessions: Arc<Mutex<SessionTable>>, max_sessions: usize) -> Result<Self, RpcError> {
        {
            let mut table = sessions.lock();
            let active = table
                .sessions
                .values()
                .filter(|s| !s.state.lock().closed)
                .count();
            if active + table.reserved >= max_sessions {
                return Err(RpcError::new(
                    ERR_CONFLICT,
                    "Достигнут лимит открытых сессий терминала",
                ));
            }
            table.reserved += 1;
        }
        Ok(Self {
            sessions,
            committed: false,
        })
    }

    fn commit(mut self, id: String, session: Arc<Session>) {
        let mut table = self.sessions.lock();
        table.reserved = table.reserved.saturating_sub(1);
        table.sessions.insert(id, session);
        self.committed = true;
    }
}

impl Drop for Reservation {
    fn drop(&mut self) {
        if !self.committed {
            let mut table = self.sessions.lock();
            table.reserved = table.reserved.saturating_sub(1);
        }
    }
}

/// Terminal module managing all PTY sessions.
pub struct TerminalModule {
    config: TerminalConfig,
    sessions: Arc<Mutex<SessionTable>>,
    profiles: Arc<Mutex<ProfileStore>>,
}

impl TerminalModule {
    pub fn new(config: TerminalConfig) -> Self {
        Self {
            config,
            sessions: Arc::new(Mutex::new(SessionTable::default())),
            profiles: Arc::new(Mutex::new(ProfileStore::default())),
        }
    }

    /// Configure the directory storing `ssh_profiles.json`. Production modules
    /// receive it from `ModuleCtx` in `start`; tests may call this directly.
    pub fn with_data_dir(self, data_dir: impl Into<PathBuf>) -> Self {
        {
            let mut store = self.profiles.lock();
            store.data_dir = Some(data_dir.into());
            store.loaded = false;
            store.profiles.clear();
        }
        self
    }

    fn configure_data_dir(&self, data_dir: &Path) -> Result<(), String> {
        let mut store = self.profiles.lock();
        store.data_dir = Some(data_dir.to_path_buf());
        store.loaded = false;
        store.profiles.clear();
        store.load_if_needed()
    }

    pub fn config(&self) -> &TerminalConfig {
        &self.config
    }

    fn shell(&self) -> String {
        if let Some(s) = &self.config.shell {
            return s.clone();
        }
        std::env::var("SHELL").unwrap_or_else(|_| "/bin/bash".into())
    }

    fn build_env(&self) -> Vec<(String, String)> {
        let mut env: Vec<(String, String)> = Vec::new();
        let mut set = |k: &str, v: String| env.push((k.to_string(), v));
        let home = std::env::var("HOME").unwrap_or_else(|_| "/home/admin".into());
        set("HOME", home.clone());
        let user = std::env::var("USER").unwrap_or_else(|_| "admin".into());
        set("USER", user.clone());
        set("LOGNAME", user);
        set("SHELL", self.shell());
        set("TERM", "xterm-256color".into());
        set("COLORTERM", "truecolor".into());
        set(
            "LANG",
            std::env::var("LANG").unwrap_or_else(|_| "C.UTF-8".into()),
        );
        let path = std::env::var("PATH").unwrap_or_else(|_| {
            "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/home/admin/.local/bin".into()
        });
        set(
            "PATH",
            format!("{path}:/home/admin/.local/bin:/home/admin/.cargo/bin"),
        );
        // User systemd/DBus so `systemctl --user` works inside the terminal.
        let uid = nix::unistd::Uid::effective().as_raw();
        let runtime = format!("/run/user/{uid}");
        if PathBuf::from(&runtime).exists() {
            set("XDG_RUNTIME_DIR", runtime.clone());
            let bus = format!("unix:path={runtime}/bus");
            if PathBuf::from(format!("{runtime}/bus")).exists() {
                set("DBUS_SESSION_BUS_ADDRESS", bus);
            }
        }
        env
    }

    /// List saved SSH profiles, oldest first.
    pub fn list_profiles(&self) -> Result<Vec<SshProfile>, RpcError> {
        let mut store = self.profiles.lock();
        store.load_if_needed().map_err(store_error)?;
        let mut profiles = store.profiles.clone();
        profiles.sort_by_key(|p| p.created_at_ms);
        Ok(profiles)
    }

    /// Validate and persist a new SSH profile (never stores passwords/secrets).
    pub fn create_profile(&self, req: &SshProfileCreateRequest) -> Result<SshProfile, RpcError> {
        validate_profile_create(req)?;
        let mut store = self.profiles.lock();
        store.load_if_needed().map_err(store_error)?;
        if store.data_dir.is_none() {
            return Err(RpcError::new(
                ERR_INVALID_STATE,
                "Каталог данных агента не настроен",
            ));
        }
        let profile = SshProfile {
            id: uuid::Uuid::new_v4().to_string(),
            name: req.name.clone(),
            host: req.host.clone(),
            port: req.port,
            user: req.user.clone(),
            key_path: req.key_path.clone(),
            created_at_ms: now_ms(),
        };
        let mut next = store.profiles.clone();
        next.push(profile.clone());
        store.persist(&next).map_err(store_error)?;
        store.profiles = next;
        Ok(profile)
    }

    /// Delete a saved SSH profile; already running sessions are left untouched.
    pub fn delete_profile(&self, id: &str) -> Result<(), RpcError> {
        validate_profile_id(id)?;
        let mut store = self.profiles.lock();
        store.load_if_needed().map_err(store_error)?;
        if store.data_dir.is_none() {
            return Err(RpcError::new(
                ERR_INVALID_STATE,
                "Каталог данных агента не настроен",
            ));
        }
        if !store.profiles.iter().any(|p| p.id == id) {
            return Err(RpcError::new(ERR_NOT_FOUND, "Профиль SSH не найден"));
        }
        let next: Vec<SshProfile> = store
            .profiles
            .iter()
            .filter(|p| p.id != id)
            .cloned()
            .collect();
        store.persist(&next).map_err(store_error)?;
        store.profiles = next;
        Ok(())
    }

    fn resolve_ssh_profile(&self, id: &str) -> Result<SshProfile, RpcError> {
        validate_profile_id(id)?;
        let profile = {
            let mut store = self.profiles.lock();
            store.load_if_needed().map_err(store_error)?;
            store
                .profiles
                .iter()
                .find(|p| p.id == id)
                .cloned()
                .ok_or_else(|| RpcError::invalid_params("Профиль SSH не найден"))?
        };
        validate_profile_structure(&profile).map_err(RpcError::invalid_params)?;
        if let Some(key_path) = &profile.key_path {
            validate_profile_key_path_file(key_path)?;
        }
        Ok(profile)
    }

    fn home_dir(&self) -> String {
        if let Ok(home) = std::env::var("HOME")
            && Path::new(&home).is_dir()
        {
            return home;
        }
        if Path::new(&self.config.cwd).is_dir() {
            return self.config.cwd.clone();
        }
        "/".into()
    }

    /// Create a new terminal session owned by `device_id`.
    pub fn create_session(
        &self,
        device_id: &str,
        req: &TerminalCreateRequest,
    ) -> Result<TerminalCreateResponse, RpcError> {
        self.create_session_with_bin(device_id, req, None)
    }

    fn create_session_with_bin(
        &self,
        device_id: &str,
        req: &TerminalCreateRequest,
        ssh_bin: Option<&str>,
    ) -> Result<TerminalCreateResponse, RpcError> {
        if !self.config.enabled {
            return Err(RpcError::new(
                ERR_INVALID_STATE,
                "Терминал отключён в конфигурации",
            ));
        }
        let cols = req.cols.clamp(20, 500);
        let rows = req.rows.clamp(5, 200);
        let ssh_profile = match req.ssh_profile.as_deref() {
            Some(id) => Some(self.resolve_ssh_profile(id)?),
            None => None,
        };
        let reservation = Reservation::acquire(self.sessions.clone(), self.config.max_sessions)?;
        let (argv, cwd, spawn_label) = if let Some(profile) = &ssh_profile {
            let bin = ssh_bin.unwrap_or(SSH_BIN);
            (ssh_argv_for(profile, bin), self.home_dir(), "ssh")
        } else {
            let shell = self.shell();
            let mut argv = vec![shell.clone()];
            if let Some(name) = PathBuf::from(&shell).file_name().and_then(|s| s.to_str())
                && (name == "bash" || name == "zsh")
            {
                argv.push("-l".into());
            }
            let cwd = if PathBuf::from(&self.config.cwd).is_dir() {
                self.config.cwd.clone()
            } else {
                "/".into()
            };
            (argv, cwd, "shell")
        };
        let pty = native_pty_system();
        let pair = pty
            .openpty(PtySize {
                rows,
                cols,
                pixel_width: 0,
                pixel_height: 0,
            })
            .map_err(|e| RpcError::internal(format!("openpty: {e}")))?;
        let mut cmd = CommandBuilder::new(argv[0].as_str());
        for arg in &argv[1..] {
            cmd.arg(arg.as_str());
        }
        cmd.cwd(&cwd);
        for (k, v) in self.build_env() {
            cmd.env(k, v);
        }
        let child = pair
            .slave
            .spawn_command(cmd)
            .map_err(|e| RpcError::internal(format!("spawn {spawn_label}: {e}")))?;
        drop(pair.slave);
        let pid = child.process_id();
        let pid_start_time = pid.and_then(proc_start_time);
        let mut reader = pair
            .master
            .try_clone_reader()
            .map_err(|e| RpcError::internal(format!("pty reader: {e}")))?;
        let writer = pair
            .master
            .take_writer()
            .map_err(|e| RpcError::internal(format!("pty writer: {e}")))?;

        let id = uuid::Uuid::new_v4().to_string();
        let now = now_ms();
        let info = TerminalSessionInfo {
            id: id.clone(),
            title: ssh_profile
                .as_ref()
                .map(|p| format!("ssh: {}@{}", p.user, p.host))
                .unwrap_or_else(|| format!("Терминал {}", &id[..8])),
            cwd: cwd.clone(),
            cols,
            rows,
            created_at: now,
            attached: false,
            exited: false,
            exit_code: None,
        };
        let (events, _) = broadcast::channel(256);
        let session = Arc::new(Session {
            state: Mutex::new(SessionState {
                info: info.clone(),
                device_id: device_id.to_string(),
                ring: VecDeque::with_capacity(self.config.ring_bytes.min(64 * 1024)),
                ring_capacity: self.config.ring_bytes.max(4096),
                total_written: 0,
                attached: false,
                attach_epoch: 0,
                // Unattached from birth: the TTL starts now.
                detached_at: Some(now),
                exited: false,
                exit_code: None,
                closed: false,
                pid,
                pid_start_time,
            }),
            events: events.clone(),
            writer: Mutex::new(writer),
            master: Mutex::new(pair.master),
        });

        // Reader thread: pump PTY output into the ring buffer and broadcast it.
        let reader_session = session.clone();
        if let Err(e) = std::thread::Builder::new()
            .name(format!("panel-pty-{}", &id[..8]))
            .spawn(move || {
                let mut buf = [0u8; 8192];
                loop {
                    match reader.read(&mut buf) {
                        Ok(0) => break,
                        Ok(n) => {
                            let data = buf[..n].to_vec();
                            let seq_start = {
                                let mut st = reader_session.state.lock();
                                if st.closed {
                                    break;
                                }
                                let seq_start = st.total_written;
                                st.total_written += n as u64;
                                for &b in &data {
                                    if st.ring.len() >= st.ring_capacity {
                                        st.ring.pop_front();
                                    }
                                    st.ring.push_back(b);
                                }
                                seq_start
                            };
                            let _ = reader_session
                                .events
                                .send(SessionEvent::Data { seq_start, data });
                        }
                        Err(_) => break,
                    }
                }
            })
        {
            if let Some(pid) = pid {
                signal_pid(pid, pid_start_time, true);
            }
            return Err(RpcError::internal(format!("pty reader thread: {e}")));
        }

        // Waiter thread: reap the child and broadcast exit.
        let wait_session = session.clone();
        let mut child: Box<dyn Child + Send + Sync> = child;
        if let Err(e) = std::thread::Builder::new()
            .name(format!("panel-pty-wait-{}", &id[..8]))
            .spawn(move || {
                let code = child.wait().ok().map(|status| status.exit_code() as i32);
                wait_session.mark_exited(code);
            })
        {
            if let Some(pid) = pid {
                signal_pid(pid, pid_start_time, true);
            }
            return Err(RpcError::internal(format!("pty wait thread: {e}")));
        }
        reservation.commit(id.clone(), session);

        Ok(TerminalCreateResponse {
            session_id: id.clone(),
            ws_path: format!("/api/v1/ws/terminal/{id}"),
            info,
        })
    }

    pub fn list_sessions(&self, device_id: &str) -> TerminalListResponse {
        let table = self.sessions.lock();
        let mut list: Vec<TerminalSessionInfo> = table
            .sessions
            .values()
            .filter_map(|s| {
                let st = s.state.lock();
                if st.device_id == device_id && !st.closed {
                    Some(st.info.clone())
                } else {
                    None
                }
            })
            .collect();
        list.sort_by_key(|s| s.created_at);
        TerminalListResponse { sessions: list }
    }

    pub fn session_owner(&self, session_id: &str) -> Option<String> {
        self.sessions
            .lock()
            .sessions
            .get(session_id)
            .map(|s| s.state.lock().device_id.clone())
    }

    /// Attach to a session. `cursor` is the next byte offset the client already has;
    /// `None` means "start from the current end of the stream" (no replay).
    pub fn attach(
        &self,
        session_id: &str,
        device_id: &str,
        cursor: Option<u64>,
    ) -> Result<Attachment, RpcError> {
        let session = self
            .sessions
            .lock()
            .sessions
            .get(session_id)
            .cloned()
            .ok_or_else(|| RpcError::new(ERR_NOT_FOUND, "Сессия терминала не найдена"))?;
        let mut st = session.state.lock();
        if st.device_id != device_id {
            return Err(RpcError::new(
                ERR_FORBIDDEN,
                "Сессия принадлежит другому устройству",
            ));
        }
        if st.closed {
            return Err(RpcError::new(ERR_INVALID_STATE, "Сессия закрыта"));
        }
        // Subscribe while holding the state lock so no output produced after the replay
        // snapshot can slip between the snapshot and the live subscription.
        let events = session.events.subscribe();
        let earliest = st.total_written - st.ring.len() as u64;
        let current_seq = st.total_written;
        let (replay_start, replay, stale) = match cursor {
            None => (current_seq, Vec::new(), false),
            Some(c) if c > current_seq => (current_seq, Vec::new(), true),
            Some(c) if c < earliest => {
                // Stale cursor: replay the whole ring and tell the client to reset.
                (earliest, st.ring.iter().copied().collect(), true)
            }
            Some(c) => {
                let skip = (c - earliest) as usize;
                (c, st.ring.iter().skip(skip).copied().collect(), false)
            }
        };
        st.attached = true;
        st.attach_epoch = st.attach_epoch.wrapping_add(1);
        let epoch = st.attach_epoch;
        st.detached_at = None;
        st.info.attached = true;
        let info = st.info.clone();
        let exited = st.exited;
        let exit_code = st.exit_code;
        drop(st);
        let input_session = session.clone();
        let input = Arc::new(move |data: &[u8]| input_session.write_input(data))
            as Arc<dyn Fn(&[u8]) -> Result<(), String> + Send + Sync>;
        let resize_session = session.clone();
        let resize = Arc::new(move |cols: u16, rows: u16| resize_session.resize(cols, rows))
            as Arc<dyn Fn(u16, u16) -> Result<(), String> + Send + Sync>;
        Ok(Attachment {
            info,
            replay,
            replay_start_seq: replay_start,
            current_seq,
            stale,
            epoch,
            exited,
            exit_code,
            events,
            input,
            resize,
        })
    }

    /// Mark the session detached; it will be closed after `detach_ttl_s` unless reattached.
    pub fn detach(&self, session_id: &str, device_id: &str, epoch: u64) {
        if let Some(session) = self.sessions.lock().sessions.get(session_id).cloned() {
            let mut st = session.state.lock();
            // A delayed detach from an old socket must not detach a newer attachment.
            if st.device_id == device_id && st.attach_epoch == epoch {
                st.attached = false;
                st.detached_at = Some(now_ms());
                st.info.attached = false;
            }
        }
    }

    /// Close a session (owner only): terminate the process group and remove it.
    pub fn close_session(
        &self,
        session_id: &str,
        device_id: &str,
        force: bool,
    ) -> Result<(), RpcError> {
        let session = self
            .sessions
            .lock()
            .sessions
            .get(session_id)
            .cloned()
            .ok_or_else(|| RpcError::new(ERR_NOT_FOUND, "Сессия терминала не найдена"))?;
        {
            let mut st = session.state.lock();
            if st.device_id != device_id {
                return Err(RpcError::new(
                    ERR_FORBIDDEN,
                    "Сессия принадлежит другому устройству",
                ));
            }
            st.closed = true;
            st.attached = false;
            st.info.attached = false;
        }
        session.terminate(force);
        let wait_session = session.clone();
        std::thread::spawn(move || {
            // Give the process a moment to exit gracefully, then force kill.
            std::thread::sleep(Duration::from_millis(1500));
            let exited = wait_session.state.lock().exited;
            if !exited {
                wait_session.terminate(true);
            }
        });
        self.sessions.lock().sessions.remove(session_id);
        Ok(())
    }

    /// Close all sessions owned by a revoked device.
    pub fn close_device_sessions(&self, device_id: &str) {
        let ids: Vec<String> = {
            let table = self.sessions.lock();
            table
                .sessions
                .iter()
                .filter_map(|(id, s)| {
                    if s.state.lock().device_id == device_id {
                        Some(id.clone())
                    } else {
                        None
                    }
                })
                .collect()
        };
        for id in ids {
            let _ = self.close_session(&id, device_id, true);
        }
    }

    /// Remove sessions whose unattached TTL expired.
    pub fn reap_expired(&self, now: u64) {
        let ttl_ms = self.config.detach_ttl_s * 1000;
        reap_sessions(&self.sessions, ttl_ms, now);
    }

    pub fn session_count(&self) -> usize {
        self.sessions.lock().sessions.len()
    }

    /// Build a `TerminalCreateResponse` for RPC handlers.
    fn rpc_create(&self, ctx: &CallContext, params: Value) -> Result<Value, RpcError> {
        let req: TerminalCreateRequest =
            serde_json::from_value(params).map_err(|e| RpcError::invalid_params(e.to_string()))?;
        let device = ctx
            .device_id
            .clone()
            .ok_or_else(|| RpcError::forbidden("нет привязанного устройства"))?;
        let resp = self.create_session(&device, &req)?;
        serde_json::to_value(resp).map_err(|e| RpcError::internal(e.to_string()))
    }

    fn rpc_list(&self, ctx: &CallContext, _params: Value) -> Result<Value, RpcError> {
        let device = ctx.device_id.clone().unwrap_or_default();
        serde_json::to_value(self.list_sessions(&device))
            .map_err(|e| RpcError::internal(e.to_string()))
    }

    fn rpc_close(&self, ctx: &CallContext, params: Value) -> Result<Value, RpcError> {
        let req: TerminalCloseRequest =
            serde_json::from_value(params).map_err(|e| RpcError::invalid_params(e.to_string()))?;
        let device = ctx
            .device_id
            .clone()
            .ok_or_else(|| RpcError::forbidden("нет привязанного устройства"))?;
        self.close_session(&req.session_id, &device, false)?;
        Ok(serde_json::json!({"closed": true}))
    }

    fn rpc_profiles_list(&self, _ctx: &CallContext, _params: Value) -> Result<Value, RpcError> {
        let profiles = self.list_profiles()?;
        serde_json::to_value(SshProfileListResponse { profiles })
            .map_err(|e| RpcError::internal(e.to_string()))
    }

    fn rpc_profiles_create(&self, _ctx: &CallContext, params: Value) -> Result<Value, RpcError> {
        let req: SshProfileCreateRequest =
            serde_json::from_value(params).map_err(|e| RpcError::invalid_params(e.to_string()))?;
        let profile = self.create_profile(&req)?;
        serde_json::to_value(profile).map_err(|e| RpcError::internal(e.to_string()))
    }

    fn rpc_profiles_delete(&self, _ctx: &CallContext, params: Value) -> Result<Value, RpcError> {
        let req: SshProfileDeleteRequest =
            serde_json::from_value(params).map_err(|e| RpcError::invalid_params(e.to_string()))?;
        self.delete_profile(&req.id)?;
        serde_json::to_value(SshProfileDeleteResponse { deleted: true })
            .map_err(|e| RpcError::internal(e.to_string()))
    }
}

#[async_trait]
impl Module for TerminalModule {
    fn manifest(&self) -> ModuleManifest {
        ModuleManifest {
            id: "terminal".into(),
            version: trihelm_protocol::VERSION.into(),
            protocol_min: trihelm_protocol::PROTOCOL_VERSION,
            permissions: vec![trihelm_protocol::PermissionSpec {
                id: "terminal.open".into(),
                description: "Открывать консоль сервера".into(),
            }],
            ui: Some(UiContribution {
                screen: "terminal".into(),
                title: "Терминал".into(),
                icon: "terminal".into(),
                order: 30,
            }),
        }
    }

    fn register(&self, reg: &mut ModuleRegistry) -> anyhow::Result<()> {
        let module = Arc::new(self.clone_for_handlers());
        let m = module.clone();
        reg.register(MethodSpec {
            name: "terminal.sessions.create",
            permission: "terminal.open",
            mutating: true,
            confirm: ConfirmKind::None,
            audit: true,
            handler: Handler::new(move |ctx, params| {
                let m = m.clone();
                async move { m.rpc_create(&ctx, params) }
            }),
        });
        let m = module.clone();
        reg.register(MethodSpec {
            name: "terminal.sessions.list",
            permission: "terminal.read",
            mutating: false,
            confirm: ConfirmKind::None,
            audit: false,
            handler: Handler::new(move |ctx, params| {
                let m = m.clone();
                async move { m.rpc_list(&ctx, params) }
            }),
        });
        let m = module.clone();
        reg.register(MethodSpec {
            name: "terminal.sessions.close",
            permission: "terminal.open",
            mutating: true,
            confirm: ConfirmKind::Dialog,
            audit: true,
            handler: Handler::new(move |ctx, params| {
                let m = m.clone();
                async move { m.rpc_close(&ctx, params) }
            }),
        });
        let m = module.clone();
        reg.register(MethodSpec {
            name: "terminal.profiles.list",
            permission: "terminal.open",
            mutating: false,
            confirm: ConfirmKind::None,
            audit: false,
            handler: Handler::new(move |ctx, params| {
                let m = m.clone();
                async move { m.rpc_profiles_list(&ctx, params) }
            }),
        });
        let m = module.clone();
        reg.register(MethodSpec {
            name: "terminal.profiles.create",
            permission: "terminal.open",
            mutating: true,
            confirm: ConfirmKind::None,
            audit: true,
            handler: Handler::new(move |ctx, params| {
                let m = m.clone();
                async move { m.rpc_profiles_create(&ctx, params) }
            }),
        });
        let m = module.clone();
        reg.register(MethodSpec {
            name: "terminal.profiles.delete",
            permission: "terminal.open",
            mutating: true,
            confirm: ConfirmKind::None,
            audit: true,
            handler: Handler::new(move |ctx, params| {
                let m = m.clone();
                async move { m.rpc_profiles_delete(&ctx, params) }
            }),
        });
        Ok(())
    }

    async fn start(&self, ctx: ModuleCtx) -> anyhow::Result<()> {
        self.configure_data_dir(&ctx.data_dir)
            .map_err(|e| anyhow::anyhow!("не удалось загрузить профили SSH: {e}"))?;
        // Reaper: close sessions that stayed unattached longer than detach_ttl_s.
        let sessions = self.sessions.clone();
        let ttl_ms = self.config.detach_ttl_s * 1000;
        let mut shutdown = ctx.shutdown.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(1));
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tokio::select! {
                    _ = tick.tick() => {
                        reap_sessions(&sessions, ttl_ms, now_ms());
                    }
                    _ = shutdown.changed() => {
                        if *shutdown.borrow() { break; }
                    }
                }
            }
        });
        Ok(())
    }

    async fn stop(&self) -> anyhow::Result<()> {
        let ids: Vec<String> = self.sessions.lock().sessions.keys().cloned().collect();
        for id in ids {
            if let Some(s) = self.sessions.lock().sessions.get(&id).cloned() {
                s.state.lock().closed = true;
                s.terminate(true);
            }
        }
        self.sessions.lock().sessions.clear();
        Ok(())
    }
}

/// Remove sessions that have been unattached for at least `ttl_ms`. Called by the
/// reaper task and by [`TerminalModule::reap_expired`].
fn reap_sessions(sessions: &Arc<Mutex<SessionTable>>, ttl_ms: u64, now: u64) {
    let expired: Vec<(String, Arc<Session>)> = {
        let table = sessions.lock();
        table
            .sessions
            .iter()
            .filter_map(|(id, s)| {
                let st = s.state.lock();
                if st.closed {
                    return None;
                }
                let idle_since = st.detached_at.unwrap_or(st.info.created_at);
                if !st.attached && now.saturating_sub(idle_since) >= ttl_ms {
                    Some((id.clone(), s.clone()))
                } else {
                    None
                }
            })
            .collect()
    };
    for (id, session) in expired {
        session.state.lock().closed = true;
        session.terminate(true);
        sessions.lock().sessions.remove(&id);
    }
}

impl TerminalModule {
    /// Handlers need an owned `TerminalModule`; clone the shared session map and config.
    fn clone_for_handlers(&self) -> TerminalModule {
        TerminalModule {
            config: self.config.clone(),
            sessions: self.sessions.clone(),
            profiles: self.profiles.clone(),
        }
    }
}

/// Encode an exit code into the JSON control frame.
pub fn exit_control(code: Option<i32>) -> TerminalControl {
    TerminalControl::Exit {
        code: code.unwrap_or(-1),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::os::unix::fs::PermissionsExt;
    use tokio::time::timeout;

    fn test_module() -> TerminalModule {
        TerminalModule::new(TerminalConfig {
            enabled: true,
            shell: Some("/bin/sh".into()),
            max_sessions: 4,
            detach_ttl_s: 60,
            ring_bytes: 64 * 1024,
            cwd: "/tmp".into(),
        })
    }

    struct TempDataDir(PathBuf);

    impl TempDataDir {
        fn new() -> Self {
            let path =
                std::env::temp_dir().join(format!("panel-terminal-test-{}", uuid::Uuid::new_v4()));
            std::fs::create_dir_all(&path).unwrap();
            Self(path)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDataDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn profile_req() -> SshProfileCreateRequest {
        SshProfileCreateRequest {
            name: "Дом".into(),
            host: "192.0.2.10".into(),
            port: 22,
            user: "admin".into(),
            key_path: None,
        }
    }

    fn key_file(dir: &Path) -> PathBuf {
        let path = dir.join("id_test");
        std::fs::write(&path, b"dummy-key").unwrap();
        path
    }

    async fn read_until(att: &mut Attachment, needle: &str) -> String {
        let mut out = String::from_utf8_lossy(&att.replay).to_string();
        if out.contains(needle) {
            return out;
        }
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            match timeout(remaining, att.events.recv()).await {
                Ok(Ok(SessionEvent::Data { data, .. })) => {
                    out.push_str(&String::from_utf8_lossy(&data));
                    if out.contains(needle) {
                        return out;
                    }
                }
                Ok(Ok(SessionEvent::Exited { .. }))
                | Ok(Err(broadcast::error::RecvError::Closed)) => return out,
                _ => return out,
            }
        }
    }

    #[tokio::test]
    async fn session_echoes_input_and_resizes() {
        let m = test_module();
        let resp = m
            .create_session(
                "dev1",
                &TerminalCreateRequest {
                    cols: 80,
                    rows: 24,
                    ssh_profile: None,
                },
            )
            .unwrap();
        assert!(resp.ws_path.ends_with(&resp.session_id));
        let mut att = m.attach(&resp.session_id, "dev1", None).unwrap();
        att.resize(100, 30).unwrap();
        assert_eq!(att.info.cols, 80);
        att.write_input(b"echo TRIHELM_HELLO\n").unwrap();
        let out = read_until(&mut att, "TRIHELM_HELLO").await;
        assert!(out.contains("TRIHELM_HELLO"), "got: {out:?}");
        let list = m.list_sessions("dev1");
        assert_eq!(list.sessions.len(), 1);
        assert_eq!(list.sessions[0].cols, 100);
        assert!(m.list_sessions("dev2").sessions.is_empty());
    }

    #[tokio::test]
    async fn other_device_cannot_attach_or_close() {
        let m = test_module();
        let resp = m
            .create_session("dev1", &TerminalCreateRequest::default())
            .unwrap();
        assert!(
            matches!(m.attach(&resp.session_id, "dev2", None), Err(e) if e.code == ERR_FORBIDDEN)
        );
        assert!(
            matches!(m.close_session(&resp.session_id, "dev2", false), Err(e) if e.code == ERR_FORBIDDEN)
        );
        assert_eq!(m.session_count(), 1);
    }

    #[tokio::test]
    async fn replay_from_cursor_returns_missed_bytes_once() {
        let m = test_module();
        let resp = m
            .create_session("dev1", &TerminalCreateRequest::default())
            .unwrap();
        let mut att = m.attach(&resp.session_id, "dev1", None).unwrap();
        att.write_input(b"echo FIRST\n").unwrap();
        let out = read_until(&mut att, "FIRST").await;
        assert!(out.contains("FIRST"));
        // Let the shell finish echoing/printing the command before snapshotting the cursor.
        tokio::time::sleep(Duration::from_millis(200)).await;
        let cursor = {
            let s = m
                .sessions
                .lock()
                .sessions
                .get(&resp.session_id)
                .unwrap()
                .clone();

            s.state.lock().total_written
        };
        m.detach(&resp.session_id, "dev1", att.epoch);
        // Produce output while detached.
        let session = m
            .sessions
            .lock()
            .sessions
            .get(&resp.session_id)
            .unwrap()
            .clone();
        session.write_input(b"echo SECOND\n").unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
        let att2 = m.attach(&resp.session_id, "dev1", Some(cursor)).unwrap();
        assert!(!att2.stale);
        assert_eq!(att2.replay_start_seq, cursor);
        let replay = String::from_utf8_lossy(&att2.replay).to_string();
        assert!(replay.contains("SECOND"), "replay: {replay:?}");
        assert!(
            !replay.contains("FIRST"),
            "old bytes must not be replayed: {replay:?}"
        );
        // Attaching with the up-to-date cursor replays nothing.
        let att3 = m
            .attach(&resp.session_id, "dev1", Some(att2.current_seq))
            .unwrap();
        assert!(att3.replay.is_empty());
        assert!(!att3.stale);
    }

    #[tokio::test]
    async fn stale_detach_does_not_detach_newer_attachment() {
        let m = test_module();
        let resp = m
            .create_session("dev1", &TerminalCreateRequest::default())
            .unwrap();
        let att1 = m.attach(&resp.session_id, "dev1", None).unwrap();
        let att2 = m.attach(&resp.session_id, "dev1", None).unwrap();
        assert_ne!(att1.epoch, att2.epoch);
        // Delayed detach of the old socket must not mark the newer attachment unattached.
        m.detach(&resp.session_id, "dev1", att1.epoch);
        assert!(m.list_sessions("dev1").sessions[0].attached);
        m.detach(&resp.session_id, "dev1", att2.epoch);
        assert!(!m.list_sessions("dev1").sessions[0].attached);
        let _ = m.close_session(&resp.session_id, "dev1", true);
    }

    #[tokio::test]
    async fn stale_cursor_replays_ring_and_sets_stale() {
        let m = TerminalModule::new(TerminalConfig {
            shell: Some("/bin/sh".into()),
            ring_bytes: 4096,
            cwd: "/tmp".into(),
            ..TerminalConfig::default()
        });
        let resp = m
            .create_session("dev1", &TerminalCreateRequest::default())
            .unwrap();
        let mut att = m.attach(&resp.session_id, "dev1", None).unwrap();
        // The marker is built with octal escapes so the command echo does not contain it:
        // read_until must wait for the shell to finish the loop and print the marker.
        att.write_input(
            b"i=0; while [ $i -lt 300 ]; do echo 123456789012345678901234567890; i=$((i+1)); done; printf '\\101\\101\\101\\101\\101\\n'\n",
        )
        .unwrap();
        let out = read_until(&mut att, "AAAAA").await;
        assert!(out.contains("AAAAA"), "shell did not print marker: {out:?}");
        // Wait until the ring is full and the oldest bytes were dropped.
        let session = m
            .sessions
            .lock()
            .sessions
            .get(&resp.session_id)
            .unwrap()
            .clone();
        let mut full = false;
        for _ in 0..50 {
            full = {
                let st = session.state.lock();
                st.total_written > st.ring_capacity as u64 && st.ring.len() == st.ring_capacity
            };
            if full {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(full, "terminal ring did not fill");
        let att2 = m.attach(&resp.session_id, "dev1", Some(0)).unwrap();
        assert!(att2.stale);
        assert!(att2.replay_start_seq > 0);
        assert!(String::from_utf8_lossy(&att2.replay).contains("AAAAA"));
    }

    #[tokio::test]
    async fn close_kills_process_and_removes_session() {
        let m = test_module();
        let resp = m
            .create_session("dev1", &TerminalCreateRequest::default())
            .unwrap();
        let mut att = m.attach(&resp.session_id, "dev1", None).unwrap();
        att.write_input(b"sleep 30\n").unwrap();
        tokio::time::sleep(Duration::from_millis(150)).await;
        m.close_session(&resp.session_id, "dev1", false).unwrap();
        assert_eq!(m.session_count(), 0);
        // Wait for exit event (SIGTERM or forced SIGKILL).
        let mut saw_exit = false;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(4);
        while tokio::time::Instant::now() < deadline {
            match timeout(Duration::from_millis(300), att.events.recv()).await {
                Ok(Ok(SessionEvent::Exited { .. }))
                | Ok(Err(broadcast::error::RecvError::Closed)) => {
                    saw_exit = true;
                    break;
                }
                _ => {}
            }
        }
        assert!(saw_exit, "session should report exit after close");
        assert!(
            matches!(m.attach(&resp.session_id, "dev1", None), Err(e) if e.code == ERR_NOT_FOUND)
        );
    }

    #[tokio::test]
    async fn max_sessions_limit_enforced() {
        let m = TerminalModule::new(TerminalConfig {
            shell: Some("/bin/sh".into()),
            max_sessions: 1,
            cwd: "/tmp".into(),
            ..TerminalConfig::default()
        });
        let a = m
            .create_session("dev1", &TerminalCreateRequest::default())
            .unwrap();
        let err = m
            .create_session("dev1", &TerminalCreateRequest::default())
            .unwrap_err();
        assert_eq!(err.code, ERR_CONFLICT);
        m.close_session(&a.session_id, "dev1", true).unwrap();
    }

    #[test]
    fn disabled_module_rejects_session_creation() {
        let m = TerminalModule::new(TerminalConfig {
            enabled: false,
            shell: Some("/bin/sh".into()),
            cwd: "/tmp".into(),
            ..TerminalConfig::default()
        });
        let err = m
            .create_session("dev1", &TerminalCreateRequest::default())
            .unwrap_err();
        assert_eq!(err.code, ERR_INVALID_STATE);
        assert_eq!(m.session_count(), 0);
    }

    #[tokio::test]
    async fn unattached_session_expires_after_ttl_but_attached_one_does_not() {
        let m = test_module();
        let resp = m
            .create_session("dev1", &TerminalCreateRequest::default())
            .unwrap();
        m.reap_expired(resp.info.created_at + 61_000);
        assert_eq!(m.session_count(), 0);
        assert!(matches!(
            m.attach(&resp.session_id, "dev1", None),
            Err(e) if e.code == ERR_NOT_FOUND
        ));

        let resp2 = m
            .create_session("dev1", &TerminalCreateRequest::default())
            .unwrap();
        let att = m.attach(&resp2.session_id, "dev1", None).unwrap();
        m.reap_expired(resp2.info.created_at + 61_000);
        assert_eq!(m.session_count(), 1);
        m.detach(&resp2.session_id, "dev1", att.epoch);
        m.reap_expired(now_ms() + 61_000);
        assert_eq!(m.session_count(), 0);
    }

    #[tokio::test]
    async fn reaper_task_removes_unattached_session_when_started() {
        let m = Arc::new(TerminalModule::new(TerminalConfig {
            enabled: true,
            shell: Some("/bin/sh".into()),
            detach_ttl_s: 0,
            cwd: "/tmp".into(),
            ..TerminalConfig::default()
        }));
        let dir = TempDataDir::new();
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let ctx = ModuleCtx {
            data_dir: dir.path().into(),
            events: trihelm_core::EventBus::new(8),
            audit: Arc::new(trihelm_core::NoopAudit),
            shutdown: shutdown_rx,
        };
        m.start(ctx).await.unwrap();
        let resp = m
            .create_session("dev1", &TerminalCreateRequest::default())
            .unwrap();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while m.session_count() > 0 && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert_eq!(
            m.session_count(),
            0,
            "reaper must remove unattached session"
        );
        assert!(matches!(
            m.attach(&resp.session_id, "dev1", None),
            Err(e) if e.code == ERR_NOT_FOUND
        ));
        let _ = shutdown_tx.send(true);
        m.stop().await.unwrap();
    }

    #[test]
    fn concurrent_create_reserves_max_sessions_slot() {
        use std::sync::Barrier;
        let m = Arc::new(TerminalModule::new(TerminalConfig {
            enabled: true,
            shell: Some("/bin/sh".into()),
            max_sessions: 1,
            cwd: "/tmp".into(),
            ..TerminalConfig::default()
        }));
        let n = 6;
        let barrier = Barrier::new(n);
        let results: Vec<Result<TerminalCreateResponse, RpcError>> = std::thread::scope(|s| {
            let handles: Vec<_> = (0..n)
                .map(|_| {
                    let m = &m;
                    let barrier = &barrier;
                    s.spawn(move || {
                        barrier.wait();
                        m.create_session("dev1", &TerminalCreateRequest::default())
                    })
                })
                .collect();
            handles.into_iter().map(|h| h.join().unwrap()).collect()
        });
        let mut ok = Vec::new();
        for r in results {
            match r {
                Ok(resp) => ok.push(resp),
                Err(e) => assert_eq!(e.code, ERR_CONFLICT),
            }
        }
        assert_eq!(ok.len(), 1, "only one concurrent create may win the slot");
        assert_eq!(m.session_count(), 1);
        m.close_session(&ok[0].session_id, "dev1", true).unwrap();
        assert_eq!(m.session_count(), 0);
    }

    #[test]
    fn failed_spawn_releases_reserved_slot() {
        let m = TerminalModule::new(TerminalConfig {
            enabled: true,
            shell: Some("/nonexistent/trihelm-test-shell".into()),
            max_sessions: 1,
            cwd: "/tmp".into(),
            ..TerminalConfig::default()
        });
        assert!(
            m.create_session("dev1", &TerminalCreateRequest::default())
                .is_err()
        );
        assert_eq!(m.session_count(), 0);
        assert_eq!(m.sessions.lock().reserved, 0);
    }

    #[tokio::test]
    async fn exit_clears_pid_and_terminate_ignores_exited_session() {
        let m = test_module();
        let resp = m
            .create_session("dev1", &TerminalCreateRequest::default())
            .unwrap();
        let session = m
            .sessions
            .lock()
            .sessions
            .get(&resp.session_id)
            .unwrap()
            .clone();
        let att = m.attach(&resp.session_id, "dev1", None).unwrap();
        assert!(session.state.lock().pid.is_some());
        att.write_input(b"exit\n").unwrap();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(4);
        while !session.state.lock().exited && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
        let st = session.state.lock();
        assert!(st.exited, "shell should exit");
        assert!(st.pid.is_none(), "stored PID must be cleared on exit");
        assert!(st.pid_start_time.is_none());
        drop(st);
        // Calling terminate after exit must be a no-op (no signal to a recycled PID).
        session.terminate(true);
        m.close_session(&resp.session_id, "dev1", true).unwrap();
    }

    #[test]
    fn signal_pid_skips_recycled_start_time() {
        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let pid = child.id();
        let start = proc_start_time(pid).expect("proc start time");
        signal_pid(pid, Some(start + 1), true);
        std::thread::sleep(Duration::from_millis(100));
        assert!(
            child.try_wait().unwrap().is_none(),
            "mismatched start time must not signal the process"
        );
        child.kill().unwrap();
        let _ = child.wait();
    }

    #[test]
    fn ssh_profile_validation_rejects_bad_inputs() {
        let dir = TempDataDir::new();
        let m = test_module().with_data_dir(dir.path());
        let base = profile_req();
        let long_key = dir.path().join("bad;key");
        std::fs::write(&long_key, b"x").unwrap();
        let cases = vec![
            SshProfileCreateRequest {
                name: String::new(),
                ..base.clone()
            },
            SshProfileCreateRequest {
                name: "a".repeat(65),
                ..base.clone()
            },
            SshProfileCreateRequest {
                name: "bad\nname".into(),
                ..base.clone()
            },
            SshProfileCreateRequest {
                name: "   ".into(),
                ..base.clone()
            },
            SshProfileCreateRequest {
                host: String::new(),
                ..base.clone()
            },
            SshProfileCreateRequest {
                host: "bad host".into(),
                ..base.clone()
            },
            SshProfileCreateRequest {
                host: "host;rm".into(),
                ..base.clone()
            },
            SshProfileCreateRequest {
                host: "-host".into(),
                ..base.clone()
            },
            SshProfileCreateRequest {
                host: "host-".into(),
                ..base.clone()
            },
            SshProfileCreateRequest {
                host: "a..b".into(),
                ..base.clone()
            },
            SshProfileCreateRequest {
                host: "999.999.999.999".into(),
                ..base.clone()
            },
            SshProfileCreateRequest {
                host: "256.1.1.1".into(),
                ..base.clone()
            },
            SshProfileCreateRequest {
                host: "host_with_underscore".into(),
                ..base.clone()
            },
            SshProfileCreateRequest {
                host: "[::1]".into(),
                ..base.clone()
            },
            SshProfileCreateRequest {
                host: "fe80::1%eth0".into(),
                ..base.clone()
            },
            SshProfileCreateRequest {
                host: format!("{}.com", "a".repeat(64)),
                ..base.clone()
            },
            SshProfileCreateRequest {
                user: String::new(),
                ..base.clone()
            },
            SshProfileCreateRequest {
                user: "a".repeat(33),
                ..base.clone()
            },
            SshProfileCreateRequest {
                user: "bad user".into(),
                ..base.clone()
            },
            SshProfileCreateRequest {
                user: "bad;user".into(),
                ..base.clone()
            },
            SshProfileCreateRequest {
                user: "-root".into(),
                ..base.clone()
            },
            SshProfileCreateRequest {
                port: 0,
                ..base.clone()
            },
            SshProfileCreateRequest {
                key_path: Some("id_ed25519".into()),
                ..base.clone()
            },
            SshProfileCreateRequest {
                key_path: Some(
                    dir.path()
                        .join("missing-key")
                        .to_string_lossy()
                        .into_owned(),
                ),
                ..base.clone()
            },
            SshProfileCreateRequest {
                key_path: Some(dir.path().to_string_lossy().into_owned()),
                ..base.clone()
            },
            SshProfileCreateRequest {
                key_path: Some(long_key.to_string_lossy().into_owned()),
                ..base.clone()
            },
        ];
        for bad in cases {
            let err = m.create_profile(&bad).unwrap_err();
            assert_eq!(
                err.code,
                trihelm_protocol::ERR_INVALID_PARAMS,
                "request should be rejected: {bad:?}"
            );
        }
        assert!(m.list_profiles().unwrap().is_empty());
        assert!(!dir.path().join("ssh_profiles.json").exists());
    }

    #[test]
    fn ssh_profile_validation_accepts_valid_hosts_and_key() {
        let dir = TempDataDir::new();
        let key = key_file(dir.path());
        let m = test_module().with_data_dir(dir.path());
        let mut req = profile_req();
        req.key_path = Some(key.to_string_lossy().into_owned());
        let created = m.create_profile(&req).unwrap();
        assert_eq!(created.key_path, req.key_path);
        assert_eq!(created.port, 22);
        for (i, host) in [
            "localhost",
            "server.lan",
            "example.com.",
            "xn--bcher-kva.example",
            "::1",
            "2001:db8::1",
            "192.0.2.10",
        ]
        .iter()
        .enumerate()
        {
            let req = SshProfileCreateRequest {
                name: format!("profile {i}"),
                host: (*host).into(),
                port: 65535,
                user: "user_1-x.y".into(),
                key_path: None,
            };
            m.create_profile(&req)
                .unwrap_or_else(|e| panic!("host {host} should be valid: {e}"));
        }
        assert_eq!(m.list_profiles().unwrap().len(), 8);
    }

    #[test]
    fn profile_crud_persists_private_json_atomically() {
        let dir = TempDataDir::new();
        let m = test_module().with_data_dir(dir.path());
        let created = m.create_profile(&profile_req()).unwrap();
        let path = dir.path().join("ssh_profiles.json");
        let meta = std::fs::metadata(&path).unwrap();
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        let mut names: Vec<String> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        assert_eq!(names, vec!["ssh_profiles.json".to_string()]);
        let raw = std::fs::read(&path).unwrap();
        let parsed: Vec<SshProfile> = serde_json::from_slice(&raw).unwrap();
        assert_eq!(parsed, vec![created.clone()]);
        let text = String::from_utf8(raw).unwrap().to_lowercase();
        assert!(!text.contains("password"));
        assert!(!text.contains("secret"));
        assert!(!text.contains("passphrase"));

        // A fresh module reloads the same profile from disk.
        let m2 = test_module().with_data_dir(dir.path());
        assert_eq!(m2.list_profiles().unwrap(), vec![created.clone()]);
        m2.delete_profile(&created.id).unwrap();
        assert!(m2.list_profiles().unwrap().is_empty());
        let raw = std::fs::read(&path).unwrap();
        let parsed: Vec<SshProfile> = serde_json::from_slice(&raw).unwrap();
        assert!(parsed.is_empty());
        let err = m2.delete_profile(&created.id).unwrap_err();
        assert_eq!(err.code, ERR_NOT_FOUND);
        let err = m2.delete_profile("../bad").unwrap_err();
        assert_eq!(err.code, trihelm_protocol::ERR_INVALID_PARAMS);
    }

    #[test]
    fn profile_persist_failure_keeps_memory_and_cleans_temp_file() {
        let dir = TempDataDir::new();
        let m = test_module().with_data_dir(dir.path());
        let first = m.create_profile(&profile_req()).unwrap();
        let path = dir.path().join("ssh_profiles.json");
        // Turn the destination into a directory so the atomic rename fails.
        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir(&path).unwrap();
        let second = SshProfileCreateRequest {
            name: "second".into(),
            ..profile_req()
        };
        let err = m.create_profile(&second).unwrap_err();
        assert_eq!(err.code, trihelm_protocol::ERR_INTERNAL);
        assert_eq!(m.list_profiles().unwrap(), vec![first.clone()]);
        let leftovers: Vec<String> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|name| name.starts_with(".ssh_profiles.json.tmp-"))
            .collect();
        assert!(
            leftovers.is_empty(),
            "temp files left behind: {leftovers:?}"
        );
        let err = m.delete_profile(&first.id).unwrap_err();
        assert_eq!(err.code, trihelm_protocol::ERR_INTERNAL);
        assert_eq!(m.list_profiles().unwrap(), vec![first]);
    }

    #[test]
    fn profile_create_requires_configured_data_dir() {
        let m = test_module();
        assert!(m.list_profiles().unwrap().is_empty());
        let err = m.create_profile(&profile_req()).unwrap_err();
        assert_eq!(err.code, ERR_INVALID_STATE);
    }

    #[test]
    fn profile_store_rejects_corrupt_or_tampered_json() {
        let dir = TempDataDir::new();
        std::fs::write(dir.path().join("ssh_profiles.json"), b"{not json").unwrap();
        let m = test_module().with_data_dir(dir.path());
        assert_eq!(
            m.list_profiles().unwrap_err().code,
            trihelm_protocol::ERR_INTERNAL
        );

        let dir2 = TempDataDir::new();
        let bad_profile = SshProfile {
            id: "p1".into(),
            name: "bad".into(),
            host: "host;rm".into(),
            port: 22,
            user: "admin".into(),
            key_path: None,
            created_at_ms: 1,
        };
        std::fs::write(
            dir2.path().join("ssh_profiles.json"),
            serde_json::to_vec(&vec![bad_profile]).unwrap(),
        )
        .unwrap();
        let m2 = test_module().with_data_dir(dir2.path());
        assert_eq!(
            m2.list_profiles().unwrap_err().code,
            trihelm_protocol::ERR_INTERNAL
        );
    }

    #[tokio::test]
    async fn start_loads_profiles_and_rejects_corrupt_file() {
        let dir = TempDataDir::new();
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let m = test_module();
        let ctx = ModuleCtx {
            data_dir: dir.path().into(),
            events: trihelm_core::EventBus::new(8),
            audit: Arc::new(trihelm_core::NoopAudit),
            shutdown: shutdown_rx.clone(),
        };
        m.start(ctx).await.unwrap();
        let created = m.create_profile(&profile_req()).unwrap();
        assert!(dir.path().join("ssh_profiles.json").exists());

        let reloaded = test_module();
        let ctx2 = ModuleCtx {
            data_dir: dir.path().into(),
            events: trihelm_core::EventBus::new(8),
            audit: Arc::new(trihelm_core::NoopAudit),
            shutdown: shutdown_rx,
        };
        reloaded.start(ctx2).await.unwrap();
        assert_eq!(reloaded.list_profiles().unwrap(), vec![created]);
        let _ = shutdown_tx.send(true);
        m.stop().await.unwrap();
        reloaded.stop().await.unwrap();

        let bad_dir = TempDataDir::new();
        std::fs::write(bad_dir.path().join("ssh_profiles.json"), b"not-json").unwrap();
        let (_tx2, rx2) = tokio::sync::watch::channel(false);
        let ctx3 = ModuleCtx {
            data_dir: bad_dir.path().into(),
            events: trihelm_core::EventBus::new(8),
            audit: Arc::new(trihelm_core::NoopAudit),
            shutdown: rx2,
        };
        assert!(test_module().start(ctx3).await.is_err());
    }

    #[tokio::test]
    async fn profile_rpc_crud_metadata_and_no_secrets() {
        let dir = TempDataDir::new();
        let m = test_module().with_data_dir(dir.path());
        let mut reg = ModuleRegistry::new();
        reg.add_manifest(m.manifest());
        m.register(&mut reg).unwrap();
        let list_meta = reg.meta("terminal.profiles.list").unwrap();
        assert_eq!(list_meta.permission, "terminal.open");
        assert!(!list_meta.mutating);
        assert!(!list_meta.audit);
        for method in ["terminal.profiles.create", "terminal.profiles.delete"] {
            let meta = reg.meta(method).unwrap();
            assert_eq!(meta.permission, "terminal.open");
            assert!(meta.mutating, "{method} must be mutating");
            assert!(meta.audit, "{method} must be audited");
            assert_eq!(meta.confirm, ConfirmKind::None);
        }

        let ctx = trihelm_core::owner_ctx(false);
        let initial = reg
            .call("terminal.profiles.list", ctx.clone(), json!(null))
            .await
            .unwrap();
        assert_eq!(initial, json!({"profiles": []}));

        let created = reg
            .call(
                "terminal.profiles.create",
                ctx.clone(),
                json!({
                    "name": "Дом",
                    "host": "192.0.2.10",
                    "port": 22,
                    "user": "admin",
                    "password": "hunter2"
                }),
            )
            .await
            .unwrap();
        assert_eq!(created["name"], "Дом");
        assert_eq!(created["host"], "192.0.2.10");
        assert_eq!(created["port"], 22);
        assert_eq!(created["user"], "admin");
        assert!(created["key_path"].is_null());
        assert!(created["created_at_ms"].as_u64().unwrap() > 0);
        assert!(!created.to_string().contains("hunter2"));
        let raw = std::fs::read_to_string(dir.path().join("ssh_profiles.json")).unwrap();
        assert!(!raw.contains("hunter2"));
        let id = created["id"].as_str().unwrap().to_string();

        let listed = reg
            .call("terminal.profiles.list", ctx.clone(), json!(null))
            .await
            .unwrap();
        assert_eq!(listed["profiles"].as_array().unwrap().len(), 1);
        assert_eq!(listed["profiles"][0]["id"], id);

        let deleted = reg
            .call("terminal.profiles.delete", ctx.clone(), json!({"id": id}))
            .await
            .unwrap();
        assert_eq!(deleted, json!({"deleted": true}));
        let err = reg
            .call("terminal.profiles.delete", ctx.clone(), json!({"id": id}))
            .await
            .unwrap_err();
        assert_eq!(err.code, ERR_NOT_FOUND);

        let err = reg
            .call(
                "terminal.profiles.create",
                ctx.clone(),
                json!({"name": "x", "host": "bad host", "port": 22, "user": "admin"}),
            )
            .await
            .unwrap_err();
        assert_eq!(err.code, trihelm_protocol::ERR_INVALID_PARAMS);
        let err = reg
            .call("terminal.profiles.create", ctx, json!({"name": "x"}))
            .await
            .unwrap_err();
        assert_eq!(err.code, trihelm_protocol::ERR_INVALID_PARAMS);
    }

    #[test]
    fn concurrent_profile_create_keeps_all_entries_and_valid_json() {
        let dir = TempDataDir::new();
        let m = Arc::new(test_module().with_data_dir(dir.path()));
        let n = 6;
        let handles: Vec<_> = (0..n)
            .map(|i| {
                let m = m.clone();
                std::thread::spawn(move || {
                    let req = SshProfileCreateRequest {
                        name: format!("profile {i}"),
                        host: "127.0.0.1".into(),
                        port: 22,
                        user: "admin".into(),
                        key_path: None,
                    };
                    m.create_profile(&req).unwrap()
                })
            })
            .collect();
        let mut ids = std::collections::HashSet::new();
        for handle in handles {
            ids.insert(handle.join().unwrap().id);
        }
        assert_eq!(ids.len(), n);
        let profiles = m.list_profiles().unwrap();
        assert_eq!(profiles.len(), n);
        let raw = std::fs::read(dir.path().join("ssh_profiles.json")).unwrap();
        let parsed: Vec<SshProfile> = serde_json::from_slice(&raw).unwrap();
        assert_eq!(parsed.len(), n);
        let names: Vec<String> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names, vec!["ssh_profiles.json".to_string()]);
    }

    #[test]
    fn ssh_argv_builder_matches_contract() {
        let profile = SshProfile {
            id: "p1".into(),
            name: "Дом".into(),
            host: "server.lan".into(),
            port: 2222,
            user: "admin".into(),
            key_path: None,
            created_at_ms: 1,
        };
        assert_eq!(
            ssh_argv(&profile),
            vec![
                "/usr/bin/ssh",
                "-tt",
                "-p",
                "2222",
                "-o",
                "StrictHostKeyChecking=accept-new",
                "-o",
                "ServerAliveInterval=30",
                "-o",
                "ServerAliveCountMax=3",
                "-l",
                "admin",
                "server.lan",
            ]
        );
        let with_key = SshProfile {
            key_path: Some("/home/admin/.ssh/id_ed25519".into()),
            ..profile
        };
        assert_eq!(
            ssh_argv(&with_key),
            vec![
                "/usr/bin/ssh",
                "-tt",
                "-p",
                "2222",
                "-o",
                "StrictHostKeyChecking=accept-new",
                "-o",
                "ServerAliveInterval=30",
                "-o",
                "ServerAliveCountMax=3",
                "-i",
                "/home/admin/.ssh/id_ed25519",
                "-l",
                "admin",
                "server.lan",
            ]
        );
    }

    #[tokio::test]
    async fn create_session_rejects_missing_or_invalid_ssh_profile() {
        let dir = TempDataDir::new();
        let m = test_module().with_data_dir(dir.path());
        let missing = TerminalCreateRequest {
            ssh_profile: Some("missing".into()),
            ..TerminalCreateRequest::default()
        };
        let err = m.create_session("dev1", &missing).unwrap_err();
        assert_eq!(err.code, trihelm_protocol::ERR_INVALID_PARAMS);
        assert_eq!(m.session_count(), 0);
        assert_eq!(m.sessions.lock().reserved, 0);
        let empty = TerminalCreateRequest {
            ssh_profile: Some(String::new()),
            ..TerminalCreateRequest::default()
        };
        assert_eq!(
            m.create_session("dev1", &empty).unwrap_err().code,
            trihelm_protocol::ERR_INVALID_PARAMS
        );

        let profile = m.create_profile(&profile_req()).unwrap();
        let valid_req = TerminalCreateRequest {
            ssh_profile: Some(profile.id.clone()),
            ..TerminalCreateRequest::default()
        };
        m.delete_profile(&profile.id).unwrap();
        assert_eq!(
            m.create_session("dev1", &valid_req).unwrap_err().code,
            trihelm_protocol::ERR_INVALID_PARAMS
        );

        // The key file must still exist, belong to the agent and be readable at spawn time.
        let key = key_file(dir.path());
        let with_key = m
            .create_profile(&SshProfileCreateRequest {
                name: "key".into(),
                host: "server.lan".into(),
                port: 22,
                user: "admin".into(),
                key_path: Some(key.to_string_lossy().into_owned()),
            })
            .unwrap();
        std::fs::remove_file(&key).unwrap();
        let req = TerminalCreateRequest {
            ssh_profile: Some(with_key.id),
            ..TerminalCreateRequest::default()
        };
        assert_eq!(
            m.create_session("dev1", &req).unwrap_err().code,
            trihelm_protocol::ERR_INVALID_PARAMS
        );
        assert_eq!(m.session_count(), 0);
        assert_eq!(m.sessions.lock().reserved, 0);
    }

    #[tokio::test]
    async fn ssh_profile_session_spawns_argv_with_title_and_home_cwd() {
        let dir = TempDataDir::new();
        let m = test_module().with_data_dir(dir.path());
        let profile = m
            .create_profile(&SshProfileCreateRequest {
                name: "fake".into(),
                host: "example.test".into(),
                port: 2200,
                user: "deploy".into(),
                key_path: None,
            })
            .unwrap();
        let argv_file = dir.path().join("argv.txt");
        let script = dir.path().join("fake-ssh.sh");
        std::fs::write(
            &script,
            format!(
                "#!/bin/sh\nprintf '%s\\n' \"$@\" > '{}'\nsleep 30\n",
                argv_file.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        let req = TerminalCreateRequest {
            cols: 80,
            rows: 24,
            ssh_profile: Some(profile.id.clone()),
        };
        let resp = m
            .create_session_with_bin("dev1", &req, Some(script.to_str().unwrap()))
            .unwrap();
        assert_eq!(resp.info.title, "ssh: deploy@example.test");
        assert_eq!(resp.info.cwd, std::env::var("HOME").unwrap());
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while !argv_file.exists() && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let raw = std::fs::read(&argv_file).expect("fake ssh should record its argv");
        let args: Vec<String> = String::from_utf8_lossy(&raw)
            .lines()
            .map(|s| s.to_string())
            .collect();
        assert_eq!(
            args,
            vec![
                "-tt",
                "-p",
                "2200",
                "-o",
                "StrictHostKeyChecking=accept-new",
                "-o",
                "ServerAliveInterval=30",
                "-o",
                "ServerAliveCountMax=3",
                "-l",
                "deploy",
                "example.test",
            ]
        );
        // Deleting the saved profile must not disturb an already running session.
        m.delete_profile(&profile.id).unwrap();
        assert_eq!(m.session_count(), 1);
        m.close_session(&resp.session_id, "dev1", true).unwrap();
    }

    #[test]
    fn ssh_spawn_failure_is_graceful_and_releases_reservation() {
        let dir = TempDataDir::new();
        let m = test_module().with_data_dir(dir.path());
        let profile = m.create_profile(&profile_req()).unwrap();
        let req = TerminalCreateRequest {
            ssh_profile: Some(profile.id),
            ..TerminalCreateRequest::default()
        };
        let err = m
            .create_session_with_bin("dev1", &req, Some("/nonexistent/trihelm-test-ssh"))
            .unwrap_err();
        assert_eq!(err.code, trihelm_protocol::ERR_INTERNAL);
        assert_eq!(m.session_count(), 0);
        assert_eq!(m.sessions.lock().reserved, 0);
    }
}
