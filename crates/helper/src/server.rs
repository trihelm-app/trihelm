//! Privileged helper server.

use std::collections::BTreeSet;
use std::io;
use std::net::IpAddr;
use std::os::fd::FromRawFd;
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::ExitStatus;
use std::sync::Arc;
use std::time::Duration;

use serde_json::json;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixListener;
use tokio::process::Command;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use trihelm_protocol::{
    HELPER_PROTOCOL_VERSION, HelperEnvelope, HelperRequest, HelperResponse, HostGroup, HostUser,
    HostUsersListResponse, raid_min_devices, valid_block_device_path, valid_helper_absolute_path,
    valid_luks_mapper, valid_luks_passphrase, valid_os_name, valid_os_shell, valid_package_name,
    valid_raid_level, valid_raid_name, valid_system_action, valid_systemd_unit,
    valid_update_health_url, valid_version,
};

use crate::{
    COMMAND_TIMEOUT, MAX_CONNECTIONS, MAX_REQUEST_BYTES, MAX_RESPONSE_BYTES, MAX_RULESET_BYTES,
};

const REQUEST_READ_TIMEOUT: Duration = Duration::from_secs(10);
const RESPONSE_WRITE_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_CAPTURE_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone)]
pub struct HelperServerConfig {
    pub socket_path: PathBuf,
    pub allow_uid: u32,
    pub systemctl_path: PathBuf,
    pub nft_path: PathBuf,
    pub apt_get_path: PathBuf,
    pub useradd_path: PathBuf,
    pub usermod_path: PathBuf,
    pub userdel_path: PathBuf,
    pub groupadd_path: PathBuf,
    pub groupdel_path: PathBuf,
    pub mdadm_path: PathBuf,
    pub cryptsetup_path: PathBuf,
    /// When set, `/dev/<name>` block devices resolve under this directory (tests only).
    pub block_device_root: Option<PathBuf>,
    /// Mount table (default `/proc/mounts`; override in tests).
    pub mounts_path: PathBuf,
    /// Software RAID state (default `/proc/mdstat`; override in tests).
    pub mdstat_path: PathBuf,
    /// Directory containing passwd/group/shadow/shells (override in tests).
    pub etc_dir: PathBuf,
    /// Group that owns the helper socket (0660). `None` keeps the process primary group and is
    /// used by tests on environments without the host `admin` group.
    pub socket_group: Option<String>,
    /// Install root replaced by verified server updates (`/opt/trihelm`).
    pub install_root: PathBuf,
    /// Path to the helper binary used to launch the detached post-update watcher.
    pub helper_bin: PathBuf,
    /// systemd-run binary used to launch the detached post-update watcher.
    pub systemd_run_path: PathBuf,
    /// Pinned Ed25519 public key that signs update checksums.
    pub update_public_key: String,
    /// Delay before the watcher restarts services (tests shorten this).
    pub update_watcher_delay_ms: u64,
}

impl HelperServerConfig {
    pub fn new(socket_path: PathBuf, allow_uid: u32) -> Self {
        Self {
            socket_path,
            allow_uid,
            systemctl_path: PathBuf::from("/usr/bin/systemctl"),
            nft_path: PathBuf::from("/usr/sbin/nft"),
            apt_get_path: PathBuf::from("/usr/bin/apt-get"),
            useradd_path: PathBuf::from("/usr/sbin/useradd"),
            usermod_path: PathBuf::from("/usr/sbin/usermod"),
            userdel_path: PathBuf::from("/usr/sbin/userdel"),
            groupadd_path: PathBuf::from("/usr/sbin/groupadd"),
            groupdel_path: PathBuf::from("/usr/sbin/groupdel"),
            mdadm_path: PathBuf::from("/usr/sbin/mdadm"),
            cryptsetup_path: PathBuf::from("/usr/sbin/cryptsetup"),
            block_device_root: None,
            mounts_path: PathBuf::from("/proc/mounts"),
            mdstat_path: PathBuf::from("/proc/mdstat"),
            etc_dir: PathBuf::from("/etc"),
            socket_group: Some("admin".into()),
            install_root: PathBuf::from("/opt/trihelm"),
            helper_bin: PathBuf::from("/opt/trihelm/bin/trihelm-helper"),
            systemd_run_path: PathBuf::from("/usr/bin/systemd-run"),
            update_public_key: trihelm_protocol::update::UPDATE_PUBLIC_KEY.to_string(),
            update_watcher_delay_ms: crate::update::DEFAULT_WATCHER_DELAY_MS,
        }
    }
}

pub fn listener_from_env_or_bind(socket_path: &Path) -> io::Result<UnixListener> {
    listener_from_env_or_bind_with_group(socket_path, Some("admin"))
}

fn listener_from_env_or_bind_with_group(
    socket_path: &Path,
    socket_group: Option<&str>,
) -> io::Result<UnixListener> {
    let listen_fds = std::env::var("LISTEN_FDS").ok();
    let listen_pid = std::env::var("LISTEN_PID").ok();
    if let Some(fd) = systemd_activation_fd(
        listen_fds.as_deref(),
        listen_pid.as_deref(),
        std::process::id(),
    ) {
        // SAFETY: systemd passed one listening Unix socket on fd 3 with LISTEN_PID
        // matching this process; ownership of the fd transfers to UnixListener.
        let std_listener = unsafe { std::os::unix::net::UnixListener::from_raw_fd(fd) };
        std_listener.set_nonblocking(true)?;
        return UnixListener::from_std(std_listener);
    }

    if let Some(parent) = socket_path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    let listener = UnixListener::bind(socket_path)?;
    if let Err(e) = set_socket_permissions(socket_path, socket_group) {
        drop(listener);
        let _ = std::fs::remove_file(socket_path);
        return Err(e);
    }
    Ok(listener)
}

fn set_socket_permissions(path: &Path, socket_group: Option<&str>) -> io::Result<()> {
    if let Some(name) = socket_group {
        let group = nix::unistd::Group::from_name(name)
            .map_err(io::Error::other)?
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("группа {name} не найдена: создайте её перед запуском trihelm-helper"),
                )
            })?;
        nix::unistd::chown(path, None, Some(group.gid))
            .map_err(|e| io::Error::other(format!("chown {}: {e}", path.display())))?;
    }
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o660))
}

pub async fn serve(config: HelperServerConfig) -> io::Result<()> {
    let listener =
        listener_from_env_or_bind_with_group(&config.socket_path, config.socket_group.as_deref())?;
    tracing::info!(socket = %config.socket_path.display(), "trihelm-helper запущен");
    serve_with_listener(listener, config).await
}

pub async fn serve_with_listener(
    listener: UnixListener,
    config: HelperServerConfig,
) -> io::Result<()> {
    let config = Arc::new(config);
    let semaphore = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    loop {
        let (stream, _addr) = listener.accept().await?;
        let permit = match semaphore.clone().acquire_owned().await {
            Ok(permit) => permit,
            Err(_) => return Ok(()),
        };
        let config = config.clone();
        tokio::spawn(async move {
            handle_connection(stream, config, permit).await;
        });
    }
}

async fn handle_connection(
    mut stream: tokio::net::UnixStream,
    config: Arc<HelperServerConfig>,
    _permit: OwnedSemaphorePermit,
) {
    let cred = match stream.peer_cred() {
        Ok(cred) => cred,
        Err(e) => {
            tracing::warn!(error = %e, "helper: не удалось получить SO_PEERCRED");
            return;
        }
    };
    if cred.uid() != config.allow_uid {
        tracing::warn!(
            uid = cred.uid(),
            allowed_uid = config.allow_uid,
            "helper: отклонено соединение с неразрешённым uid"
        );
        return;
    }

    let line = match read_line_bounded(&mut stream, MAX_REQUEST_BYTES, REQUEST_READ_TIMEOUT).await {
        Ok(Some(line)) => line,
        Ok(None) => return,
        Err(ReadError::TooLarge) => {
            let response = error_response(
                0,
                format!("запрос превышает {} КиБ", MAX_REQUEST_BYTES / 1024),
            );
            send_response(&mut stream, &response).await;
            return;
        }
        Err(ReadError::Timeout) => {
            tracing::debug!("helper: таймаут чтения запроса");
            return;
        }
        Err(ReadError::Io(e)) => {
            tracing::debug!(error = %e, "helper: ошибка чтения запроса");
            return;
        }
    };

    let envelope = match parse_envelope(&line) {
        Ok(envelope) => envelope,
        Err((id, error)) => {
            send_response(&mut stream, &error_response(id, error)).await;
            return;
        }
    };

    let response = match execute_request(&config, &envelope.request).await {
        Ok(result) => HelperResponse {
            v: HELPER_PROTOCOL_VERSION,
            id: envelope.id,
            ok: true,
            result: Some(result),
            error: None,
        },
        Err(error) => error_response(envelope.id, error),
    };
    tracing::debug!(
        id = envelope.id,
        op = request_op(&envelope.request),
        ok = response.ok,
        "helper: запрос обработан"
    );
    send_response(&mut stream, &response).await;
}

fn parse_envelope(bytes: &[u8]) -> Result<HelperEnvelope, (u64, String)> {
    let envelope: HelperEnvelope =
        serde_json::from_slice(bytes).map_err(|e| (0, format!("некорректный JSON: {e}")))?;
    if envelope.v != HELPER_PROTOCOL_VERSION {
        return Err((
            envelope.id,
            format!("неподдерживаемая версия протокола helper: {}", envelope.v),
        ));
    }
    Ok(envelope)
}

fn error_response(id: u64, error: impl Into<String>) -> HelperResponse {
    HelperResponse {
        v: HELPER_PROTOCOL_VERSION,
        id,
        ok: false,
        result: None,
        error: Some(error.into()),
    }
}

fn request_op(request: &HelperRequest) -> &'static str {
    match request {
        HelperRequest::Ping => "ping",
        HelperRequest::SystemdAction { .. } => "systemd_action",
        HelperRequest::NftApply { .. } => "nft_apply",
        HelperRequest::NftRead => "nft_read",
        HelperRequest::PackagesUpgrade => "packages_upgrade",
        HelperRequest::PackagesInstall { .. } => "packages_install",
        HelperRequest::UsersList => "users_list",
        HelperRequest::UsersCreate { .. } => "users_create",
        HelperRequest::UsersUpdate { .. } => "users_update",
        HelperRequest::UsersDelete { .. } => "users_delete",
        HelperRequest::GroupsCreate { .. } => "groups_create",
        HelperRequest::GroupsDelete { .. } => "groups_delete",
        HelperRequest::RaidCreate { .. } => "raid_create",
        HelperRequest::RaidStop { .. } => "raid_stop",
        HelperRequest::LuksFormat { .. } => "luks_format",
        HelperRequest::LuksOpen { .. } => "luks_open",
        HelperRequest::LuksClose { .. } => "luks_close",
        HelperRequest::TrihelmInstall { .. } => "trihelm_install",
    }
}

const STORAGE_COMMAND_TIMEOUT: Duration = Duration::from_secs(45);

fn validate_raid_devices(level: &str, devices: &[String]) -> Result<(), String> {
    let min = raid_min_devices(level);
    if devices.len() < min || devices.len() > 16 {
        return Err(format!(
            "для {level} нужно от {min} до 16 устройств (указано {})",
            devices.len()
        ));
    }
    if level == "raid10" && !devices.len().is_multiple_of(2) {
        return Err("raid10 требует чётное число устройств".into());
    }
    let mut seen = BTreeSet::new();
    for device in devices {
        if !valid_block_device_path(device) {
            return Err(format!("некорректный путь устройства: {device}"));
        }
        if !seen.insert(device.as_str()) {
            return Err(format!("устройство указано дважды: {device}"));
        }
    }
    Ok(())
}

fn device_fs_path(config: &HelperServerConfig, device: &str) -> PathBuf {
    match &config.block_device_root {
        Some(root) => root.join(device.trim_start_matches("/dev/")),
        None => PathBuf::from(device),
    }
}

fn ensure_block_device(config: &HelperServerConfig, device: &str) -> Result<(), String> {
    let path = device_fs_path(config, device);
    let meta = std::fs::metadata(&path).map_err(|_| format!("устройство не найдено: {device}"))?;
    if config.block_device_root.is_none() && !meta.file_type().is_block_device() {
        return Err(format!("не является блочным устройством: {device}"));
    }
    if config.block_device_root.is_some() && !meta.is_file() {
        return Err(format!("устройство не найдено: {device}"));
    }
    Ok(())
}

fn device_mounted(config: &HelperServerConfig, device: &str) -> bool {
    let text = std::fs::read_to_string(&config.mounts_path).unwrap_or_default();
    let path = device_fs_path(config, device);
    let canonical = std::fs::canonicalize(&path).ok();
    text.lines().any(|line| {
        let source = line.split_whitespace().next().unwrap_or("");
        let source = source.replace("\\040", " ");
        if source == device {
            return true;
        }
        !source.is_empty()
            && canonical.is_some()
            && std::fs::canonicalize(&source).ok() == canonical
    })
}

fn device_in_mdstat(config: &HelperServerConfig, device: &str) -> bool {
    let text = std::fs::read_to_string(&config.mdstat_path).unwrap_or_default();
    let base = device.rsplit('/').next().unwrap_or(device);
    text.lines().any(|line| {
        if line.starts_with(char::is_whitespace) {
            return false;
        }
        let Some((_, rest)) = line.split_once(':') else {
            return false;
        };
        rest.split_whitespace()
            .any(|token| token.contains('[') && token.split('[').next() == Some(base))
    })
}

fn ensure_unused_device(config: &HelperServerConfig, device: &str) -> Result<(), String> {
    ensure_block_device(config, device)?;
    if device_mounted(config, device) {
        return Err(format!("устройство смонтировано: {device}"));
    }
    if device_in_mdstat(config, device) {
        return Err(format!(
            "устройство уже используется RAID-массивом: {device}"
        ));
    }
    Ok(())
}

fn ensure_array_not_mounted(config: &HelperServerConfig, name: &str) -> Result<(), String> {
    let device = format!("/dev/md/{name}");
    if device_mounted(config, &device) {
        return Err(format!("RAID-массив смонтирован: {device}"));
    }
    Ok(())
}

const NFT_DEFAULT_PROTECTED_PORTS: [u16; 4] = [22, 9443, 8787, 8788];
const NFT_OWNERSHIP_COMMENT: &str = "managed-by:trihelm";

enum DropLine {
    Block {
        proto: String,
        port: u16,
        id: String,
    },
    RestrictV4 {
        proto: String,
        port: u16,
        id: String,
        sources: Vec<String>,
    },
    RestrictV6 {
        proto: String,
        port: u16,
        id: String,
        sources: Vec<String>,
    },
}

struct ParsedDropRule {
    proto: String,
    port: u16,
    id: String,
}

fn nft_valid_rule_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
}

fn nft_canonical_source(raw: &str, ipv4: bool) -> Result<(), String> {
    if raw.is_empty() || raw.len() > 64 {
        return Err("некорректный источник в правилах nft".into());
    }
    if raw.chars().any(|c| {
        c.is_whitespace() || c.is_control() || matches!(c, '"' | '{' | '}' | ',' | ';' | '$' | '\\')
    }) {
        return Err("некорректный источник в правилах nft".into());
    }
    let (ip_part, prefix_part) = match raw.split_once('/') {
        Some((ip, prefix)) => {
            if prefix.contains('/') {
                return Err("некорректный CIDR в правилах nft".into());
            }
            (ip, Some(prefix))
        }
        None => (raw, None),
    };
    let ip: IpAddr = ip_part
        .parse()
        .map_err(|_| "некорректный IP в правилах nft".to_string())?;
    if ip.is_ipv4() != ipv4 {
        return Err("семейство источника не совпадает с правилом nft".into());
    }
    let canonical = match prefix_part {
        Some(prefix) => {
            if prefix.is_empty() || !prefix.bytes().all(|b| b.is_ascii_digit()) {
                return Err("некорректная длина префикса в правилах nft".into());
            }
            let parsed: u8 = prefix
                .parse()
                .map_err(|_| "некорректная длина префикса в правилах nft".to_string())?;
            let max = if ipv4 { 32 } else { 128 };
            if parsed > max || parsed.to_string() != prefix {
                return Err("некорректная длина префикса в правилах nft".into());
            }
            format!("{ip}/{parsed}")
        }
        None => ip.to_string(),
    };
    if canonical != raw {
        return Err("источник в правилах nft не канонизирован".into());
    }
    Ok(())
}

fn nft_parse_sources(raw: &str, ipv4: bool) -> Result<Vec<String>, String> {
    if raw.is_empty() {
        return Err("пустой список источников в правилах nft".into());
    }
    let mut out: Vec<String> = Vec::new();
    for token in raw.split(", ") {
        nft_canonical_source(token, ipv4)?;
        if let Some(prev) = out.last()
            && prev.as_str() >= token
        {
            return Err("источники в правиле nft должны быть отсортированы без дублей".into());
        }
        out.push(token.to_string());
    }
    Ok(out)
}

fn nft_proto_port_prefix(s: &str) -> Result<(&str, u16, &str), String> {
    let (proto, rest) = s
        .split_once(' ')
        .ok_or_else(|| "некорректное правило nft".to_string())?;
    if !matches!(proto, "tcp" | "udp") {
        return Err("правило nft должно использовать tcp или udp".into());
    }
    let rest = rest
        .strip_prefix("dport ")
        .ok_or_else(|| "некорректное правило nft: ожидался dport".to_string())?;
    let (port_s, rest) = rest
        .split_once(' ')
        .ok_or_else(|| "некорректное правило nft: отсутствует порт".to_string())?;
    if port_s.is_empty() || !port_s.bytes().all(|b| b.is_ascii_digit()) {
        return Err("некорректный порт в правиле nft".into());
    }
    let port: u32 = port_s
        .parse()
        .map_err(|_| "некорректный порт в правиле nft".to_string())?;
    if port == 0 || port > u16::MAX as u32 || port.to_string() != port_s {
        return Err("некорректный порт в правиле nft".into());
    }
    Ok((proto, port as u16, rest))
}

fn nft_restrict_comment_id(after: &str, family: &str) -> Result<String, String> {
    let rest = after
        .strip_prefix("counter drop comment \"trihelm:restrict:")
        .ok_or_else(|| "некорректное restrict-правило nft".to_string())?;
    let suffix = format!(":{family}\"");
    let id = rest
        .strip_suffix(&suffix)
        .ok_or_else(|| "некорректный комментарий restrict-правила nft".to_string())?;
    if !nft_valid_rule_id(id) {
        return Err("некорректный id в комментарии restrict-правила nft".into());
    }
    Ok(id.to_string())
}

fn nft_parse_drop_line(line: &str) -> Result<DropLine, String> {
    let content = line
        .strip_prefix("    ")
        .ok_or_else(|| format!("некорректный отступ правила nft: {line:?}"))?;
    if content.is_empty() || content.starts_with(' ') {
        return Err("некорректный отступ правила nft".into());
    }
    if let Some(rest) = content.strip_prefix("ip saddr != { ") {
        let (sources, tail) = rest
            .split_once(" } ")
            .ok_or_else(|| "некорректное restrict-правило nft (ip)".to_string())?;
        let sources = nft_parse_sources(sources, true)?;
        let (proto, port, after) = nft_proto_port_prefix(tail)?;
        let id = nft_restrict_comment_id(after, "ipv4")?;
        return Ok(DropLine::RestrictV4 {
            proto: proto.to_string(),
            port,
            id,
            sources,
        });
    }
    if let Some(rest) = content.strip_prefix("ip6 saddr != { ") {
        let (sources, tail) = rest
            .split_once(" } ")
            .ok_or_else(|| "некорректное restrict-правило nft (ip6)".to_string())?;
        let sources = nft_parse_sources(sources, false)?;
        let (proto, port, after) = nft_proto_port_prefix(tail)?;
        let id = nft_restrict_comment_id(after, "ipv6")?;
        return Ok(DropLine::RestrictV6 {
            proto: proto.to_string(),
            port,
            id,
            sources,
        });
    }
    if let Some(rest) = content.strip_prefix("meta nfproto ipv4 ") {
        let (proto, port, after) = nft_proto_port_prefix(rest)?;
        let id = nft_restrict_comment_id(after, "ipv4")?;
        return Ok(DropLine::RestrictV4 {
            proto: proto.to_string(),
            port,
            id,
            sources: Vec::new(),
        });
    }
    if let Some(rest) = content.strip_prefix("meta nfproto ipv6 ") {
        let (proto, port, after) = nft_proto_port_prefix(rest)?;
        let id = nft_restrict_comment_id(after, "ipv6")?;
        return Ok(DropLine::RestrictV6 {
            proto: proto.to_string(),
            port,
            id,
            sources: Vec::new(),
        });
    }
    let (proto, port, after) = nft_proto_port_prefix(content)?;
    let rest = after
        .strip_prefix("counter drop comment \"trihelm:block:")
        .ok_or_else(|| "некорректное block-правило nft".to_string())?;
    let id = rest
        .strip_suffix('"')
        .ok_or_else(|| "некорректный комментарий block-правила nft".to_string())?;
    if !nft_valid_rule_id(id) {
        return Err("некорректный id в комментарии block-правила nft".into());
    }
    Ok(DropLine::Block {
        proto: proto.to_string(),
        port,
        id: id.to_string(),
    })
}

fn nft_validate_drop_lines(lines: &[&str], protected: &BTreeSet<u16>) -> Result<(), String> {
    let mut rules: Vec<ParsedDropRule> = Vec::new();
    let mut seen_ids = BTreeSet::new();
    let mut seen_ports = BTreeSet::new();
    let push_rule = |rules: &mut Vec<ParsedDropRule>,
                     seen_ids: &mut BTreeSet<String>,
                     seen_ports: &mut BTreeSet<(String, u16)>,
                     rule: ParsedDropRule|
     -> Result<(), String> {
        if rule.port == 0 || protected.contains(&rule.port) {
            return Err(format!(
                "правило nft пытается затронуть защищённый порт {}",
                rule.port
            ));
        }
        if !seen_ids.insert(rule.id.clone()) {
            return Err(format!("повторяющийся id правила nft: {}", rule.id));
        }
        if !seen_ports.insert((rule.proto.clone(), rule.port)) {
            return Err(format!(
                "повторяющееся правило nft для {} порта {}",
                rule.proto, rule.port
            ));
        }
        rules.push(rule);
        Ok(())
    };
    let mut i = 0;
    while i < lines.len() {
        match nft_parse_drop_line(lines[i])? {
            DropLine::Block { proto, port, id } => {
                push_rule(
                    &mut rules,
                    &mut seen_ids,
                    &mut seen_ports,
                    ParsedDropRule { proto, port, id },
                )?;
                i += 1;
            }
            DropLine::RestrictV4 {
                proto,
                port,
                id,
                sources,
            } => {
                let next = lines
                    .get(i + 1)
                    .ok_or_else(|| "restrict-правило ipv4 без пары ipv6".to_string())?;
                let DropLine::RestrictV6 {
                    proto: proto6,
                    port: port6,
                    id: id6,
                    sources: sources6,
                } = nft_parse_drop_line(next)?
                else {
                    return Err("restrict-правило ipv4 должно сопровождаться ipv6".into());
                };
                if proto6 != proto || port6 != port || id6 != id {
                    return Err("restrict-правила ipv4/ipv6 не совпадают".into());
                }
                if sources.is_empty() && sources6.is_empty() {
                    return Err("restrict-правило nft без источников невозможно".into());
                }
                push_rule(
                    &mut rules,
                    &mut seen_ids,
                    &mut seen_ports,
                    ParsedDropRule { proto, port, id },
                )?;
                i += 2;
            }
            DropLine::RestrictV6 { .. } => {
                return Err("restrict-правило ipv6 без предшествующего ipv4".into());
            }
        }
    }
    for pair in rules.windows(2) {
        let a = &pair[0];
        let b = &pair[1];
        let a_key = (a.port, a.proto.as_str(), a.id.as_str());
        let b_key = (b.port, b.proto.as_str(), b.id.as_str());
        if a_key >= b_key {
            return Err("drop-правила nft не в детерминированном порядке".into());
        }
    }
    Ok(())
}

fn nft_parse_protected(line: &str, proto: &str) -> Result<Vec<u16>, String> {
    let prefix = format!("    {proto} dport {{ ");
    let suffix = " } accept comment \"trihelm:protected\"";
    let inner = line
        .strip_prefix(&prefix)
        .ok_or_else(|| format!("некорректная строка protected для {proto}"))?
        .strip_suffix(suffix)
        .ok_or_else(|| format!("некорректный комментарий protected для {proto}"))?;
    let mut ports = Vec::new();
    for part in inner.split(", ") {
        if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
            return Err("некорректный порт в protected-строке nft".into());
        }
        let parsed: u32 = part
            .parse()
            .map_err(|_| "некорректный порт в protected-строке nft".to_string())?;
        if parsed == 0 || parsed > u16::MAX as u32 || parsed.to_string() != part {
            return Err("некорректный порт в protected-строке nft".into());
        }
        let port = parsed as u16;
        if ports.last().is_some_and(|last| *last >= port) {
            return Err("protected-порты nft должны быть отсортированы без дублей".into());
        }
        ports.push(port);
    }
    if ports.is_empty() {
        return Err("protected-строка nft не содержит портов".into());
    }
    for required in NFT_DEFAULT_PROTECTED_PORTS {
        if !ports.contains(&required) {
            return Err(format!(
                "protected-строка nft должна включать порт {required}"
            ));
        }
    }
    Ok(ports)
}

fn nft_expect_line(lines: &[&str], idx: &mut usize, expected: &str) -> Result<(), String> {
    let line = *lines
        .get(*idx)
        .ok_or_else(|| "ruleset nft обрезан".to_string())?;
    if line != expected {
        return Err(format!(
            "неожиданная строка {} в ruleset nft: {:?}",
            *idx + 1,
            line
        ));
    }
    *idx += 1;
    Ok(())
}

fn nft_collect_chain<'a>(
    lines: &[&'a str],
    idx: &mut usize,
    closing: &str,
) -> Result<Vec<&'a str>, String> {
    let mut out = Vec::new();
    loop {
        let line = *lines
            .get(*idx)
            .ok_or_else(|| "ruleset nft обрезан внутри chain".to_string())?;
        *idx += 1;
        if line == closing {
            return Ok(out);
        }
        out.push(line);
    }
}

/// Validate that `NftApply` carries exactly the deterministic managed-table
/// ruleset emitted by Trihelm's firewall renderer: only `table inet trihelm`,
/// one `destroy table inet trihelm`, fixed chains/hooks/protected lines and
/// grammar-checked block/restrict drop rules. Rejects any other nft commands,
/// foreign tables, flush/include/delete/destroy escapes and malformed comments.
pub fn validate_nft_ruleset(ruleset: &str) -> Result<(), String> {
    if ruleset.is_empty() {
        return Err("ruleset пуст".into());
    }
    if ruleset.len() > MAX_RULESET_BYTES {
        return Err(format!(
            "ruleset превышает {} КиБ",
            MAX_RULESET_BYTES / 1024
        ));
    }
    if ruleset.chars().any(|c| c.is_control() && c != '\n') {
        return Err("ruleset содержит недопустимые управляющие символы".into());
    }
    let body = ruleset
        .strip_suffix('\n')
        .ok_or_else(|| "ruleset nft должен заканчиваться переводом строки".to_string())?;
    let lines: Vec<&str> = body.split('\n').collect();
    let mut idx = 0;
    nft_expect_line(&lines, &mut idx, "# managed-by:trihelm")?;
    nft_expect_line(
        &lines,
        &mut idx,
        "# deterministic ruleset rendered by trihelm-agent; do not edit by hand",
    )?;
    nft_expect_line(&lines, &mut idx, "destroy table inet trihelm")?;
    nft_expect_line(&lines, &mut idx, "table inet trihelm {")?;
    nft_expect_line(
        &lines,
        &mut idx,
        &format!("  comment \"{NFT_OWNERSHIP_COMMENT}\""),
    )?;
    nft_expect_line(&lines, &mut idx, "  chain pre_guard {")?;
    nft_expect_line(
        &lines,
        &mut idx,
        "    type filter hook prerouting priority -250; policy accept;",
    )?;
    let pre_chain = nft_collect_chain(&lines, &mut idx, "  }")?;
    nft_expect_line(&lines, &mut idx, "  chain input {")?;
    nft_expect_line(
        &lines,
        &mut idx,
        "    type filter hook input priority 0; policy accept;",
    )?;
    let input_chain = nft_collect_chain(&lines, &mut idx, "  }")?;
    nft_expect_line(&lines, &mut idx, "}")?;
    if idx != lines.len() {
        return Err("ruleset nft содержит лишние строки после table inet trihelm".into());
    }

    if pre_chain.len() < 2
        || pre_chain[0] != "    iifname \"lo\" accept"
        || pre_chain[1] != "    ct state established,related accept"
    {
        return Err("chain pre_guard должна начинаться с loopback/established accept".into());
    }
    let pre_drops = &pre_chain[2..];

    if input_chain.len() < 5 {
        return Err("chain input не содержит обязательных accept-правил".into());
    }
    let expected_input = [
        "    iifname \"lo\" accept",
        "    ct state established,related accept",
        "    icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-advert } accept",
    ];
    for (i, expected) in expected_input.iter().enumerate() {
        if input_chain[i] != *expected {
            return Err(format!(
                "некорректная обязательная строка chain input nft (строка {})",
                i + 1
            ));
        }
    }
    let tcp_protected = nft_parse_protected(input_chain[3], "tcp")?;
    let udp_protected = nft_parse_protected(input_chain[4], "udp")?;
    if tcp_protected != udp_protected {
        return Err("tcp/udp protected-строки nft должны совпадать".into());
    }
    let protected: BTreeSet<u16> = tcp_protected.iter().copied().collect();
    let input_drops = &input_chain[5..];
    if pre_drops != input_drops {
        return Err("drop-правила pre_guard и input должны совпадать".into());
    }
    nft_validate_drop_lines(input_drops, &protected)
}

fn validate_group_list(groups: &[String]) -> Result<(), String> {
    if groups.len() > 64 {
        return Err("слишком много групп (лимит 64)".into());
    }
    for group in groups {
        if !valid_os_name(group) {
            return Err(format!("некорректное имя группы: {group}"));
        }
    }
    Ok(())
}

const FALLBACK_SHELLS: &[&str] = &[
    "/bin/sh",
    "/bin/bash",
    "/bin/dash",
    "/bin/zsh",
    "/usr/bin/zsh",
    "/usr/bin/fish",
    "/usr/sbin/nologin",
];

const PROTECTED_GROUPS: &[&str] = &[
    "root",
    "sudo",
    "adm",
    "admin",
    "users",
    "docker",
    "wheel",
    "shadow",
    "staff",
    "systemd-journal",
];

#[derive(Debug, Clone)]
struct PasswdEntry {
    name: String,
    uid: u32,
    gid: u32,
    gecos: String,
    home: String,
    shell: String,
}

#[derive(Debug, Clone)]
struct GroupEntry {
    name: String,
    gid: u32,
    members: Vec<String>,
}

struct EtcSnapshot {
    passwd: Vec<PasswdEntry>,
    groups: Vec<GroupEntry>,
    shadow: std::collections::HashMap<String, String>,
    shells: Vec<String>,
}

fn parse_passwd(text: &str) -> Vec<PasswdEntry> {
    text.lines()
        .filter_map(|line| {
            let parts: Vec<&str> = line.split(':').collect();
            if parts.len() < 7 {
                return None;
            }
            let name = parts[0].trim();
            if !valid_os_name(name) {
                return None;
            }
            let uid = parts[2].trim().parse::<u32>().ok()?;
            let gid = parts[3].trim().parse::<u32>().ok()?;
            Some(PasswdEntry {
                name: name.to_string(),
                uid,
                gid,
                gecos: parts[4].to_string(),
                home: parts[5].to_string(),
                shell: parts[6].trim().to_string(),
            })
        })
        .collect()
}

fn parse_groups(text: &str) -> Vec<GroupEntry> {
    text.lines()
        .filter_map(|line| {
            let parts: Vec<&str> = line.split(':').collect();
            if parts.len() < 4 {
                return None;
            }
            let name = parts[0].trim();
            if !valid_os_name(name) {
                return None;
            }
            let gid = parts[2].trim().parse::<u32>().ok()?;
            let members = parts[3]
                .split(',')
                .map(str::trim)
                .filter(|m| !m.is_empty())
                .map(str::to_string)
                .collect();
            Some(GroupEntry {
                name: name.to_string(),
                gid,
                members,
            })
        })
        .collect()
}

fn parse_shadow(text: &str) -> std::collections::HashMap<String, String> {
    text.lines()
        .filter_map(|line| {
            let (name, rest) = line.split_once(':')?;
            let password = rest.split(':').next().unwrap_or("");
            Some((name.trim().to_string(), password.to_string()))
        })
        .collect()
}

fn parse_shells(text: &str) -> Vec<String> {
    let mut shells: Vec<String> = text
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .filter(|line| valid_os_shell(line))
        .map(str::to_string)
        .collect();
    if shells.is_empty() {
        shells = FALLBACK_SHELLS.iter().map(|s| (*s).to_string()).collect();
    }
    shells.sort();
    shells.dedup();
    shells
}

fn read_etc(config: &HelperServerConfig) -> Result<EtcSnapshot, String> {
    let read = |name: &str| {
        std::fs::read_to_string(config.etc_dir.join(name)).map_err(|e| {
            format!(
                "не удалось прочитать {}: {e}",
                config.etc_dir.join(name).display()
            )
        })
    };
    let passwd = parse_passwd(&read("passwd")?);
    let groups = parse_groups(&read("group")?);
    let shadow = std::fs::read_to_string(config.etc_dir.join("shadow"))
        .map(|text| parse_shadow(&text))
        .unwrap_or_default();
    let shells = std::fs::read_to_string(config.etc_dir.join("shells"))
        .map(|text| parse_shells(&text))
        .unwrap_or_else(|_| parse_shells(""));
    Ok(EtcSnapshot {
        passwd,
        groups,
        shadow,
        shells,
    })
}

fn is_protected_user(user: &PasswdEntry, allow_uid: u32) -> bool {
    user.uid == 0 || user.uid < 1000 || user.uid == allow_uid || user.uid == 65534
}

fn build_users_list(config: &HelperServerConfig) -> Result<HostUsersListResponse, String> {
    let snapshot = read_etc(config)?;
    let gid_names: std::collections::HashMap<u32, String> = snapshot
        .groups
        .iter()
        .map(|g| (g.gid, g.name.clone()))
        .collect();
    let mut users = Vec::with_capacity(snapshot.passwd.len());
    for user in &snapshot.passwd {
        let locked = snapshot
            .shadow
            .get(&user.name)
            .map(|password| password.starts_with('!') || password.starts_with('*'))
            .unwrap_or(true);
        let mut supplementary: Vec<String> = snapshot
            .groups
            .iter()
            .filter(|g| g.members.iter().any(|m| m == &user.name))
            .map(|g| g.name.clone())
            .collect();
        supplementary.sort();
        users.push(HostUser {
            username: user.name.clone(),
            uid: user.uid,
            gid: user.gid,
            primary_group: gid_names.get(&user.gid).cloned().unwrap_or_default(),
            gecos: user.gecos.clone(),
            home: user.home.clone(),
            shell: user.shell.clone(),
            locked,
            system: user.uid < 1000 || user.uid == 65534,
            protected: is_protected_user(user, config.allow_uid),
            groups: supplementary,
        });
    }
    let groups = snapshot
        .groups
        .iter()
        .map(|g| HostGroup {
            name: g.name.clone(),
            gid: g.gid,
            members: g.members.clone(),
            system: g.gid < 1000 || PROTECTED_GROUPS.contains(&g.name.as_str()),
        })
        .collect();
    Ok(HostUsersListResponse {
        available: true,
        users,
        groups,
        shells: snapshot.shells,
        error: None,
    })
}

fn validate_shell_choice(shell: &str, snapshot: &EtcSnapshot) -> Result<(), String> {
    if !valid_os_shell(shell) {
        return Err("некорректный путь shell".into());
    }
    if !snapshot.shells.iter().any(|s| s == shell) {
        return Err(format!("shell {shell} отсутствует в /etc/shells"));
    }
    if !Path::new(shell).is_file() {
        return Err(format!("shell {shell} не найден в системе"));
    }
    Ok(())
}

fn validate_groups_exist(groups: &[String], snapshot: &EtcSnapshot) -> Result<Vec<String>, String> {
    validate_group_list(groups)?;
    let mut out: Vec<String> = Vec::new();
    for group in groups {
        if !snapshot.groups.iter().any(|g| &g.name == group) {
            return Err(format!("группа не найдена: {group}"));
        }
        if !out.contains(group) {
            out.push(group.clone());
        }
    }
    Ok(out)
}

async fn run_user_tool(program: &Path, label: &str, args: &[&str]) -> Result<(), String> {
    let out = run_command_env(
        program,
        args,
        None,
        Duration::from_secs(30),
        &[("LC_ALL", "C")],
    )
    .await
    .map_err(|e| format!("{label}: {e}"))?;
    if !out.status.success() {
        return Err(command_failure(label, &out));
    }
    Ok(())
}

pub(crate) fn validate_request(request: &HelperRequest) -> Result<(), String> {
    match request {
        HelperRequest::Ping
        | HelperRequest::NftRead
        | HelperRequest::PackagesUpgrade
        | HelperRequest::UsersList => Ok(()),
        HelperRequest::PackagesInstall { packages } => {
            if packages.is_empty() || packages.len() > 20 {
                return Err("нужно от 1 до 20 пакетов".into());
            }
            if !packages.iter().all(|p| valid_package_name(p)) {
                return Err("некорректное имя пакета".into());
            }
            Ok(())
        }
        HelperRequest::UsersCreate {
            username,
            shell,
            groups,
        } => {
            if !valid_os_name(username) {
                return Err("некорректное имя пользователя".into());
            }
            if let Some(shell) = shell
                && !valid_os_shell(shell)
            {
                return Err("некорректный shell".into());
            }
            validate_group_list(groups)
        }
        HelperRequest::UsersUpdate {
            username,
            shell,
            locked,
            groups,
        } => {
            if !valid_os_name(username) {
                return Err("некорректное имя пользователя".into());
            }
            if let Some(shell) = shell
                && !valid_os_shell(shell)
            {
                return Err("некорректный shell".into());
            }
            if groups.is_none() && shell.is_none() && locked.is_none() {
                return Err("не указаны изменения пользователя".into());
            }
            if let Some(groups) = groups {
                validate_group_list(groups)?;
            }
            Ok(())
        }
        HelperRequest::UsersDelete {
            username,
            remove_home: _,
        } => {
            if !valid_os_name(username) {
                return Err("некорректное имя пользователя".into());
            }
            Ok(())
        }
        HelperRequest::GroupsCreate { name } | HelperRequest::GroupsDelete { name } => {
            if !valid_os_name(name) {
                return Err("некорректное имя группы".into());
            }
            Ok(())
        }
        HelperRequest::TrihelmInstall {
            version,
            archive_path,
            checksums_path,
            signature_path,
            health_url,
        } => {
            if !valid_version(version) {
                return Err("некорректная версия обновления".into());
            }
            for path in [archive_path, checksums_path, signature_path] {
                if !valid_helper_absolute_path(path) {
                    return Err("некорректный путь к файлу обновления".into());
                }
            }
            if !valid_update_health_url(health_url) {
                return Err("некорректный health URL обновления".into());
            }
            Ok(())
        }
        HelperRequest::RaidCreate {
            name,
            level,
            devices,
        } => {
            if !valid_raid_name(name) {
                return Err("некорректное имя RAID-массива".into());
            }
            if !valid_raid_level(level) {
                return Err("некорректный уровень RAID".into());
            }
            validate_raid_devices(level, devices)
        }
        HelperRequest::RaidStop { name } => {
            if !valid_raid_name(name) {
                return Err("некорректное имя RAID-массива".into());
            }
            Ok(())
        }
        HelperRequest::LuksFormat { device, passphrase } => {
            if !valid_block_device_path(device) {
                return Err("некорректный путь устройства".into());
            }
            if !valid_luks_passphrase(passphrase.expose()) {
                return Err(
                    "парольная фраза LUKS должна быть 12–256 символов без управляющих символов"
                        .into(),
                );
            }
            Ok(())
        }
        HelperRequest::LuksOpen {
            device,
            mapper,
            passphrase,
        } => {
            if !valid_block_device_path(device) {
                return Err("некорректный путь устройства".into());
            }
            if !valid_luks_mapper(mapper) {
                return Err("некорректное имя LUKS-тома".into());
            }
            if !valid_luks_passphrase(passphrase.expose()) {
                return Err(
                    "парольная фраза LUKS должна быть 12–256 символов без управляющих символов"
                        .into(),
                );
            }
            Ok(())
        }
        HelperRequest::LuksClose { mapper } => {
            if !valid_luks_mapper(mapper) {
                return Err("некорректное имя LUKS-тома".into());
            }
            Ok(())
        }
        HelperRequest::SystemdAction {
            scope,
            unit,
            action,
        } => {
            if scope != "system" {
                return Err("scope должен быть \"system\"".into());
            }
            if !valid_systemd_unit(unit) {
                return Err("некорректное имя systemd unit".into());
            }
            if !valid_system_action(action) {
                return Err("некорректное действие systemd".into());
            }
            Ok(())
        }
        HelperRequest::NftApply { ruleset } => validate_nft_ruleset(ruleset),
    }
}

async fn execute_request(
    config: &HelperServerConfig,
    request: &HelperRequest,
) -> Result<serde_json::Value, String> {
    validate_request(request)?;
    match request {
        HelperRequest::Ping => Ok(json!({
            "pong": true,
            "version": HELPER_PROTOCOL_VERSION,
        })),
        HelperRequest::SystemdAction { unit, action, .. } => {
            let args = [
                "--no-ask-password",
                "--no-pager",
                action.as_str(),
                unit.as_str(),
            ];
            let out = run_command(&config.systemctl_path, &args, None, COMMAND_TIMEOUT)
                .await
                .map_err(|e| format!("systemctl: {e}"))?;
            if !out.status.success() {
                return Err(command_failure("systemctl", &out));
            }
            Ok(json!({
                "stdout": String::from_utf8_lossy(&out.stdout),
                "stderr": String::from_utf8_lossy(&out.stderr),
            }))
        }
        HelperRequest::NftApply { ruleset } => {
            let check = run_command(
                &config.nft_path,
                &["-c", "-f", "-"],
                Some(ruleset.as_bytes()),
                COMMAND_TIMEOUT,
            )
            .await
            .map_err(|e| format!("nft: {e}"))?;
            if !check.status.success() {
                return Err(command_failure("nft (проверка)", &check));
            }
            let applied = run_command(
                &config.nft_path,
                &["-f", "-"],
                Some(ruleset.as_bytes()),
                COMMAND_TIMEOUT,
            )
            .await
            .map_err(|e| format!("nft: {e}"))?;
            if !applied.status.success() {
                return Err(command_failure("nft (применение)", &applied));
            }
            Ok(json!({
                "stdout": String::from_utf8_lossy(&applied.stdout),
                "stderr": String::from_utf8_lossy(&applied.stderr),
            }))
        }
        HelperRequest::NftRead => {
            let out = run_command(
                &config.nft_path,
                &["-j", "list", "table", "inet", "trihelm"],
                None,
                COMMAND_TIMEOUT,
            )
            .await
            .map_err(|e| format!("nft: {e}"))?;
            if !out.status.success() {
                return Err(command_failure("nft", &out));
            }
            Ok(json!({
                "stdout": String::from_utf8_lossy(&out.stdout),
                "stderr": String::from_utf8_lossy(&out.stderr),
            }))
        }
        HelperRequest::PackagesUpgrade => {
            let args = [
                "-y",
                "-o",
                "Dpkg::Options::=--force-confdef",
                "-o",
                "Dpkg::Options::=--force-confold",
                "upgrade",
            ];
            let out = run_command_env(
                &config.apt_get_path,
                &args,
                None,
                Duration::from_secs(300),
                &[("DEBIAN_FRONTEND", "noninteractive"), ("LC_ALL", "C")],
            )
            .await
            .map_err(|e| format!("apt-get: {e}"))?;
            if !out.status.success() {
                return Err(command_failure("apt-get", &out));
            }
            Ok(json!({
                "stdout": String::from_utf8_lossy(&out.stdout),
                "stderr": String::from_utf8_lossy(&out.stderr),
            }))
        }
        HelperRequest::PackagesInstall { packages } => {
            let mut args: Vec<String> = vec![
                "install".into(),
                "-y".into(),
                "--no-install-recommends".into(),
                "-o".into(),
                "Dpkg::Options::=--force-confdef".into(),
                "-o".into(),
                "Dpkg::Options::=--force-confold".into(),
            ];
            args.extend(packages.iter().cloned());
            let refs: Vec<&str> = args.iter().map(String::as_str).collect();
            let out = run_command_env(
                &config.apt_get_path,
                &refs,
                None,
                Duration::from_secs(300),
                &[("DEBIAN_FRONTEND", "noninteractive"), ("LC_ALL", "C")],
            )
            .await
            .map_err(|e| format!("apt-get: {e}"))?;
            if !out.status.success() {
                return Err(command_failure("apt-get", &out));
            }
            Ok(json!({
                "stdout": String::from_utf8_lossy(&out.stdout),
                "stderr": String::from_utf8_lossy(&out.stderr),
            }))
        }
        HelperRequest::UsersList => {
            let snapshot = build_users_list(config)?;
            serde_json::to_value(snapshot).map_err(|e| format!("users list: {e}"))
        }
        HelperRequest::UsersCreate {
            username,
            shell,
            groups,
        } => {
            let snapshot = read_etc(config)?;
            if snapshot.passwd.iter().any(|u| &u.name == username) {
                return Err(format!("пользователь уже существует: {username}"));
            }
            let groups = validate_groups_exist(groups, &snapshot)?;
            if let Some(shell) = shell {
                validate_shell_choice(shell, &snapshot)?;
            }
            let mut args: Vec<String> = vec!["-m".into()];
            if let Some(shell) = shell {
                args.push("-s".into());
                args.push(shell.clone());
            }
            if !groups.is_empty() {
                args.push("-G".into());
                args.push(groups.join(","));
            }
            args.push(username.clone());
            let refs: Vec<&str> = args.iter().map(String::as_str).collect();
            run_user_tool(&config.useradd_path, "useradd", &refs).await?;
            Ok(json!({"ok": true}))
        }
        HelperRequest::UsersUpdate {
            username,
            shell,
            locked,
            groups,
        } => {
            let snapshot = read_etc(config)?;
            let Some(user) = snapshot.passwd.iter().find(|u| &u.name == username) else {
                return Err(format!("пользователь не найден: {username}"));
            };
            if is_protected_user(user, config.allow_uid) {
                return Err("учётная запись защищена от изменения через панель".into());
            }
            if let Some(shell) = shell {
                validate_shell_choice(shell, &snapshot)?;
                run_user_tool(
                    &config.usermod_path,
                    "usermod",
                    &["-s", shell.as_str(), username.as_str()],
                )
                .await?;
            }
            if let Some(lock) = locked {
                let raw = snapshot.shadow.get(username).cloned().unwrap_or_default();
                let currently_locked = raw.starts_with('!') || raw.starts_with('*');
                if *lock {
                    if !currently_locked {
                        run_user_tool(&config.usermod_path, "usermod", &["-L", username.as_str()])
                            .await?;
                    }
                } else if currently_locked {
                    let rest = raw.strip_prefix('!').unwrap_or("");
                    if raw.starts_with('*')
                        || rest.is_empty()
                        || rest.starts_with('!')
                        || rest.starts_with('*')
                        || rest.len() < 13
                    {
                        return Err(
                            "у пользователя не задан пароль или пароль заблокирован системно; задайте пароль в терминале"
                                .into(),
                        );
                    }
                    run_user_tool(&config.usermod_path, "usermod", &["-U", username.as_str()])
                        .await?;
                }
            }
            if let Some(groups) = groups {
                let mut groups = validate_groups_exist(groups, &snapshot)?;
                if let Some(primary) = snapshot.groups.iter().find(|g| g.gid == user.gid) {
                    groups.retain(|g| g != &primary.name);
                }
                let joined = groups.join(",");
                run_user_tool(
                    &config.usermod_path,
                    "usermod",
                    &["-G", joined.as_str(), username.as_str()],
                )
                .await?;
            }
            Ok(json!({"ok": true}))
        }
        HelperRequest::UsersDelete {
            username,
            remove_home,
        } => {
            let snapshot = read_etc(config)?;
            let Some(user) = snapshot.passwd.iter().find(|u| &u.name == username) else {
                return Err(format!("пользователь не найден: {username}"));
            };
            if is_protected_user(user, config.allow_uid) {
                return Err("учётная запись защищена от удаления через панель".into());
            }
            let mut args: Vec<&str> = Vec::new();
            if *remove_home {
                if user.home != format!("/home/{username}") {
                    return Err(
                        "удаление домашнего каталога разрешено только для стандартного /home/<user>"
                            .into(),
                    );
                }
                args.push("-r");
            }
            args.push(username.as_str());
            run_user_tool(&config.userdel_path, "userdel", &args).await?;
            Ok(json!({"ok": true}))
        }
        HelperRequest::GroupsCreate { name } => {
            let snapshot = read_etc(config)?;
            if snapshot.groups.iter().any(|g| &g.name == name) {
                return Err(format!("группа уже существует: {name}"));
            }
            run_user_tool(&config.groupadd_path, "groupadd", &[name.as_str()]).await?;
            Ok(json!({"ok": true}))
        }
        HelperRequest::GroupsDelete { name } => {
            let snapshot = read_etc(config)?;
            let Some(group) = snapshot.groups.iter().find(|g| &g.name == name) else {
                return Err(format!("группа не найдена: {name}"));
            };
            if group.gid < 1000 || PROTECTED_GROUPS.contains(&name.as_str()) {
                return Err("системная или защищённая группа не может быть удалена".into());
            }
            if let Some(owner) = snapshot.passwd.iter().find(|u| u.gid == group.gid) {
                return Err(format!(
                    "группа является основной для пользователя {}",
                    owner.name
                ));
            }
            run_user_tool(&config.groupdel_path, "groupdel", &[name.as_str()]).await?;
            Ok(json!({"ok": true}))
        }
        HelperRequest::RaidCreate {
            name,
            level,
            devices,
        } => {
            for device in devices {
                ensure_unused_device(config, device)?;
            }
            let md_device = format!("/dev/md/{name}");
            let mut args: Vec<String> = vec![
                "--create".into(),
                md_device.clone(),
                "--run".into(),
                "--metadata=1.2".into(),
                format!("--level={level}"),
                format!("--raid-devices={}", devices.len()),
            ];
            args.extend(devices.iter().cloned());
            let refs: Vec<&str> = args.iter().map(String::as_str).collect();
            let out = run_command(&config.mdadm_path, &refs, None, STORAGE_COMMAND_TIMEOUT)
                .await
                .map_err(|e| format!("mdadm: {e}"))?;
            if !out.status.success() {
                return Err(command_failure("mdadm", &out));
            }
            Ok(json!({
                "device": md_device,
                "stdout": String::from_utf8_lossy(&out.stdout),
                "stderr": String::from_utf8_lossy(&out.stderr),
            }))
        }
        HelperRequest::RaidStop { name } => {
            ensure_array_not_mounted(config, name)?;
            let md_device = format!("/dev/md/{name}");
            let out = run_command(
                &config.mdadm_path,
                &["--stop", md_device.as_str()],
                None,
                STORAGE_COMMAND_TIMEOUT,
            )
            .await
            .map_err(|e| format!("mdadm: {e}"))?;
            if !out.status.success() {
                return Err(command_failure("mdadm", &out));
            }
            Ok(json!({
                "device": md_device,
                "stdout": String::from_utf8_lossy(&out.stdout),
                "stderr": String::from_utf8_lossy(&out.stderr),
            }))
        }
        HelperRequest::LuksFormat { device, passphrase } => {
            ensure_unused_device(config, device)?;
            let out = run_command(
                &config.cryptsetup_path,
                &[
                    "luksFormat",
                    "--batch-mode",
                    "--type",
                    "luks2",
                    "--pbkdf",
                    "argon2id",
                    "--key-file",
                    "-",
                    device.as_str(),
                ],
                Some(passphrase.expose().as_bytes()),
                STORAGE_COMMAND_TIMEOUT,
            )
            .await
            .map_err(|e| format!("cryptsetup: {e}"))?;
            if !out.status.success() {
                return Err(command_failure("cryptsetup", &out));
            }
            Ok(json!({
                "device": device,
                "stdout": String::from_utf8_lossy(&out.stdout),
                "stderr": String::from_utf8_lossy(&out.stderr),
            }))
        }
        HelperRequest::LuksOpen {
            device,
            mapper,
            passphrase,
        } => {
            ensure_unused_device(config, device)?;
            let out = run_command(
                &config.cryptsetup_path,
                &[
                    "open",
                    "--type",
                    "luks",
                    "--key-file",
                    "-",
                    device.as_str(),
                    mapper.as_str(),
                ],
                Some(passphrase.expose().as_bytes()),
                STORAGE_COMMAND_TIMEOUT,
            )
            .await
            .map_err(|e| format!("cryptsetup: {e}"))?;
            if !out.status.success() {
                return Err(command_failure("cryptsetup", &out));
            }
            Ok(json!({
                "device": format!("/dev/mapper/{mapper}"),
                "stdout": String::from_utf8_lossy(&out.stdout),
                "stderr": String::from_utf8_lossy(&out.stderr),
            }))
        }
        HelperRequest::LuksClose { mapper } => {
            let out = run_command(
                &config.cryptsetup_path,
                &["close", mapper.as_str()],
                None,
                STORAGE_COMMAND_TIMEOUT,
            )
            .await
            .map_err(|e| format!("cryptsetup: {e}"))?;
            if !out.status.success() {
                return Err(command_failure("cryptsetup", &out));
            }
            Ok(json!({
                "mapper": mapper,
                "stdout": String::from_utf8_lossy(&out.stdout),
                "stderr": String::from_utf8_lossy(&out.stderr),
            }))
        }
        HelperRequest::TrihelmInstall {
            version,
            archive_path,
            checksums_path,
            signature_path,
            health_url,
        } => {
            let update_config = crate::update::UpdateInstallConfig {
                install_root: config.install_root.clone(),
                helper_bin: config.helper_bin.clone(),
                systemd_run_path: config.systemd_run_path.clone(),
                systemctl_path: config.systemctl_path.clone(),
                public_key: config.update_public_key.clone(),
                allow_uid: config.allow_uid,
                watcher_delay_ms: config.update_watcher_delay_ms,
            };
            let version = version.clone();
            let archive_path = archive_path.clone();
            let checksums_path = checksums_path.clone();
            let signature_path = signature_path.clone();
            let health_url = health_url.clone();
            tokio::task::spawn_blocking(move || {
                crate::update::install_update(
                    &version,
                    &archive_path,
                    &checksums_path,
                    &signature_path,
                    &health_url,
                    &update_config,
                )
            })
            .await
            .map_err(|e| format!("trihelm install: {e}"))?
        }
    }
}

struct CommandOutput {
    status: ExitStatus,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
}

async fn run_command(
    program: &Path,
    args: &[&str],
    stdin_data: Option<&[u8]>,
    timeout: Duration,
) -> Result<CommandOutput, String> {
    run_command_env(program, args, stdin_data, timeout, &[]).await
}

async fn run_command_env(
    program: &Path,
    args: &[&str],
    stdin_data: Option<&[u8]>,
    timeout: Duration,
    envs: &[(&str, &str)],
) -> Result<CommandOutput, String> {
    use std::process::Stdio;

    let mut cmd = Command::new(program);
    cmd.envs(envs.iter().copied());
    cmd.args(args)
        .stdin(if stdin_data.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("не удалось запустить {}: {e}", program.display()))?;

    let stdin_task = match stdin_data {
        Some(data) => {
            let Some(mut stdin) = child.stdin.take() else {
                let _ = child.kill().await;
                return Err(format!(
                    "не удалось открыть stdin для {}",
                    program.display()
                ));
            };
            let data = data.to_vec();
            Some(tokio::spawn(async move {
                let _ = stdin.write_all(&data).await;
                let _ = stdin.shutdown().await;
            }))
        }
        None => None,
    };

    let Some(stdout) = child.stdout.take() else {
        let _ = child.kill().await;
        return Err(format!(
            "не удалось открыть stdout для {}",
            program.display()
        ));
    };
    let Some(stderr) = child.stderr.take() else {
        let _ = child.kill().await;
        return Err(format!(
            "не удалось открыть stderr для {}",
            program.display()
        ));
    };
    let stdout_task = tokio::spawn(read_capped(stdout, MAX_CAPTURE_BYTES));
    let stderr_task = tokio::spawn(read_capped(stderr, MAX_CAPTURE_BYTES));

    let status = match tokio::time::timeout(timeout, child.wait()).await {
        Ok(Ok(status)) => status,
        Ok(Err(e)) => {
            let _ = child.kill().await;
            if let Some(task) = stdin_task {
                task.abort();
            }
            stdout_task.abort();
            stderr_task.abort();
            return Err(format!("ошибка ожидания {}: {e}", program.display()));
        }
        Err(_) => {
            let _ = child.kill().await;
            let _ = child.wait().await;
            if let Some(task) = stdin_task {
                task.abort();
            }
            stdout_task.abort();
            stderr_task.abort();
            return Err(format!(
                "{} не ответил за {} с",
                program.display(),
                timeout.as_secs()
            ));
        }
    };

    if let Some(mut task) = stdin_task
        && tokio::time::timeout(Duration::from_secs(1), &mut task)
            .await
            .is_err()
    {
        task.abort();
    }
    let stdout = stdout_task.await.unwrap_or_default();
    let stderr = stderr_task.await.unwrap_or_default();
    Ok(CommandOutput {
        status,
        stdout,
        stderr,
    })
}

async fn read_capped<R: AsyncRead + Unpin>(mut reader: R, max: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let mut buf = [0u8; 8192];
    let mut truncated = false;
    loop {
        match reader.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if out.len() < max {
                    let take = (max - out.len()).min(n);
                    out.extend_from_slice(&buf[..take]);
                    if take < n {
                        truncated = true;
                    }
                } else {
                    truncated = true;
                }
            }
        }
    }
    if truncated {
        out.extend_from_slice("\n...[вывод обрезан]\n".as_bytes());
    }
    out
}

fn command_failure(label: &str, out: &CommandOutput) -> String {
    let stderr = String::from_utf8_lossy(&out.stderr);
    let stderr = stderr.trim();
    if !stderr.is_empty() {
        format!("{label} завершился с ошибкой: {stderr}")
    } else if let Some(code) = out.status.code() {
        format!("{label} завершился с кодом {code}")
    } else {
        format!("{label} завершился по сигналу")
    }
}

enum ReadError {
    TooLarge,
    Timeout,
    Io(io::Error),
}

async fn read_line_bounded(
    stream: &mut tokio::net::UnixStream,
    max: usize,
    timeout: Duration,
) -> Result<Option<Vec<u8>>, ReadError> {
    let read = async {
        let mut line = Vec::new();
        let mut chunk = [0u8; 8192];
        loop {
            let n = stream.read(&mut chunk).await.map_err(ReadError::Io)?;
            if n == 0 {
                break;
            }
            if let Some(pos) = chunk[..n].iter().position(|&b| b == b'\n') {
                if line.len() + pos > max {
                    return Err(ReadError::TooLarge);
                }
                line.extend_from_slice(&chunk[..pos]);
                if line.last() == Some(&b'\r') {
                    line.pop();
                }
                return Ok(Some(line));
            }
            if line.len() + n > max {
                return Err(ReadError::TooLarge);
            }
            line.extend_from_slice(&chunk[..n]);
        }
        if line.is_empty() {
            Ok(None)
        } else {
            if line.last() == Some(&b'\r') {
                line.pop();
            }
            Ok(Some(line))
        }
    };
    match tokio::time::timeout(timeout, read).await {
        Ok(result) => result,
        Err(_) => Err(ReadError::Timeout),
    }
}

async fn send_response(stream: &mut tokio::net::UnixStream, response: &HelperResponse) {
    let mut line = match serde_json::to_vec(response) {
        Ok(line) => line,
        Err(_) => return,
    };
    if line.len() > MAX_RESPONSE_BYTES {
        let too_large = error_response(
            response.id,
            format!(
                "ответ helper превышает {} МиБ",
                MAX_RESPONSE_BYTES / (1024 * 1024)
            ),
        );
        line = match serde_json::to_vec(&too_large) {
            Ok(line) => line,
            Err(_) => return,
        };
    }
    line.push(b'\n');
    let _ = tokio::time::timeout(RESPONSE_WRITE_TIMEOUT, async {
        stream.write_all(&line).await?;
        stream.shutdown().await
    })
    .await;
}

pub(crate) fn systemd_activation_fd(
    listen_fds: Option<&str>,
    listen_pid: Option<&str>,
    pid: u32,
) -> Option<i32> {
    let fds: u32 = listen_fds?.parse().ok()?;
    if fds != 1 {
        return None;
    }
    let listen_pid: u32 = listen_pid?.parse().ok()?;
    (listen_pid == pid).then_some(3)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::HelperClient;
    use crate::client::HelperError;
    use crate::{MAX_REQUEST_BYTES, MAX_RESPONSE_BYTES, MAX_RULESET_BYTES};
    use serde_json::json;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use std::path::{Path, PathBuf};
    use std::time::Duration;
    use tempfile::TempDir;
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
    use tokio::net::UnixStream;
    use trihelm_protocol::{
        HELPER_PROTOCOL_VERSION, HelperEnvelope, HelperRequest, HelperResponse,
        valid_system_action, valid_systemd_unit,
    };

    const SYSTEMCTL_SCRIPT: &str = r#"#!/bin/sh
set -eu
dir="$(dirname "$0")"
printf '%s\n' "$@" >> "$dir/systemctl.log"
printf 'restarted\n'
printf 'warn\n' >&2
exit 0
"#;

    const NFT_SCRIPT: &str = r#"#!/bin/sh
set -eu
dir="$(dirname "$0")"
printf '%s\n' "$*" >> "$dir/nft.log"
case "$1" in
  -j)
    if [ -f "$dir/read-fail" ]; then
      printf 'Error: no such table: inet trihelm\n' >&2
      exit 1
    fi
    printf '{"nftables":[]}\n'
    exit 0
    ;;
  -c)
    cat > "$dir/nft-check.stdin"
    printf 'check ok\n'
    exit 0
    ;;
  -f)
    cat > "$dir/nft-apply.stdin"
    printf 'apply ok\n'
    exit 0
    ;;
  *)
    printf 'unexpected args: %s\n' "$*" >&2
    exit 2
    ;;
esac
"#;

    fn current_uid() -> u32 {
        nix::unistd::Uid::effective().as_raw()
    }

    fn write_executable(dir: &Path, name: &str, body: &str) -> PathBuf {
        let path = dir.join(name);
        std::fs::write(&path, body).unwrap();
        let mut perms = std::fs::metadata(&path).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&path, perms).unwrap();
        path
    }

    fn test_config(dir: &Path, allow_uid: u32) -> HelperServerConfig {
        let log_script = |name: &str| {
            format!(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"{}\"\n",
                dir.join(format!("{name}.log")).display()
            )
        };
        let mdadm_script = format!(
            "#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"{}\"\nprintf 'mdadm ok\\n'\n",
            dir.join("mdadm.log").display()
        );
        let cryptsetup_script = format!(
            "#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"{}\"\nif [ \"$1\" = \"luksFormat\" ] || [ \"$1\" = \"open\" ]; then cat > \"{}\"; fi\nprintf 'cryptsetup ok\\n'\n",
            dir.join("cryptsetup.log").display(),
            dir.join("cryptsetup.stdin").display()
        );
        HelperServerConfig {
            socket_path: dir.join("helper.sock"),
            allow_uid,
            systemctl_path: write_executable(dir, "systemctl", SYSTEMCTL_SCRIPT),
            nft_path: write_executable(dir, "nft", NFT_SCRIPT),
            apt_get_path: write_executable(
                dir,
                "apt-get",
                &format!(
                    "#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"{}\"\nprintf 'upgrade ok\\n'\nprintf 'warn\\n' >&2\n",
                    dir.join("apt-get.log").display()
                ),
            ),
            useradd_path: write_executable(dir, "useradd", &log_script("useradd")),
            usermod_path: write_executable(dir, "usermod", &log_script("usermod")),
            userdel_path: write_executable(dir, "userdel", &log_script("userdel")),
            groupadd_path: write_executable(dir, "groupadd", &log_script("groupadd")),
            groupdel_path: write_executable(dir, "groupdel", &log_script("groupdel")),
            mdadm_path: write_executable(dir, "mdadm", &mdadm_script),
            cryptsetup_path: write_executable(dir, "cryptsetup", &cryptsetup_script),
            block_device_root: Some(dir.join("dev")),
            mounts_path: dir.join("mounts"),
            mdstat_path: dir.join("mdstat"),
            etc_dir: dir.join("etc"),
            socket_group: None,
            install_root: dir.join("opt"),
            helper_bin: dir.join("helper-bin"),
            systemd_run_path: dir.join("systemd-run"),
            update_public_key: trihelm_protocol::update::UPDATE_PUBLIC_KEY.to_string(),
            update_watcher_delay_ms: 10,
        }
    }

    fn compose_ruleset(drops: &[String]) -> String {
        let mut s = String::new();
        s.push_str("# managed-by:trihelm\n");
        s.push_str("# deterministic ruleset rendered by trihelm-agent; do not edit by hand\n");
        s.push_str("destroy table inet trihelm\n");
        s.push_str("table inet trihelm {\n");
        s.push_str("  comment \"managed-by:trihelm\"\n");
        s.push_str("  chain pre_guard {\n");
        s.push_str("    type filter hook prerouting priority -250; policy accept;\n");
        s.push_str("    iifname \"lo\" accept\n");
        s.push_str("    ct state established,related accept\n");
        for line in drops {
            s.push_str("    ");
            s.push_str(line);
            s.push('\n');
        }
        s.push_str("  }\n");
        s.push_str("  chain input {\n");
        s.push_str("    type filter hook input priority 0; policy accept;\n");
        s.push_str("    iifname \"lo\" accept\n");
        s.push_str("    ct state established,related accept\n");
        s.push_str(
            "    icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-advert } accept\n",
        );
        s.push_str("    tcp dport { 22, 8787, 8788, 9443 } accept comment \"trihelm:protected\"\n");
        s.push_str("    udp dport { 22, 8787, 8788, 9443 } accept comment \"trihelm:protected\"\n");
        for line in drops {
            s.push_str("    ");
            s.push_str(line);
            s.push('\n');
        }
        s.push_str("  }\n");
        s.push_str("}\n");
        s
    }

    fn minimal_ruleset() -> String {
        compose_ruleset(&[])
    }

    fn representative_ruleset() -> String {
        r#"# managed-by:trihelm
# deterministic ruleset rendered by trihelm-agent; do not edit by hand
destroy table inet trihelm
table inet trihelm {
  comment "managed-by:trihelm"
  chain pre_guard {
    type filter hook prerouting priority -250; policy accept;
    iifname "lo" accept
    ct state established,related accept
    udp dport 53 counter drop comment "trihelm:block:dns"
    ip saddr != { 192.0.2.0/24 } tcp dport 8006 counter drop comment "trihelm:restrict:web:ipv4"
    meta nfproto ipv6 tcp dport 8006 counter drop comment "trihelm:restrict:web:ipv6"
    ip saddr != { 10.0.0.5, 198.51.100.0/24 } tcp dport 9000 counter drop comment "trihelm:restrict:admin:ipv4"
    ip6 saddr != { 2001:db8::/32 } tcp dport 9000 counter drop comment "trihelm:restrict:admin:ipv6"
  }
  chain input {
    type filter hook input priority 0; policy accept;
    iifname "lo" accept
    ct state established,related accept
    icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-advert } accept
    tcp dport { 22, 8787, 8788, 9443 } accept comment "trihelm:protected"
    udp dport { 22, 8787, 8788, 9443 } accept comment "trihelm:protected"
    udp dport 53 counter drop comment "trihelm:block:dns"
    ip saddr != { 192.0.2.0/24 } tcp dport 8006 counter drop comment "trihelm:restrict:web:ipv4"
    meta nfproto ipv6 tcp dport 8006 counter drop comment "trihelm:restrict:web:ipv6"
    ip saddr != { 10.0.0.5, 198.51.100.0/24 } tcp dport 9000 counter drop comment "trihelm:restrict:admin:ipv4"
    ip6 saddr != { 2001:db8::/32 } tcp dport 9000 counter drop comment "trihelm:restrict:admin:ipv6"
  }
}
"#
        .to_string()
    }

    fn large_valid_ruleset() -> String {
        let mut drops = Vec::new();
        let mut total = minimal_ruleset().len();
        let mut port = 1024u32;
        let mut n = 0u32;
        loop {
            while matches!(port, 22 | 9443 | 8787 | 8788) {
                port += 1;
            }
            if port > u16::MAX as u32 {
                break;
            }
            let id = format!("r{n}");
            let line = format!("tcp dport {port} counter drop comment \"trihelm:block:{id}\"");
            let add = 2 * (4 + line.len() + 1);
            if total + add > MAX_RULESET_BYTES {
                break;
            }
            total += add;
            drops.push(line);
            port += 1;
            n += 1;
        }
        assert!(!drops.is_empty());
        let ruleset = compose_ruleset(&drops);
        assert_eq!(ruleset.len(), total);
        ruleset
    }

    struct RunningServer {
        dir: TempDir,
        socket: PathBuf,
        task: tokio::task::JoinHandle<io::Result<()>>,
    }

    impl Drop for RunningServer {
        fn drop(&mut self) {
            self.task.abort();
        }
    }

    async fn start_server(dir: TempDir, config: HelperServerConfig) -> RunningServer {
        let socket = config.socket_path.clone();
        let task = tokio::spawn(serve(config));
        for _ in 0..100 {
            if socket.exists() && UnixStream::connect(&socket).await.is_ok() {
                return RunningServer { dir, socket, task };
            }
            if task.is_finished() {
                let outcome = task.await;
                panic!("helper server exited before socket was ready: {outcome:?}");
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("socket did not become ready: {}", socket.display());
    }

    async fn send_raw(socket: &Path, line: &[u8]) -> Option<Vec<u8>> {
        let mut stream = UnixStream::connect(socket).await.unwrap();
        let _ = stream.write_all(line).await;
        let _ = stream.shutdown().await;
        let mut reader = BufReader::new(stream);
        let mut response = Vec::new();
        match tokio::time::timeout(
            Duration::from_secs(3),
            reader.read_until(b'\n', &mut response),
        )
        .await
        {
            Ok(Ok(0)) | Err(_) => None,
            Ok(Ok(_)) => Some(response),
            Ok(Err(e)) => panic!("read failed: {e}"),
        }
    }

    #[test]
    fn validates_systemd_units() {
        for ok in [
            "ssh.service",
            "getty@tty1.service",
            "docker.socket",
            "foo_bar-baz:1@x.service",
            "foo@.service",
            "a",
        ] {
            assert!(valid_systemd_unit(ok), "expected valid unit: {ok}");
        }
        let too_long = "a".repeat(256);
        for bad in [
            "",
            "-evil.service",
            "--version",
            "../etc/passwd",
            "a b.service",
            "a;b.service",
            "a/b",
            "a\n.service",
            ".hidden",
            "служба.service",
            too_long.as_str(),
        ] {
            assert!(!valid_systemd_unit(bad), "expected invalid unit: {bad:?}");
        }
    }

    #[test]
    fn validates_systemd_actions() {
        for ok in [
            "start",
            "stop",
            "restart",
            "reload",
            "enable",
            "disable",
            "reset-failed",
        ] {
            assert!(valid_system_action(ok), "expected valid action: {ok}");
        }
        for bad in [
            "",
            "mask",
            "kill",
            "START",
            "restart;id",
            "restart --now",
            "daemon-reload",
        ] {
            assert!(
                !valid_system_action(bad),
                "expected invalid action: {bad:?}"
            );
        }
    }

    #[test]
    fn validate_request_rejects_bad_scope_unit_action_and_ruleset() {
        let bad_scope = HelperRequest::SystemdAction {
            scope: "user".into(),
            unit: "ssh.service".into(),
            action: "restart".into(),
        };
        assert!(validate_request(&bad_scope).is_err());

        let bad_unit = HelperRequest::SystemdAction {
            scope: "system".into(),
            unit: "ssh.service;id".into(),
            action: "restart".into(),
        };
        assert!(validate_request(&bad_unit).is_err());

        let bad_action = HelperRequest::SystemdAction {
            scope: "system".into(),
            unit: "ssh.service".into(),
            action: "mask".into(),
        };
        assert!(validate_request(&bad_action).is_err());

        let good_action = HelperRequest::SystemdAction {
            scope: "system".into(),
            unit: "ssh.service".into(),
            action: "reset-failed".into(),
        };
        assert!(validate_request(&good_action).is_ok());

        let big = HelperRequest::NftApply {
            ruleset: "x".repeat(MAX_RULESET_BYTES + 1),
        };
        assert!(validate_request(&big).is_err());

        let max = HelperRequest::NftApply {
            ruleset: "x".repeat(MAX_RULESET_BYTES),
        };
        assert!(validate_request(&max).is_err());

        let valid = HelperRequest::NftApply {
            ruleset: minimal_ruleset(),
        };
        assert!(validate_request(&valid).is_ok());

        let representative = HelperRequest::NftApply {
            ruleset: representative_ruleset(),
        };
        assert!(validate_request(&representative).is_ok());

        let empty = HelperRequest::NftApply {
            ruleset: String::new(),
        };
        assert!(validate_request(&empty).is_err());

        assert!(validate_request(&HelperRequest::Ping).is_ok());
        assert!(validate_request(&HelperRequest::NftRead).is_ok());
    }

    #[test]
    fn validate_nft_ruleset_rejects_escapes_and_foreign_tables() {
        let minimal = minimal_ruleset();
        let representative = representative_ruleset();
        let mut bad = vec![
            "flush ruleset\n".to_string(),
            format!("flush ruleset\n{minimal}"),
            minimal.replace("table inet trihelm", "table inet filter"),
            minimal.replace("destroy table inet trihelm", "destroy table inet filter"),
            minimal.replace(
                "destroy table inet trihelm",
                "delete table inet filter\ndestroy table inet trihelm",
            ),
            minimal.replace(
                "destroy table inet trihelm",
                "destroy table inet trihelm\ndestroy table inet filter",
            ),
            format!("{minimal}table inet filter {{\n}}\n"),
            format!("{minimal}table inet trihelm {{\n}}\n"),
            minimal.replace(
                "    iifname \"lo\" accept\n",
                "    include \"/etc/x\"\n    iifname \"lo\" accept\n",
            ),
            minimal.replace(
                "    iifname \"lo\" accept\n",
                "    include \"/etc/nftables.conf\"\n",
            ),
            minimal.replace(
                "tcp dport { 22, 8787, 8788, 9443 }",
                "tcp dport { 22, 8787 }",
            ),
            minimal.replace(
                "tcp dport { 22, 8787, 8788, 9443 }",
                "tcp dport { 22, 9443, 8787, 8788 }",
            ),
            minimal.replace("  comment \"managed-by:trihelm\"\n", ""),
            minimal.replace(
                "type filter hook input priority 0; policy accept;",
                "type filter hook input priority 0; policy drop;",
            ),
            minimal.trim_end_matches('\n').to_string(),
            format!("{minimal}\n"),
            minimal.replace('\n', "\r\n"),
            minimal.replace(
                "    iifname \"lo\" accept\n",
                "    flush ruleset\n    iifname \"lo\" accept\n",
            ),
            representative.replace(
                "udp dport 53 counter drop comment \"trihelm:block:dns\"",
                "tcp dport 22 counter drop comment \"trihelm:block:ssh\"",
            ),
            representative.replace(
                "trihelm:block:dns",
                "trihelm:block:dns\"\n    flush ruleset\n# ",
            ),
            representative.replace("192.0.2.0/24", "192.0.2.0/24; flush ruleset"),
            representative.replace(
                "ip saddr != { 10.0.0.5, 198.51.100.0/24 }",
                "ip saddr != { 10.0.0.5,10.0.0.6 }",
            ),
            representative.replace(
                "comment \"trihelm:block:dns\"",
                "comment \"trihelm:block:bad id\"",
            ),
            representative.replace(
                "meta nfproto ipv6 tcp dport 8006 counter drop comment \"trihelm:restrict:web:ipv6\"",
                "meta nfproto ipv6 tcp dport 8006 counter drop comment \"trihelm:restrict:web:ipv6\"\n    flush ruleset",
            ),
            String::new(),
        ];
        // Duplicate table block without a trailing command.
        bad.push(format!("{minimal}table inet trihelm {{\n}}\n"));
        for (i, ruleset) in bad.iter().enumerate() {
            assert!(
                validate_nft_ruleset(ruleset).is_err(),
                "expected rejection for malicious case {i}: {ruleset:?}"
            );
        }
        assert!(validate_nft_ruleset(&minimal).is_ok());
        assert!(validate_nft_ruleset(&representative).is_ok());
        let large = large_valid_ruleset();
        assert!(large.len() <= MAX_RULESET_BYTES);
        assert!(validate_nft_ruleset(&large).is_ok());
    }

    #[test]
    fn client_default_timeout_covers_nft_check_and_apply() {
        assert_eq!(crate::CLIENT_TIMEOUT, Duration::from_secs(60));
    }

    #[test]
    fn systemd_activation_requires_one_fd_and_matching_pid() {
        assert_eq!(systemd_activation_fd(Some("1"), Some("123"), 123), Some(3));
        assert_eq!(systemd_activation_fd(Some("1"), Some("124"), 123), None);
        assert_eq!(systemd_activation_fd(Some("2"), Some("123"), 123), None);
        assert_eq!(systemd_activation_fd(None, Some("123"), 123), None);
        assert_eq!(systemd_activation_fd(Some("1"), None, 123), None);
        assert_eq!(systemd_activation_fd(Some("bad"), Some("123"), 123), None);
    }

    #[tokio::test]
    async fn server_roundtrip_and_socket_permissions() {
        let dir = TempDir::new().unwrap();
        let root = dir.path().to_path_buf();
        let srv = start_server(dir, test_config(&root, current_uid())).await;

        let meta = std::fs::metadata(&srv.socket).unwrap();
        assert_eq!(meta.permissions().mode() & 0o777, 0o660);
        // Tests keep the primary group; production chowns to `admin` (covered by install.sh
        // and the systemd unit's Group=admin).
        assert_eq!(meta.gid(), nix::unistd::getegid().as_raw());

        let client = HelperClient::new(&srv.socket);

        let pong = client.call(HelperRequest::Ping).await.unwrap();
        assert_eq!(pong["pong"], json!(true));
        assert_eq!(pong["version"], json!(HELPER_PROTOCOL_VERSION));

        let res = client
            .call(HelperRequest::SystemdAction {
                scope: "system".into(),
                unit: "nginx.service".into(),
                action: "restart".into(),
            })
            .await
            .unwrap();
        assert_eq!(res["stdout"], json!("restarted\n"));
        assert_eq!(res["stderr"], json!("warn\n"));

        let log = std::fs::read_to_string(srv.dir.path().join("systemctl.log")).unwrap();
        assert_eq!(
            log.lines().collect::<Vec<_>>(),
            vec![
                "--no-ask-password",
                "--no-pager",
                "restart",
                "nginx.service"
            ]
        );

        let upgraded = client.call(HelperRequest::PackagesUpgrade).await.unwrap();
        assert_eq!(upgraded["stdout"], json!("upgrade ok\n"));
        assert_eq!(upgraded["stderr"], json!("warn\n"));
        let installed = client
            .call(HelperRequest::PackagesInstall {
                packages: vec!["nginx".into(), "curl".into()],
            })
            .await
            .unwrap();
        assert_eq!(installed["stdout"], json!("upgrade ok\n"));
        let apt_log = std::fs::read_to_string(srv.dir.path().join("apt-get.log")).unwrap();
        assert_eq!(
            apt_log.lines().last(),
            Some(
                "install -y --no-install-recommends -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold nginx curl"
            )
        );
        assert!(
            validate_request(&HelperRequest::PackagesInstall {
                packages: vec!["../etc/passwd".into()]
            })
            .is_err()
        );
        assert!(validate_request(&HelperRequest::PackagesInstall { packages: vec![] }).is_err());

        let ruleset = minimal_ruleset();
        let res = client
            .call(HelperRequest::NftApply {
                ruleset: ruleset.clone(),
            })
            .await
            .unwrap();
        assert_eq!(res["stdout"], json!("apply ok\n"));
        assert_eq!(
            std::fs::read_to_string(srv.dir.path().join("nft-check.stdin")).unwrap(),
            ruleset
        );
        assert_eq!(
            std::fs::read_to_string(srv.dir.path().join("nft-apply.stdin")).unwrap(),
            ruleset
        );
        let nft_log = std::fs::read_to_string(srv.dir.path().join("nft.log")).unwrap();
        assert_eq!(nft_log.lines().collect::<Vec<_>>(), vec!["-c -f -", "-f -"]);

        let res = client.call(HelperRequest::NftRead).await.unwrap();
        assert_eq!(res["stdout"], json!("{\"nftables\":[]}\n"));
        let parsed: serde_json::Value =
            serde_json::from_str(res["stdout"].as_str().unwrap()).unwrap();
        assert!(parsed["nftables"].is_array());

        std::fs::write(srv.dir.path().join("read-fail"), "").unwrap();
        let err = client.call(HelperRequest::NftRead).await.unwrap_err();
        match err {
            HelperError::Remote(msg) => assert!(msg.contains("no such table"), "{msg}"),
            other => panic!("expected Remote error, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn max_ruleset_fits_envelope_and_applies() {
        let ruleset = large_valid_ruleset();
        assert!(
            ruleset.len() > MAX_RULESET_BYTES - 256,
            "expected near-max ruleset, got {}",
            ruleset.len()
        );
        assert!(ruleset.len() <= MAX_RULESET_BYTES);
        assert!(
            validate_request(&HelperRequest::NftApply {
                ruleset: ruleset.clone(),
            })
            .is_ok()
        );

        let envelope = HelperEnvelope {
            v: HELPER_PROTOCOL_VERSION,
            id: 1,
            request: HelperRequest::NftApply {
                ruleset: ruleset.clone(),
            },
        };
        let line = serde_json::to_vec(&envelope).unwrap();
        assert!(
            line.len() > 256 * 1024,
            "escaped near-256 KiB ruleset must exceed the old 256 KiB envelope cap, got {}",
            line.len()
        );
        assert!(
            line.len() <= MAX_REQUEST_BYTES,
            "256 KiB ruleset envelope must fit the request cap, got {} > {}",
            line.len(),
            MAX_REQUEST_BYTES
        );

        let dir = TempDir::new().unwrap();
        let root = dir.path().to_path_buf();
        let srv = start_server(dir, test_config(&root, current_uid())).await;
        let client = HelperClient::new(&srv.socket);
        let res = client
            .call(HelperRequest::NftApply {
                ruleset: ruleset.clone(),
            })
            .await
            .unwrap();
        assert_eq!(res["stdout"], json!("apply ok\n"));
        let checked = std::fs::read(srv.dir.path().join("nft-check.stdin")).unwrap();
        let applied = std::fs::read(srv.dir.path().join("nft-apply.stdin")).unwrap();
        assert_eq!(checked.len(), ruleset.len());
        assert_eq!(applied.len(), ruleset.len());
        assert_eq!(checked, ruleset.as_bytes());
        assert_eq!(applied, ruleset.as_bytes());
    }

    #[tokio::test]
    async fn server_rejects_invalid_requests_without_running_commands() {
        let dir = TempDir::new().unwrap();
        let root = dir.path().to_path_buf();
        let srv = start_server(dir, test_config(&root, current_uid())).await;
        let client = HelperClient::new(&srv.socket);

        let cases = [
            HelperRequest::SystemdAction {
                scope: "user".into(),
                unit: "nginx.service".into(),
                action: "restart".into(),
            },
            HelperRequest::SystemdAction {
                scope: "system".into(),
                unit: "../etc/passwd".into(),
                action: "restart".into(),
            },
            HelperRequest::SystemdAction {
                scope: "system".into(),
                unit: "nginx.service".into(),
                action: "mask".into(),
            },
            HelperRequest::NftApply {
                ruleset: "flush ruleset\n".into(),
            },
            HelperRequest::NftApply {
                ruleset: "table inet filter {\n  chain input {\n    policy drop;\n  }\n}\n".into(),
            },
            HelperRequest::NftApply {
                ruleset: minimal_ruleset()
                    .replace("destroy table inet trihelm", "destroy table inet filter"),
            },
            HelperRequest::NftApply {
                ruleset: minimal_ruleset().replace(
                    "    iifname \"lo\" accept\n",
                    "    include \"/etc/x\"\n    iifname \"lo\" accept\n",
                ),
            },
            HelperRequest::NftApply {
                ruleset: format!("{}table inet trihelm {{\n}}\n", minimal_ruleset()),
            },
        ];
        for req in cases {
            let err = client.call(req).await.unwrap_err();
            assert!(matches!(err, HelperError::Remote(_)), "{err:?}");
        }
        assert!(!srv.dir.path().join("systemctl.log").exists());
        assert!(!srv.dir.path().join("nft.log").exists());
    }

    #[tokio::test]
    async fn nft_apply_stops_when_check_fails() {
        let dir = TempDir::new().unwrap();
        let root = dir.path().to_path_buf();
        let mut config = test_config(&root, current_uid());
        config.nft_path = write_executable(
            &root,
            "nft-fail-check",
            r#"#!/bin/sh
set -eu
dir="$(dirname "$0")"
if [ "$1" = "-c" ]; then
  printf 'syntax error\n' >&2
  exit 1
fi
cat > "$dir/apply.stdin"
printf 'should not run\n'
exit 0
"#,
        );
        let srv = start_server(dir, config).await;
        let client = HelperClient::new(&srv.socket);
        let err = client
            .call(HelperRequest::NftApply {
                ruleset: minimal_ruleset(),
            })
            .await
            .unwrap_err();
        match err {
            HelperError::Remote(msg) => assert!(msg.contains("syntax error"), "{msg}"),
            other => panic!("expected Remote error, got {other:?}"),
        }
        assert!(!srv.dir.path().join("apply.stdin").exists());
    }

    #[tokio::test]
    async fn server_rejects_request_line_over_limit() {
        let dir = TempDir::new().unwrap();
        let root = dir.path().to_path_buf();
        let srv = start_server(dir, test_config(&root, current_uid())).await;

        let envelope = HelperEnvelope {
            v: HELPER_PROTOCOL_VERSION,
            id: 42,
            request: HelperRequest::NftApply {
                ruleset: "x".repeat(MAX_REQUEST_BYTES),
            },
        };
        let mut line = serde_json::to_vec(&envelope).unwrap();
        assert!(line.len() > MAX_REQUEST_BYTES);
        line.push(b'\n');

        let mut stream = UnixStream::connect(&srv.socket).await.unwrap();
        let _ = stream.write_all(&line).await;
        let mut response = Vec::new();
        let n = tokio::time::timeout(
            Duration::from_secs(3),
            BufReader::new(&mut stream).read_until(b'\n', &mut response),
        )
        .await
        .expect("response timeout")
        .unwrap();
        if n > 0 {
            let resp: HelperResponse = serde_json::from_slice(&response).unwrap();
            assert!(!resp.ok);
            assert!(resp.error.unwrap_or_default().contains("512"));
        }
        assert!(!srv.dir.path().join("nft.log").exists());
    }

    #[tokio::test]
    async fn server_rejects_bad_json_and_wrong_version() {
        let dir = TempDir::new().unwrap();
        let root = dir.path().to_path_buf();
        let srv = start_server(dir, test_config(&root, current_uid())).await;

        let raw = send_raw(&srv.socket, b"not json\n").await.unwrap();
        let resp: HelperResponse = serde_json::from_slice(&raw).unwrap();
        assert!(!resp.ok);
        assert_eq!(resp.v, HELPER_PROTOCOL_VERSION);

        let envelope = HelperEnvelope {
            v: HELPER_PROTOCOL_VERSION + 1,
            id: 7,
            request: HelperRequest::Ping,
        };
        let mut line = serde_json::to_vec(&envelope).unwrap();
        line.push(b'\n');
        let raw = send_raw(&srv.socket, &line).await.unwrap();
        let resp: HelperResponse = serde_json::from_slice(&raw).unwrap();
        assert!(!resp.ok);
        assert_eq!(resp.id, 7);
        assert_eq!(resp.v, HELPER_PROTOCOL_VERSION);
        assert!(resp.error.unwrap_or_default().contains("версия"));
    }

    #[tokio::test]
    async fn rejects_peer_with_disallowed_uid() {
        let dir = TempDir::new().unwrap();
        let root = dir.path().to_path_buf();
        let disallowed = current_uid().wrapping_add(1);
        let srv = start_server(dir, test_config(&root, disallowed)).await;

        let envelope = HelperEnvelope {
            v: HELPER_PROTOCOL_VERSION,
            id: 1,
            request: HelperRequest::Ping,
        };
        let mut line = serde_json::to_vec(&envelope).unwrap();
        line.push(b'\n');
        let mut stream = UnixStream::connect(&srv.socket).await.unwrap();
        let _ = stream.write_all(&line).await;
        let mut buf = [0u8; 128];
        let res = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut buf))
            .await
            .expect("server did not close disallowed peer");
        match res {
            Ok(0) => {}
            Err(_) => {}
            Ok(n) => panic!("unexpected response from disallowed peer: {n} bytes"),
        }
        assert!(!srv.dir.path().join("systemctl.log").exists());
        assert!(!srv.dir.path().join("nft.log").exists());

        let client = HelperClient::new(&srv.socket);
        let err = client.call(HelperRequest::Ping).await.unwrap_err();
        assert!(
            matches!(err, HelperError::Protocol(_) | HelperError::Unavailable(_)),
            "{err:?}"
        );
    }

    #[tokio::test]
    async fn client_rejects_request_line_over_limit() {
        let dir = TempDir::new().unwrap();
        let client = HelperClient::new(dir.path().join("unused.sock"));
        let err = client
            .call(HelperRequest::NftApply {
                ruleset: "x".repeat(MAX_REQUEST_BYTES),
            })
            .await
            .unwrap_err();
        match err {
            HelperError::Protocol(msg) => assert!(msg.contains("512"), "{msg}"),
            other => panic!("expected Protocol error, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn client_unavailable_and_timeout() {
        let dir = TempDir::new().unwrap();
        let missing = HelperClient::new(dir.path().join("missing.sock"));
        let err = missing.call(HelperRequest::Ping).await.unwrap_err();
        assert!(matches!(err, HelperError::Unavailable(_)), "{err:?}");

        let socket = dir.path().join("slow.sock");
        let listener = tokio::net::UnixListener::bind(&socket).unwrap();
        let accept = tokio::spawn(async move {
            let (_stream, _) = listener.accept().await.unwrap();
            tokio::time::sleep(Duration::from_secs(5)).await;
        });

        let client = HelperClient::new(&socket).with_timeout(Duration::from_millis(150));
        let err = client.call(HelperRequest::Ping).await.unwrap_err();
        assert!(matches!(err, HelperError::Timeout), "{err:?}");
        accept.abort();
    }

    #[tokio::test]
    async fn client_rejects_oversized_and_malformed_responses() {
        let dir = TempDir::new().unwrap();
        let socket = dir.path().join("fake.sock");
        let listener = tokio::net::UnixListener::bind(&socket).unwrap();

        let task = tokio::spawn(async move {
            // First connection: oversized response line.
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = [0u8; 512];
            let _ = stream.read(&mut request).await;
            let payload = vec![b'a'; MAX_RESPONSE_BYTES + 1];
            let _ = stream.write_all(&payload).await;
            let _ = stream.write_all(b"\n").await;

            // Second connection: malformed JSON.
            let (mut stream, _) = listener.accept().await.unwrap();
            let _ = stream.read(&mut request).await;
            let _ = stream.write_all(b"{not-json}\n").await;

            // Third connection: wrong id.
            let (mut stream, _) = listener.accept().await.unwrap();
            let _ = stream.read(&mut request).await;
            let reply = HelperResponse {
                v: HELPER_PROTOCOL_VERSION,
                id: 999,
                ok: true,
                result: Some(json!({"pong": true})),
                error: None,
            };
            let mut line = serde_json::to_vec(&reply).unwrap();
            line.push(b'\n');
            let _ = stream.write_all(&line).await;
        });

        let client = HelperClient::new(&socket);
        let err = client.call(HelperRequest::Ping).await.unwrap_err();
        assert!(matches!(err, HelperError::Protocol(_)), "{err:?}");

        let err = client.call(HelperRequest::Ping).await.unwrap_err();
        assert!(matches!(err, HelperError::Protocol(_)), "{err:?}");

        let err = client.call(HelperRequest::Ping).await.unwrap_err();
        assert!(matches!(err, HelperError::Protocol(_)), "{err:?}");
        task.await.unwrap();
    }

    #[tokio::test]
    async fn storage_ops_validate_preflight_and_execute_with_fake_tools() {
        use trihelm_protocol::SecretString;

        // Reject bad requests before touching any binary or device.
        for bad in [
            HelperRequest::RaidCreate {
                name: "../md".into(),
                level: "raid1".into(),
                devices: vec!["/dev/sda1".into(), "/dev/sdb1".into()],
            },
            HelperRequest::RaidCreate {
                name: "data".into(),
                level: "--help".into(),
                devices: vec!["/dev/sda1".into(), "/dev/sdb1".into()],
            },
            HelperRequest::RaidCreate {
                name: "data".into(),
                level: "raid1".into(),
                devices: vec!["/dev/sda1".into()],
            },
            HelperRequest::RaidCreate {
                name: "data".into(),
                level: "raid10".into(),
                devices: vec![
                    "/dev/sda1".into(),
                    "/dev/sdb1".into(),
                    "/dev/sdc1".into(),
                    "/dev/sdd1".into(),
                    "/dev/sde1".into(),
                ],
            },
            HelperRequest::RaidCreate {
                name: "data".into(),
                level: "raid1".into(),
                devices: vec!["/dev/sda1".into(), "/dev/sda1".into()],
            },
            HelperRequest::RaidCreate {
                name: "data".into(),
                level: "raid1".into(),
                devices: vec!["sda1".into(), "/dev/sdb1".into()],
            },
            HelperRequest::LuksFormat {
                device: "/dev/../etc/passwd".into(),
                passphrase: SecretString::new("trihelm-e2e-passphrase"),
            },
            HelperRequest::LuksFormat {
                device: "/dev/sdb1".into(),
                passphrase: SecretString::new("short"),
            },
            HelperRequest::LuksOpen {
                device: "/dev/sdb1".into(),
                mapper: "-rf".into(),
                passphrase: SecretString::new("trihelm-e2e-passphrase"),
            },
            HelperRequest::LuksClose {
                mapper: "bad name".into(),
            },
        ] {
            assert!(validate_request(&bad).is_err(), "should reject {bad:?}");
        }
        assert!(
            !format!(
                "{:?}",
                HelperRequest::LuksFormat {
                    device: "/dev/sdb1".into(),
                    passphrase: SecretString::new("trihelm-e2e-passphrase"),
                }
            )
            .contains("trihelm-e2e-passphrase")
        );

        let dir = TempDir::new().unwrap();
        let root = dir.path().to_path_buf();
        let dev = root.join("dev");
        std::fs::create_dir_all(&dev).unwrap();
        for name in ["sda1", "sdb1", "sdc1"] {
            std::fs::write(dev.join(name), b"").unwrap();
        }
        std::fs::write(root.join("mounts"), "").unwrap();
        std::fs::write(root.join("mdstat"), "Personalities : [raid1]\n").unwrap();
        let srv = start_server(dir, test_config(&root, current_uid())).await;
        let client = HelperClient::new(&srv.socket);

        let res = client
            .call(HelperRequest::RaidCreate {
                name: "data".into(),
                level: "raid1".into(),
                devices: vec!["/dev/sda1".into(), "/dev/sdb1".into()],
            })
            .await
            .unwrap();
        assert_eq!(res["device"], "/dev/md/data");
        let log = std::fs::read_to_string(root.join("mdadm.log")).unwrap();
        assert_eq!(
            log.trim(),
            "--create /dev/md/data --run --metadata=1.2 --level=raid1 --raid-devices=2 /dev/sda1 /dev/sdb1"
        );

        // Mounted devices and existing RAID members are refused with clear errors.
        std::fs::write(root.join("mounts"), "/dev/sdb1 /mnt/data ext4 rw 0 0\n").unwrap();
        let passphrase = "trihelm-e2e-passphrase";
        let err = client
            .call(HelperRequest::LuksFormat {
                device: "/dev/sdb1".into(),
                passphrase: SecretString::new(passphrase),
            })
            .await
            .unwrap_err();
        let HelperError::Remote(msg) = &err else {
            panic!("expected Remote error, got {err:?}");
        };
        assert!(msg.contains("смонтирован"), "{msg}");
        assert!(!msg.contains(passphrase));
        let err = client
            .call(HelperRequest::RaidCreate {
                name: "other".into(),
                level: "raid1".into(),
                devices: vec!["/dev/sdb1".into(), "/dev/sdc1".into()],
            })
            .await
            .unwrap_err();
        assert!(matches!(err, HelperError::Remote(msg) if msg.contains("смонтирован")));
        std::fs::write(root.join("mounts"), "").unwrap();
        std::fs::write(
            root.join("mdstat"),
            "md0 : active raid1 sda1[0] sdb1[1]\n      100 blocks [2/2] [UU]\n",
        )
        .unwrap();
        let err = client
            .call(HelperRequest::LuksFormat {
                device: "/dev/sda1".into(),
                passphrase: SecretString::new(passphrase),
            })
            .await
            .unwrap_err();
        assert!(matches!(err, HelperError::Remote(msg) if msg.contains("RAID-массивом")));

        let res = client
            .call(HelperRequest::LuksFormat {
                device: "/dev/sdc1".into(),
                passphrase: SecretString::new(passphrase),
            })
            .await
            .unwrap();
        assert_eq!(res["device"], "/dev/sdc1");
        let res = client
            .call(HelperRequest::LuksOpen {
                device: "/dev/sdc1".into(),
                mapper: "data".into(),
                passphrase: SecretString::new(passphrase),
            })
            .await
            .unwrap();
        assert_eq!(res["device"], "/dev/mapper/data");
        assert_eq!(
            std::fs::read_to_string(root.join("cryptsetup.stdin")).unwrap(),
            passphrase
        );
        let crypto_log = std::fs::read_to_string(root.join("cryptsetup.log")).unwrap();
        let lines: Vec<&str> = crypto_log.lines().collect();
        assert_eq!(
            lines[0],
            "luksFormat --batch-mode --type luks2 --pbkdf argon2id --key-file - /dev/sdc1"
        );
        assert_eq!(lines[1], "open --type luks --key-file - /dev/sdc1 data");
        assert!(!crypto_log.contains(passphrase));

        client
            .call(HelperRequest::LuksClose {
                mapper: "data".into(),
            })
            .await
            .unwrap();
        let crypto_log = std::fs::read_to_string(root.join("cryptsetup.log")).unwrap();
        assert_eq!(crypto_log.lines().last(), Some("close data"));

        // A mounted RAID array cannot be stopped.
        let res = client
            .call(HelperRequest::RaidStop {
                name: "data".into(),
            })
            .await
            .unwrap();
        assert_eq!(res["device"], "/dev/md/data");
        std::fs::write(root.join("mounts"), "/dev/md/data /srv md 0 0\n").unwrap();
        let err = client
            .call(HelperRequest::RaidStop {
                name: "data".into(),
            })
            .await
            .unwrap_err();
        assert!(matches!(err, HelperError::Remote(msg) if msg.contains("смонтирован")));
        std::fs::write(root.join("mounts"), "").unwrap();
        client
            .call(HelperRequest::RaidStop {
                name: "data".into(),
            })
            .await
            .unwrap();
        let log = std::fs::read_to_string(root.join("mdadm.log")).unwrap();
        assert_eq!(
            log.lines().collect::<Vec<_>>(),
            vec![
                "--create /dev/md/data --run --metadata=1.2 --level=raid1 --raid-devices=2 /dev/sda1 /dev/sdb1",
                "--stop /dev/md/data",
                "--stop /dev/md/data",
            ]
        );
    }

    #[test]
    fn validates_trihelm_install_request() {
        let good = HelperRequest::TrihelmInstall {
            version: "0.2.0".into(),
            archive_path: "/var/lib/trihelm/updates/staged/0.2.0/server.tar.gz".into(),
            checksums_path: "/var/lib/trihelm/updates/staged/0.2.0/SHA256SUMS".into(),
            signature_path: "/var/lib/trihelm/updates/staged/0.2.0/SHA256SUMS.sig".into(),
            health_url: "http://127.0.0.1:8788/health".into(),
        };
        assert!(validate_request(&good).is_ok());
        let bad_version = HelperRequest::TrihelmInstall {
            version: "../0.2.0".into(),
            archive_path: "/tmp/a".into(),
            checksums_path: "/tmp/b".into(),
            signature_path: "/tmp/c".into(),
            health_url: "http://127.0.0.1:8788/health".into(),
        };
        assert!(validate_request(&bad_version).is_err());
        let bad_path = HelperRequest::TrihelmInstall {
            version: "0.2.0".into(),
            archive_path: "/var/lib/../etc/passwd".into(),
            checksums_path: "/tmp/SHA256SUMS".into(),
            signature_path: "/tmp/SHA256SUMS.sig".into(),
            health_url: "http://127.0.0.1:8788/health".into(),
        };
        assert!(validate_request(&bad_path).is_err());
        let bad_health = HelperRequest::TrihelmInstall {
            version: "0.2.0".into(),
            archive_path: "/tmp/a".into(),
            checksums_path: "/tmp/b".into(),
            signature_path: "/tmp/c".into(),
            health_url: "http://evil.example/health".into(),
        };
        assert!(validate_request(&bad_health).is_err());
    }
}
