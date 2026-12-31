//! Verified server self-update: Ed25519-signed checksums, safe tar extraction,
//! atomic replacement under `/opt/trihelm` with backups, and a post-restart health watcher.

use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use flate2::read::GzDecoder;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tar::{Archive, EntryType};
use trihelm_protocol::update::{UPDATE_PUBLIC_KEY, valid_version, verify_ed25519_hex};
use trihelm_protocol::{valid_helper_absolute_path, valid_update_health_url};

const SERVER_ARCHIVE_ASSET: &str = "trihelm-server-linux-x64.tar.gz";
const MAX_CHECKSUM_BYTES: u64 = 1024 * 1024;
const MAX_SIGNATURE_BYTES: u64 = 4096;
pub const MAX_UPDATE_ARCHIVE_BYTES: u64 = 128 * 1024 * 1024;
const MAX_EXTRACTED_BYTES: u64 = 256 * 1024 * 1024;
const BACKUP_DIR: &str = ".update-backup";
const BINARIES: [&str; 3] = ["trihelm-agent", "trihelm-helper", "trihelmctl"];
/// Delay before restarting services after a server update so the RPC response and
/// the desktop client's own update launch arrive before the agent disconnects.
pub(crate) const DEFAULT_WATCHER_DELAY_MS: u64 = 2000;

#[derive(Debug, Clone)]
pub struct UpdateInstallConfig {
    /// Install root, `/opt/trihelm` in production.
    pub install_root: PathBuf,
    pub helper_bin: PathBuf,
    pub systemd_run_path: PathBuf,
    pub systemctl_path: PathBuf,
    pub public_key: String,
    /// UID allowed to own the staged input files (the agent user).
    pub allow_uid: u32,
    pub watcher_delay_ms: u64,
}

impl UpdateInstallConfig {
    pub fn new(allow_uid: u32) -> Self {
        Self {
            install_root: PathBuf::from("/opt/trihelm"),
            helper_bin: PathBuf::from("/opt/trihelm/bin/trihelm-helper"),
            systemd_run_path: PathBuf::from("/usr/bin/systemd-run"),
            systemctl_path: PathBuf::from("/usr/bin/systemctl"),
            public_key: UPDATE_PUBLIC_KEY.to_string(),
            allow_uid,
            watcher_delay_ms: DEFAULT_WATCHER_DELAY_MS,
        }
    }
}

#[derive(Debug, Clone)]
pub struct PostUpdateArgs {
    pub root: PathBuf,
    pub health_url: String,
    pub systemctl: PathBuf,
    pub delay_ms: u64,
    pub timeout: Duration,
}

fn read_bounded(path: &Path, max_bytes: u64) -> Result<Vec<u8>, String> {
    let meta = fs::symlink_metadata(path)
        .map_err(|e| format!("не удалось открыть {}: {e}", path.display()))?;
    if !meta.file_type().is_file() {
        return Err(format!("{} не является обычным файлом", path.display()));
    }
    if meta.len() > max_bytes {
        return Err(format!(
            "{} превышает лимит {} байт",
            path.display(),
            max_bytes
        ));
    }
    fs::read(path).map_err(|e| format!("чтение {}: {e}", path.display()))
}

fn parse_checksums(bytes: &[u8]) -> Result<HashMap<String, (String, u64)>, String> {
    let text = std::str::from_utf8(bytes).map_err(|_| "SHA256SUMS не UTF-8".to_string())?;
    let mut out = HashMap::new();
    for (idx, line) in text.lines().enumerate() {
        let line = line.trim_end_matches('\r');
        if line.trim().is_empty() {
            continue;
        }
        let mut parts = line.splitn(2, char::is_whitespace);
        let hash = parts.next().unwrap_or("").trim();
        let name = parts.next().unwrap_or("").trim().trim_start_matches('*');
        if hash.len() != 64 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(format!("некорректный SHA-256 в строке {}", idx + 1));
        }
        if !trihelm_protocol::update::valid_update_asset(name) {
            return Err(format!("некорректное имя файла в SHA256SUMS: {name}"));
        }
        if out
            .insert(name.to_string(), (hash.to_ascii_lowercase(), idx as u64))
            .is_some()
        {
            return Err(format!("дублирующаяся запись SHA256SUMS: {name}"));
        }
    }
    Ok(out)
}

fn verify_input_files(
    config: &UpdateInstallConfig,
    version: &str,
    archive_path: &Path,
    checksums_path: &Path,
    signature_path: &Path,
) -> Result<(Vec<u8>, String), String> {
    if !valid_version(version) {
        return Err("некорректная версия обновления".into());
    }
    let checksums = read_bounded(checksums_path, MAX_CHECKSUM_BYTES)?;
    let signature = read_bounded(signature_path, MAX_SIGNATURE_BYTES)?;
    let signature_text =
        std::str::from_utf8(&signature).map_err(|_| "подпись не UTF-8".to_string())?;
    verify_ed25519_hex(&checksums, signature_text, &config.public_key)
        .map_err(|e| format!("SHA256SUMS.sig: {e}"))?;
    let entries = parse_checksums(&checksums)?;
    let (expected_hash, _) = entries
        .get(SERVER_ARCHIVE_ASSET)
        .ok_or_else(|| format!("в SHA256SUMS нет {SERVER_ARCHIVE_ASSET}"))?;
    let meta = fs::symlink_metadata(archive_path)
        .map_err(|e| format!("архив обновления недоступен: {e}"))?;
    if !meta.file_type().is_file() {
        return Err("архив обновления не является обычным файлом".into());
    }
    if meta.len() > MAX_UPDATE_ARCHIVE_BYTES {
        return Err("архив обновления слишком большой".into());
    }
    if meta.uid() != 0 && meta.uid() != config.allow_uid {
        return Err("архив обновления должен принадлежать root или пользователю агента".into());
    }
    let data = fs::read(archive_path).map_err(|e| format!("чтение архива: {e}"))?;
    if data.len() as u64 > MAX_UPDATE_ARCHIVE_BYTES {
        return Err("архив обновления слишком большой".into());
    }
    let actual = hex::encode(Sha256::digest(&data));
    if !actual.eq_ignore_ascii_case(expected_hash) {
        return Err("SHA-256 архива обновления не совпадает с подписанным SHA256SUMS".into());
    }
    Ok((data, actual))
}

fn extract_server_archive(data: &[u8], dest: &Path, root_name: &str) -> Result<PathBuf, String> {
    let decoder = GzDecoder::new(data);
    let mut archive = Archive::new(decoder);
    let entries = archive.entries().map_err(|e| format!("чтение tar: {e}"))?;
    let mut total: u64 = 0;
    let mut saw_agent = false;
    let mut saw_helper = false;
    let mut saw_ctl = false;
    let mut saw_web_index = false;
    for entry in entries {
        let mut entry = entry.map_err(|e| format!("чтение tar: {e}"))?;
        let kind = entry.header().entry_type();
        if !matches!(
            kind,
            EntryType::Regular
                | EntryType::Directory
                | EntryType::GNULongName
                | EntryType::XGlobalHeader
                | EntryType::XHeader
        ) {
            return Err("архив обновления содержит недопустимый тип записи".into());
        }
        if !matches!(kind, EntryType::Regular | EntryType::Directory) {
            continue;
        }
        let path = entry
            .path()
            .map_err(|e| format!("путь в архиве: {e}"))?
            .into_owned();
        let mut comps = path.components();
        match comps.next() {
            Some(Component::Normal(root)) if root == root_name => {}
            _ => return Err("неожиданный корневой каталог архива обновления".into()),
        }
        let rel: PathBuf = comps.collect();
        if rel.components().any(|c| !matches!(c, Component::Normal(_))) {
            return Err("недопустимый путь внутри архива обновления".into());
        }
        if rel.as_os_str().is_empty() {
            if kind == EntryType::Directory {
                fs::create_dir_all(dest.join(root_name)).map_err(|e| e.to_string())?;
            }
            continue;
        }
        let rel_str = rel.to_string_lossy();
        let is_bin =
            rel_str == "trihelm-agent" || rel_str == "trihelm-helper" || rel_str == "trihelmctl";
        let is_web = rel_str == "web" || rel_str.starts_with("web/");
        if !is_bin && !is_web {
            continue;
        }
        let out_path = dest.join(root_name).join(&rel);
        match kind {
            EntryType::Directory => {
                fs::create_dir_all(&out_path).map_err(|e| e.to_string())?;
                let _ = fs::set_permissions(&out_path, fs::Permissions::from_mode(0o755));
            }
            EntryType::Regular => {
                if let Some(parent) = out_path.parent() {
                    fs::create_dir_all(parent).map_err(|e| e.to_string())?;
                }
                let size = entry.header().size().map_err(|e| e.to_string())?;
                total = total.saturating_add(size);
                if total > MAX_EXTRACTED_BYTES {
                    return Err("распакованный архив обновления слишком большой".into());
                }
                if !is_web && rel_str == "trihelm-agent" {
                    saw_agent = true;
                } else if rel_str == "trihelm-helper" {
                    saw_helper = true;
                } else if rel_str == "trihelmctl" {
                    saw_ctl = true;
                } else if rel_str == "web/index.html" {
                    saw_web_index = true;
                }
                let mode = if is_bin { 0o755 } else { 0o644 };
                let mut out = File::create(&out_path).map_err(|e| e.to_string())?;
                io::copy(&mut entry, &mut out).map_err(|e| e.to_string())?;
                out.flush().map_err(|e| e.to_string())?;
                let _ = fs::set_permissions(&out_path, fs::Permissions::from_mode(mode));
            }
            _ => {}
        }
    }
    if !saw_agent || !saw_helper || !saw_ctl || !saw_web_index {
        return Err("в архиве обновления не хватает обязательных файлов".into());
    }
    Ok(dest.join(root_name))
}

fn copy_dir(src: &Path, dst: &Path) -> Result<(), String> {
    fs::create_dir_all(dst).map_err(|e| format!("создание {}: {e}", dst.display()))?;
    for item in fs::read_dir(src).map_err(|e| format!("чтение {}: {e}", src.display()))? {
        let item = item.map_err(|e| e.to_string())?;
        let ty = item.file_type().map_err(|e| e.to_string())?;
        let from = item.path();
        let to = dst.join(item.file_name());
        if ty.is_dir() {
            copy_dir(&from, &to)?;
        } else if ty.is_file() {
            fs::copy(&from, &to).map_err(|e| format!("копирование {}: {e}", from.display()))?;
        } else {
            return Err("недопустимый файл в каталоге обновления".into());
        }
    }
    Ok(())
}

struct InstalledBackup {
    backup_dir: PathBuf,
}

fn backup_current(root: &Path, backup_tmp: &Path) -> Result<(), String> {
    fs::create_dir_all(backup_tmp).map_err(|e| e.to_string())?;
    for name in BINARIES {
        let src = root.join("bin").join(name);
        if src.exists() {
            fs::copy(&src, backup_tmp.join(name))
                .map_err(|e| format!("резервная копия {name}: {e}"))?;
        }
    }
    let web = root.join("web");
    if web.is_dir() {
        copy_dir(&web, &backup_tmp.join("web"))?;
    }
    Ok(())
}

fn restore_backup(root: &Path, backup: &Path) -> Result<(), String> {
    let bin = root.join("bin");
    fs::create_dir_all(&bin).map_err(|e| e.to_string())?;
    for name in BINARIES {
        let src = backup.join(name);
        if src.exists() {
            let dst = bin.join(name);
            let tmp = bin.join(format!(".{name}.restore"));
            let _ = fs::remove_file(&tmp);
            fs::copy(&src, &tmp).map_err(|e| format!("восстановление {name}: {e}"))?;
            let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o755));
            fs::rename(&tmp, &dst).map_err(|e| format!("восстановление {name}: {e}"))?;
        }
    }
    let web_backup = backup.join("web");
    if web_backup.is_dir() {
        let web = root.join("web");
        let old = root.join(format!(".web.rollback.{}", std::process::id()));
        let _ = fs::remove_dir_all(&old);
        if web.exists() {
            let _ = fs::rename(&web, &old);
        }
        match copy_dir(&web_backup, &web) {
            Ok(()) => {
                let _ = fs::remove_dir_all(&old);
            }
            Err(e) => {
                if old.exists() {
                    let _ = fs::rename(&old, &web);
                }
                return Err(e);
            }
        }
    }
    Ok(())
}

fn install_staged(root: &Path, staged: &Path) -> Result<InstalledBackup, String> {
    if !root.is_dir() {
        return Err(format!("каталог установки {} не найден", root.display()));
    }
    let bin = root.join("bin");
    fs::create_dir_all(&bin).map_err(|e| format!("каталог {}: {e}", bin.display()))?;
    let backup_tmp = root.join(format!(".update-backup.new.{}", std::process::id()));
    let _ = fs::remove_dir_all(&backup_tmp);
    backup_current(root, &backup_tmp)?;
    let replace_bins = || -> Result<(), String> {
        for name in BINARIES {
            let src = staged.join(name);
            let dst = bin.join(name);
            let tmp = bin.join(format!(".{name}.new"));
            let _ = fs::remove_file(&tmp);
            fs::copy(&src, &tmp).map_err(|e| format!("установка {name}: {e}"))?;
            fs::set_permissions(&tmp, fs::Permissions::from_mode(0o755))
                .map_err(|e| format!("права {name}: {e}"))?;
            fs::rename(&tmp, &dst).map_err(|e| format!("замена {name}: {e}"))?;
        }
        Ok(())
    };
    if let Err(e) = replace_bins() {
        let _ = restore_backup(root, &backup_tmp);
        let _ = fs::remove_dir_all(&backup_tmp);
        return Err(e);
    }
    let web_new = root.join(format!(".web.new.{}", std::process::id()));
    let web_old = root.join(format!(".web.old.{}", std::process::id()));
    let _ = fs::remove_dir_all(&web_new);
    let _ = fs::remove_dir_all(&web_old);
    if let Err(e) = copy_dir(&staged.join("web"), &web_new) {
        let _ = restore_backup(root, &backup_tmp);
        let _ = fs::remove_dir_all(&backup_tmp);
        return Err(e);
    }
    let web = root.join("web");
    let had_web = web.exists();
    if had_web && let Err(e) = fs::rename(&web, &web_old) {
        let _ = restore_backup(root, &backup_tmp);
        let _ = fs::remove_dir_all(&backup_tmp);
        let _ = fs::remove_dir_all(&web_new);
        return Err(format!("замена web: {e}"));
    }
    if let Err(e) = fs::rename(&web_new, &web) {
        if had_web {
            let _ = fs::rename(&web_old, &web);
        }
        let _ = restore_backup(root, &backup_tmp);
        let _ = fs::remove_dir_all(&backup_tmp);
        let _ = fs::remove_dir_all(&web_new);
        return Err(format!("установка web: {e}"));
    }
    let _ = fs::remove_dir_all(&web_old);
    let backup_dir = root.join(BACKUP_DIR);
    let _ = fs::remove_dir_all(&backup_dir);
    if let Err(e) = fs::rename(&backup_tmp, &backup_dir) {
        let _ = restore_backup(root, &backup_tmp);
        let _ = fs::remove_dir_all(&backup_tmp);
        return Err(format!("сохранение резервной копии: {e}"));
    }
    Ok(InstalledBackup { backup_dir })
}

fn schedule_watcher(config: &UpdateInstallConfig, health_url: &str) -> Result<(), String> {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let unit = format!("trihelm-update-{}-{}", std::process::id(), nonce);
    let status = Command::new(&config.systemd_run_path)
        .arg("--quiet")
        .arg("--collect")
        .arg(format!("--unit={unit}"))
        .arg("--")
        .arg(&config.helper_bin)
        .arg("post-update")
        .arg("--root")
        .arg(&config.install_root)
        .arg("--health-url")
        .arg(health_url)
        .arg("--systemctl")
        .arg(&config.systemctl_path)
        .arg("--delay-ms")
        .arg(config.watcher_delay_ms.to_string())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map_err(|e| format!("не удалось запустить systemd-run: {e}"))?;
    if !status.success() {
        return Err(format!("systemd-run завершился с кодом {status}"));
    }
    Ok(())
}

/// Verify and install a server update archive, then schedule the post-restart watcher.
pub fn install_update(
    version: &str,
    archive_path: &str,
    checksums_path: &str,
    signature_path: &str,
    health_url: &str,
    config: &UpdateInstallConfig,
) -> Result<Value, String> {
    if !valid_version(version) {
        return Err("некорректная версия обновления".into());
    }
    if !valid_helper_absolute_path(archive_path)
        || !valid_helper_absolute_path(checksums_path)
        || !valid_helper_absolute_path(signature_path)
    {
        return Err("некорректный путь к файлам обновления".into());
    }
    if !valid_update_health_url(health_url) {
        return Err(
            "health URL обновления должен быть loopback http://<loopback>:<port>/health".into(),
        );
    }
    let (data, _hash) = verify_input_files(
        config,
        version,
        Path::new(archive_path),
        Path::new(checksums_path),
        Path::new(signature_path),
    )?;
    let temp = tempfile::Builder::new()
        .prefix("trihelm-update-")
        .tempdir_in(std::env::temp_dir())
        .map_err(|e| format!("временный каталог: {e}"))?;
    let root_name = format!("trihelm-server-linux-x64-v{version}");
    let staged = extract_server_archive(&data, temp.path(), &root_name)?;
    let installed = install_staged(&config.install_root, &staged)?;
    if let Err(e) = schedule_watcher(config, health_url) {
        let _ = restore_backup(&config.install_root, &installed.backup_dir);
        return Err(e);
    }
    Ok(json!({
        "version": version,
        "installed": true,
        "restarting": true,
    }))
}

fn parse_health_addr(url: &str) -> Result<(SocketAddr, String), String> {
    if !valid_update_health_url(url) {
        return Err("некорректный health URL".into());
    }
    let rest = url.strip_prefix("http://").unwrap_or(url);
    let (host_port, path) = rest
        .split_once('/')
        .ok_or_else(|| "некорректный health URL".to_string())?;
    let mut addrs = host_port
        .to_socket_addrs()
        .map_err(|e| format!("health URL: {e}"))?;
    let addr = addrs
        .next()
        .ok_or_else(|| "health URL: адрес не найден".to_string())?;
    Ok((addr, format!("/{path}")))
}

fn check_health(url: &str) -> bool {
    let Ok((addr, path)) = parse_health_addr(url) else {
        return false;
    };
    let Ok(mut stream) = TcpStream::connect_timeout(&addr, Duration::from_millis(800)) else {
        return false;
    };
    let _ = stream.set_read_timeout(Some(Duration::from_millis(1200)));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(800)));
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
        addr.ip()
    );
    if stream.write_all(req.as_bytes()).is_err() {
        return false;
    }
    let mut buf = [0u8; 512];
    let n = match stream.read(&mut buf) {
        Ok(n) => n,
        Err(_) => return false,
    };
    let text = String::from_utf8_lossy(&buf[..n]);
    text.lines().next().is_some_and(|l| l.contains(" 200 "))
}

fn run_systemctl(systemctl: &Path, args: &[&str]) -> Result<(), String> {
    let status = Command::new(systemctl)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map_err(|e| format!("systemctl {}: {e}", args.join(" ")))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!(
            "systemctl {} завершился с кодом {status}",
            args.join(" ")
        ))
    }
}

fn wait_healthy(health_url: &str, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    loop {
        if check_health(health_url) {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(250));
    }
}

/// Detached post-update watcher process entry point.
pub fn post_update_watch(args: &PostUpdateArgs) -> Result<(), String> {
    std::thread::sleep(Duration::from_millis(args.delay_ms));
    let _ = run_systemctl(
        &args.systemctl,
        &["--no-block", "restart", "trihelm-agent.service"],
    );
    let healthy = wait_healthy(&args.health_url, args.timeout);
    let mut helper_ok = false;
    if healthy {
        let _ = run_systemctl(
            &args.systemctl,
            &["--no-block", "restart", "trihelm-helper.service"],
        );
        std::thread::sleep(Duration::from_millis(600));
        helper_ok = run_systemctl(
            &args.systemctl,
            &["is-active", "--quiet", "trihelm-helper.service"],
        )
        .is_ok();
    }
    if healthy && helper_ok {
        return Ok(());
    }
    let message = if !healthy {
        format!(
            "trihelm-agent не ответил на {} после обновления",
            args.health_url
        )
    } else {
        "trihelm-helper не запустился после обновления".to_string()
    };
    let backup = args.root.join(BACKUP_DIR);
    restore_backup(&args.root, &backup)?;
    // A broken new agent can hit systemd's start-limit-hit while the watcher
    // waits for health; clear it before restarting the restored services.
    let _ = run_systemctl(&args.systemctl, &["reset-failed", "trihelm-agent.service"]);
    let _ = run_systemctl(&args.systemctl, &["reset-failed", "trihelm-helper.service"]);
    let _ = run_systemctl(
        &args.systemctl,
        &["--no-block", "restart", "trihelm-helper.service"],
    );
    let _ = run_systemctl(
        &args.systemctl,
        &["--no-block", "restart", "trihelm-agent.service"],
    );
    let log = format!(
        "{} update failed: {message}; previous version restored\n",
        trihelm_protocol::now_ms()
    );
    let _ = fs::write(args.root.join("update-error.log"), log);
    Err(message)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::thread;

    use ed25519_dalek::{Signer, SigningKey};

    fn write_exec(dir: &Path, name: &str, body: &str) -> PathBuf {
        let path = dir.join(name);
        fs::write(&path, body).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        path
    }

    fn build_archive(root: &Path, version: &str, with_symlink: bool) -> (PathBuf, Vec<u8>) {
        let pkg = root.join(format!("pkg/trihelm-server-linux-x64-v{version}"));
        fs::create_dir_all(pkg.join("web")).unwrap();
        for name in BINARIES {
            fs::write(pkg.join(name), format!("new-{name}")).unwrap();
        }
        fs::write(pkg.join("web/index.html"), "new-index").unwrap();
        fs::write(pkg.join("web/app.js"), "new-app").unwrap();
        let tar_path = root.join("server.tar.gz");
        let file = File::create(&tar_path).unwrap();
        let enc = flate2::write::GzEncoder::new(file, flate2::Compression::default());
        let mut builder = tar::Builder::new(enc);
        let top = format!("trihelm-server-linux-x64-v{version}");
        builder.append_dir_all(&top, &pkg).unwrap();
        if with_symlink {
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(EntryType::Symlink);
            header.set_size(0);
            header.set_cksum();
            builder
                .append_link(&mut header, format!("{top}/evil-link"), "/etc/passwd")
                .unwrap();
        }
        builder.into_inner().unwrap().finish().unwrap();
        let data = fs::read(&tar_path).unwrap();
        (tar_path, data)
    }

    fn fixture(
        version: &str,
    ) -> (
        tempfile::TempDir,
        UpdateInstallConfig,
        String,
        PathBuf,
        PathBuf,
        PathBuf,
    ) {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let install_root = root.join("opt");
        fs::create_dir_all(install_root.join("bin")).unwrap();
        fs::create_dir_all(install_root.join("web")).unwrap();
        fs::write(install_root.join("bin/trihelm-agent"), "old-agent").unwrap();
        fs::write(install_root.join("bin/trihelm-helper"), "old-helper").unwrap();
        fs::write(install_root.join("bin/trihelmctl"), "old-ctl").unwrap();
        fs::write(install_root.join("web/index.html"), "old-index").unwrap();
        let signing = SigningKey::from_bytes(&[42u8; 32]);
        let public = hex::encode(signing.verifying_key().to_bytes());
        let (archive, data) = build_archive(root, version, false);
        let sha = hex::encode(Sha256::digest(&data));
        let checksums = root.join("SHA256SUMS");
        fs::write(&checksums, format!("{sha}  {SERVER_ARCHIVE_ASSET}\n")).unwrap();
        let sig = root.join("SHA256SUMS.sig");
        let signature = signing.sign(&fs::read(&checksums).unwrap());
        fs::write(&sig, format!("{}\n", hex::encode(signature.to_bytes()))).unwrap();
        let run_log = root.join("systemd-run.log");
        let systemd_run = write_exec(
            root,
            "systemd-run",
            &format!(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"{}\"\n",
                run_log.display()
            ),
        );
        let config = UpdateInstallConfig {
            install_root,
            helper_bin: root.join("helper-test"),
            systemd_run_path: systemd_run,
            systemctl_path: write_exec(root, "systemctl", "#!/bin/sh\nexit 0\n"),
            public_key: public,
            allow_uid: nix::unistd::Uid::effective().as_raw(),
            watcher_delay_ms: 10,
        };
        (dir, config, version.into(), archive, checksums, sig)
    }

    #[test]
    fn default_update_watcher_delay_leaves_room_for_the_rpc_response() {
        let config = UpdateInstallConfig::new(1000);
        assert!(
            config.watcher_delay_ms >= 1500,
            "update.apply must reach the client before the agent restarts"
        );
        let server =
            crate::server::HelperServerConfig::new(PathBuf::from("/tmp/test-helper.sock"), 1000);
        assert!(
            server.update_watcher_delay_ms >= 1500,
            "helper server must schedule the delayed update watcher"
        );
    }

    #[test]
    fn installs_verified_update_and_schedules_watcher() {
        let (dir, config, version, archive, checksums, sig) = fixture("0.2.0");
        let result = install_update(
            &version,
            archive.to_str().unwrap(),
            checksums.to_str().unwrap(),
            sig.to_str().unwrap(),
            "http://127.0.0.1:8788/health",
            &config,
        )
        .unwrap();
        assert_eq!(result["installed"], true);
        assert_eq!(
            fs::read_to_string(config.install_root.join("bin/trihelm-agent")).unwrap(),
            "new-trihelm-agent"
        );
        assert_eq!(
            fs::read_to_string(config.install_root.join("bin/trihelm-helper")).unwrap(),
            "new-trihelm-helper"
        );
        assert_eq!(
            fs::read_to_string(config.install_root.join("bin/trihelmctl")).unwrap(),
            "new-trihelmctl"
        );
        assert_eq!(
            fs::read_to_string(config.install_root.join("web/index.html")).unwrap(),
            "new-index"
        );
        assert_eq!(
            fs::read_to_string(config.install_root.join(".update-backup/trihelm-agent")).unwrap(),
            "old-agent"
        );
        let log = fs::read_to_string(dir.path().join("systemd-run.log")).unwrap();
        assert!(log.contains("post-update"));
        assert!(log.contains("--health-url http://127.0.0.1:8788/health"));
    }

    #[test]
    fn rejects_tampered_checksums_and_bad_inputs() {
        let (dir, config, version, archive, checksums, sig) = fixture("0.2.0");
        let mut archive_data = fs::read(&archive).unwrap();
        archive_data.push(0);
        fs::write(&archive, &archive_data).unwrap();
        let err = install_update(
            &version,
            archive.to_str().unwrap(),
            checksums.to_str().unwrap(),
            sig.to_str().unwrap(),
            "http://127.0.0.1:8788/health",
            &config,
        )
        .unwrap_err();
        assert!(err.contains("SHA-256"), "{err}");
        assert_eq!(
            fs::read_to_string(config.install_root.join("bin/trihelm-agent")).unwrap(),
            "old-agent"
        );
        assert!(
            install_update(
                "../0.2.0",
                archive.to_str().unwrap(),
                checksums.to_str().unwrap(),
                sig.to_str().unwrap(),
                "http://127.0.0.1:8788/health",
                &config
            )
            .is_err()
        );
        assert!(
            install_update(
                &version,
                archive.to_str().unwrap(),
                checksums.to_str().unwrap(),
                sig.to_str().unwrap(),
                "http://example.com/health",
                &config
            )
            .is_err()
        );
        let bad_sig = dir.path().join("bad.sig");
        fs::write(&bad_sig, format!("{}\n", "00".repeat(64))).unwrap();
        assert!(
            install_update(
                &version,
                archive.to_str().unwrap(),
                checksums.to_str().unwrap(),
                bad_sig.to_str().unwrap(),
                "http://127.0.0.1:8788/health",
                &config
            )
            .is_err()
        );
    }

    #[test]
    fn rejects_symlinks_in_archive() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let install_root = root.join("opt");
        fs::create_dir_all(install_root.join("bin")).unwrap();
        let signing = SigningKey::from_bytes(&[7u8; 32]);
        let public = hex::encode(signing.verifying_key().to_bytes());
        let (archive, data) = build_archive(root, "0.2.0", true);
        let checksums = root.join("SHA256SUMS");
        fs::write(
            &checksums,
            format!(
                "{}  {SERVER_ARCHIVE_ASSET}\n",
                hex::encode(Sha256::digest(&data))
            ),
        )
        .unwrap();
        let sig = root.join("SHA256SUMS.sig");
        fs::write(
            &sig,
            format!(
                "{}\n",
                hex::encode(signing.sign(&fs::read(&checksums).unwrap()).to_bytes())
            ),
        )
        .unwrap();
        let config = UpdateInstallConfig {
            install_root,
            helper_bin: root.join("helper-test"),
            systemd_run_path: write_exec(root, "systemd-run", "#!/bin/sh\nexit 0\n"),
            systemctl_path: write_exec(root, "systemctl", "#!/bin/sh\nexit 0\n"),
            public_key: public,
            allow_uid: nix::unistd::Uid::effective().as_raw(),
            watcher_delay_ms: 10,
        };
        let err = install_update(
            "0.2.0",
            archive.to_str().unwrap(),
            checksums.to_str().unwrap(),
            sig.to_str().unwrap(),
            "http://127.0.0.1:8788/health",
            &config,
        )
        .unwrap_err();
        assert!(err.contains("недопустимый тип"), "{err}");
    }

    #[test]
    fn watcher_rolls_back_when_health_fails() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("opt");
        fs::create_dir_all(root.join("bin")).unwrap();
        fs::create_dir_all(root.join(".update-backup/web")).unwrap();
        fs::write(root.join("bin/trihelm-agent"), "new-agent").unwrap();
        fs::write(root.join(".update-backup/trihelm-agent"), "old-agent").unwrap();
        fs::write(root.join(".update-backup/web/index.html"), "old-index").unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let mut stream = stream;
                let _ = stream.write_all(b"HTTP/1.1 500 X\r\nContent-Length: 0\r\n\r\n");
            }
        });
        let log = dir.path().join("systemctl.log");
        let systemctl = write_exec(
            dir.path(),
            "systemctl",
            &format!(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"{}\"\nexit 0\n",
                log.display()
            ),
        );
        let args = PostUpdateArgs {
            root: root.clone(),
            health_url: format!("http://{addr}/health"),
            systemctl,
            delay_ms: 0,
            timeout: Duration::from_millis(200),
        };
        assert!(post_update_watch(&args).is_err());
        assert_eq!(
            fs::read_to_string(root.join("bin/trihelm-agent")).unwrap(),
            "old-agent"
        );
        assert_eq!(
            fs::read_to_string(root.join("web/index.html")).unwrap(),
            "old-index"
        );
        let calls = fs::read_to_string(log).unwrap();
        assert!(calls.contains("restart trihelm-agent.service"));
        assert!(calls.contains("reset-failed trihelm-agent.service"));
        assert!(calls.contains("reset-failed trihelm-helper.service"));
        assert!(root.join("update-error.log").exists());
    }

    #[test]
    fn watcher_succeeds_and_restarts_helper() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("opt");
        fs::create_dir_all(root.join("bin")).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let mut stream = stream;
                let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK");
            }
        });
        let log = dir.path().join("systemctl.log");
        let systemctl = write_exec(
            dir.path(),
            "systemctl",
            &format!(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"{}\"\nexit 0\n",
                log.display()
            ),
        );
        let args = PostUpdateArgs {
            root,
            health_url: format!("http://{addr}/health"),
            systemctl,
            delay_ms: 0,
            timeout: Duration::from_secs(2),
        };
        post_update_watch(&args).unwrap();
        let calls = fs::read_to_string(log).unwrap();
        assert!(calls.contains("restart trihelm-agent.service"));
        assert!(calls.contains("restart trihelm-helper.service"));
        assert!(calls.contains("is-active --quiet trihelm-helper.service"));
    }
}
