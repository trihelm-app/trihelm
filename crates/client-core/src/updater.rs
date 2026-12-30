//! Client auto-update: Ed25519-signed manifest, SHA-256 package verification,
//! staging and an out-of-process apply helper.

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use ed25519_dalek::{Signer, SigningKey};
use sha2::{Digest, Sha256};
use trihelm_protocol::now_ms;
pub use trihelm_protocol::update::{
    UpdateManifest, canonical_manifest_bytes, valid_version, version_is_newer,
};

use crate::api::ApiClient;
use crate::error::ClientError;

pub fn sign_manifest(m: &mut UpdateManifest, signing_key: &SigningKey) {
    let sig = signing_key.sign(&canonical_manifest_bytes(m));
    m.signature = hex::encode(sig.to_bytes());
}

pub fn verify_manifest(m: &UpdateManifest, public_key_hex: &str) -> Result<(), ClientError> {
    trihelm_protocol::update::verify_manifest_signature(m, public_key_hex)
        .map_err(ClientError::Update)
}

pub fn verify_package(
    bytes: &[u8],
    sha256_hex: &str,
    expected_size: u64,
) -> Result<(), ClientError> {
    if bytes.len() as u64 != expected_size {
        return Err(ClientError::Update(format!(
            "размер пакета {} не совпадает с ожидаемым {expected_size}",
            bytes.len()
        )));
    }
    let actual = hex::encode(Sha256::digest(bytes));
    if !actual.eq_ignore_ascii_case(sha256_hex.trim()) {
        return Err(ClientError::Update("SHA-256 пакета не совпадает".into()));
    }
    Ok(())
}

/// Hard ceiling for update packages pulled from the agent.
pub const MAX_UPDATE_PACKAGE: u64 = 128 * 1024 * 1024;

/// Make a version safe to use in a staging filename.
pub fn safe_version_component(version: &str) -> String {
    let cleaned: String = version
        .trim()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | '+') {
                c
            } else {
                '_'
            }
        })
        .take(64)
        .collect();
    if cleaned.is_empty() || cleaned.chars().all(|c| c == '.') {
        "unknown".into()
    } else {
        cleaned
    }
}

#[derive(Debug, Clone)]
pub struct DownloadedUpdate {
    pub manifest: UpdateManifest,
    pub bytes: Vec<u8>,
}

/// Check the server's signed manifest and download + verify the package when a newer version exists.
pub async fn check_and_download(
    api: &ApiClient,
    public_key_hex: &str,
    current_version: &str,
) -> Result<Option<DownloadedUpdate>, ClientError> {
    let manifest: UpdateManifest = api.get_update_manifest().await?;
    verify_manifest(&manifest, public_key_hex)?;
    if !valid_version(&manifest.version) {
        return Err(ClientError::Update(
            "некорректная версия в манифесте".into(),
        ));
    }
    if !version_is_newer(&manifest.version, current_version) {
        return Ok(None);
    }
    if manifest.size > MAX_UPDATE_PACKAGE {
        return Err(ClientError::Update(
            "пакет обновления слишком большой".into(),
        ));
    }
    let bytes = api.download_update(&manifest.url, manifest.size).await?;
    verify_package(&bytes, &manifest.sha256, manifest.size)?;
    Ok(Some(DownloadedUpdate { manifest, bytes }))
}

/// Write the verified package to a staging file next to the executable.
pub fn stage_update(
    downloaded: &DownloadedUpdate,
    staging_dir: &Path,
) -> Result<PathBuf, ClientError> {
    std::fs::create_dir_all(staging_dir)
        .map_err(|e| ClientError::Update(format!("staging: {e}")))?;
    let name = format!(
        "panel-update-{}-{}.bin",
        safe_version_component(&downloaded.manifest.version),
        now_ms()
    );
    let path = staging_dir.join(name);
    std::fs::write(&path, &downloaded.bytes)
        .map_err(|e| ClientError::Update(format!("запись пакета: {e}")))?;
    Ok(path)
}

/// Spawn the apply helper from the currently running executable: it waits for this
/// process to exit, replaces `target_exe`, and starts the new version.
pub fn spawn_apply_helper(new_exe: &Path, target_exe: &Path) -> Result<(), ClientError> {
    let current = std::env::current_exe().map_err(|e| ClientError::Update(e.to_string()))?;
    // Run the helper from a separate copy: on Windows the running executable cannot be
    // renamed, so the helper must not be the same file as `target_exe`. Create the copy
    // exclusively with a random suffix to avoid symlink/pre-creation races.
    let mut nonce = [0u8; 8];
    getrandom::fill(&mut nonce).map_err(|e| ClientError::Update(format!("rng: {e}")))?;
    let helper = std::env::temp_dir().join(format!(
        "panel-update-helper-{}-{}.exe",
        std::process::id(),
        hex::encode(nonce)
    ));
    let mut src = std::fs::File::open(&current)
        .map_err(|e| ClientError::Update(format!("копирование помощника: {e}")))?;
    let mut dst = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&helper)
        .map_err(|e| ClientError::Update(format!("копирование помощника: {e}")))?;
    std::io::copy(&mut src, &mut dst)
        .map_err(|e| ClientError::Update(format!("копирование помощника: {e}")))?;
    drop(dst);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&helper, std::fs::Permissions::from_mode(0o755));
    }
    std::process::Command::new(&helper)
        .arg("--apply-update")
        .arg(new_exe)
        .arg(target_exe)
        .arg(std::process::id().to_string())
        .spawn()
        .map_err(|e| ClientError::Update(format!("запуск помощника обновления: {e}")))?;
    Ok(())
}

/// Wait until `pid` is gone (up to `timeout`), then atomically replace `target` with `new_exe`.
pub fn apply_update_blocking(
    new_exe: &Path,
    target_exe: &Path,
    pid: u32,
    timeout: Duration,
) -> Result<(), ClientError> {
    let start = Instant::now();
    while start.elapsed() < timeout && process_alive(pid) {
        std::thread::sleep(Duration::from_millis(150));
    }
    // Never replace the binary while the old process still has it open/running.
    if process_alive(pid) {
        return Err(ClientError::Update(format!(
            "процесс {pid} всё ещё работает; обновление отменено"
        )));
    }
    if let Some(parent) = target_exe.parent() {
        std::fs::create_dir_all(parent).map_err(|e| ClientError::Update(e.to_string()))?;
    }
    // Replace transactionally: copy to a temp next to target, move the old file aside,
    // rename the new file into place, and restore the old one if any step fails.
    let tmp = target_exe.with_extension("new");
    let _ = std::fs::remove_file(&tmp);
    std::fs::copy(new_exe, &tmp)
        .map_err(|e| ClientError::Update(format!("копирование обновления: {e}")))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(target_exe)
            .map(|m| m.permissions().mode())
            .unwrap_or(0o755);
        let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(mode | 0o111));
    }
    let old = target_exe.with_extension("old");
    let _ = std::fs::remove_file(&old);
    let moved_old = if target_exe.exists() {
        std::fs::rename(target_exe, &old)
            .map_err(|e| ClientError::Update(format!("замена старого файла: {e}")))?;
        true
    } else {
        false
    };
    if let Err(e) = std::fs::rename(&tmp, target_exe) {
        if moved_old {
            let _ = std::fs::rename(&old, target_exe);
        }
        let _ = std::fs::remove_file(&tmp);
        return Err(ClientError::Update(format!("установка нового файла: {e}")));
    }
    // Keep `target.old` until the helper confirms the new binary actually starts.
    Ok(())
}

fn process_alive(pid: u32) -> bool {
    #[cfg(unix)]
    {
        // kill(pid, 0) checks existence without sending a signal. pid 0 and negative
        // values are process-group/special targets, and values above i32::MAX wrap negative.
        if pid == 0 || pid > i32::MAX as u32 {
            return false;
        }
        unsafe { libc_kill(pid as i32, 0) == 0 }
    }
    #[cfg(windows)]
    {
        // OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION) + GetExitCodeProcess.
        // A failed open means the process is already gone.
        use std::ffi::c_void;
        unsafe extern "system" {
            fn OpenProcess(access: u32, inherit: i32, pid: u32) -> *mut c_void;
            fn GetExitCodeProcess(handle: *mut c_void, code: *mut u32) -> i32;
            fn CloseHandle(handle: *mut c_void) -> i32;
        }
        const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
        const STILL_ACTIVE: u32 = 259;
        unsafe {
            let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if handle.is_null() {
                return false;
            }
            let mut code: u32 = 0;
            let ok = GetExitCodeProcess(handle, &mut code) != 0;
            CloseHandle(handle);
            ok && code == STILL_ACTIVE
        }
    }
}

#[cfg(unix)]
unsafe fn libc_kill(pid: i32, sig: i32) -> i32 {
    unsafe extern "C" {
        fn kill(pid: i32, sig: i32) -> i32;
    }
    unsafe { kill(pid, sig) }
}

/// Entry point for the helper mode. Returns `Some(exit_code)` when the process was started as
/// `panel --apply-update <new> <target> <pid>`; otherwise returns `None`.
pub fn maybe_run_apply_helper(args: &[String]) -> Option<i32> {
    if args.get(1).map(|s| s.as_str()) != Some("--apply-update") {
        return None;
    }
    let new_exe = PathBuf::from(args.get(2)?);
    let target_exe = PathBuf::from(args.get(3)?);
    let pid: u32 = args.get(4)?.parse().ok()?;
    let old_exe = target_exe.with_extension("old");
    match apply_update_blocking(&new_exe, &target_exe, pid, Duration::from_secs(15)) {
        Ok(()) => match std::process::Command::new(&target_exe).spawn() {
            Ok(mut child) => {
                // Give the new build time to create its window / fail fast.
                std::thread::sleep(Duration::from_millis(1400));
                match child.try_wait() {
                    Ok(None) => {
                        let _ = std::fs::remove_file(&old_exe);
                        Some(0)
                    }
                    Ok(Some(status)) => {
                        let msg =
                            format!("новая версия завершилась сразу после запуска (код {status})");
                        let restored = rollback_old(&target_exe, &old_exe);
                        if restored {
                            let _ = std::process::Command::new(&target_exe).spawn();
                        }
                        log_update_error(
                            &target_exe,
                            &format!(
                                "{msg}; {}",
                                if restored {
                                    "восстановлена предыдущая версия"
                                } else {
                                    "откат не удался"
                                }
                            ),
                        );
                        Some(1)
                    }
                    Err(e) => {
                        log_update_error(&target_exe, &format!("не удалось проверить запуск: {e}"));
                        let _ = std::fs::remove_file(&old_exe);
                        Some(0)
                    }
                }
            }
            Err(e) => {
                let restored = rollback_old(&target_exe, &old_exe);
                if restored {
                    let _ = std::process::Command::new(&target_exe).spawn();
                }
                log_update_error(
                    &target_exe,
                    &format!(
                        "не удалось запустить новую версию: {e}; {}",
                        if restored {
                            "восстановлена предыдущая версия"
                        } else {
                            "откат не удался"
                        }
                    ),
                );
                Some(1)
            }
        },
        Err(e) => {
            log_update_error(
                &target_exe,
                &format!("не удалось применить обновление: {e}"),
            );
            // Best effort: reopen the current/restored binary so the app is not left closed.
            let _ = std::process::Command::new(&target_exe).spawn();
            Some(1)
        }
    }
}

fn log_update_error(target_exe: &Path, message: &str) {
    eprintln!("Обновление: {message}");
    let mut name = target_exe.as_os_str().to_os_string();
    name.push(".update-error.log");
    let log_path = PathBuf::from(name);
    if let Ok(mut file) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(log_path)
    {
        let _ = writeln!(file, "{} {message}", now_ms());
    }
}

fn rollback_old(target_exe: &Path, old_exe: &Path) -> bool {
    if !old_exe.exists() {
        return false;
    }
    let failed = target_exe.with_extension("failed");
    let _ = std::fs::remove_file(&failed);
    if target_exe.exists() && std::fs::rename(target_exe, &failed).is_err() {
        return false;
    }
    if std::fs::rename(old_exe, target_exe).is_ok() {
        let _ = std::fs::remove_file(&failed);
        true
    } else {
        if failed.exists() {
            let _ = std::fs::rename(&failed, target_exe);
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn manifest() -> UpdateManifest {
        UpdateManifest {
            version: "0.2.0".into(),
            url: "/updates/trihelm-0.2.0.zip".into(),
            sha256: hex::encode(Sha256::digest(b"package-bytes")),
            size: b"package-bytes".len() as u64,
            notes: "Тестовое обновление".into(),
            signature: String::new(),
        }
    }

    #[test]
    fn signed_manifest_verifies_and_tamper_fails() {
        let signing = SigningKey::from_bytes(&[7u8; 32]);
        let verifying = signing.verifying_key();
        let pk = hex::encode(verifying.to_bytes());
        let mut m = manifest();
        sign_manifest(&mut m, &signing);
        assert!(verify_manifest(&m, &pk).is_ok());
        let mut bad = m.clone();
        bad.version = "9.9.9".into();
        assert!(verify_manifest(&bad, &pk).is_err());
        let mut bad_sig = m.clone();
        bad_sig.signature = "00".repeat(64);
        assert!(verify_manifest(&bad_sig, &pk).is_err());
        let other_pk = hex::encode(
            SigningKey::from_bytes(&[8u8; 32])
                .verifying_key()
                .to_bytes(),
        );
        assert!(verify_manifest(&m, &other_pk).is_err());
        assert!(verify_manifest(&m, "zz").is_err());
    }

    #[test]
    fn package_size_and_hash_are_checked() {
        let data = b"package-bytes";
        let sha = hex::encode(Sha256::digest(data));
        assert!(verify_package(data, &sha, data.len() as u64).is_ok());
        assert!(verify_package(data, &sha, data.len() as u64 + 1).is_err());
        assert!(verify_package(data, &"0".repeat(64), data.len() as u64).is_err());
    }

    #[test]
    fn version_comparison() {
        assert!(version_is_newer("0.2.0", "0.1.0"));
        assert!(version_is_newer("1.0.0", "0.9.9"));
        assert!(version_is_newer("0.1.10", "0.1.9"));
        assert!(!version_is_newer("0.1.0", "0.1.0"));
        assert!(!version_is_newer("0.1.0", "0.2.0"));
        assert!(!version_is_newer("garbage", "0.1.0"));
        // SemVer prerelease/build precedence and strict validation.
        assert!(!version_is_newer("0.2.0-rc.1", "0.2.0"));
        assert!(version_is_newer("0.2.0", "0.2.0-rc.1"));
        assert!(version_is_newer("0.2.0-rc.2", "0.2.0-rc.1"));
        assert!(version_is_newer("0.2.0-beta.1", "0.2.0-alpha.9"));
        assert!(!version_is_newer("0.2.0+build9", "0.2.0"));
        assert!(!version_is_newer("0.2.0+other", "0.2.0"));
        assert!(version_is_newer("0.2.1", "0.2.0+build9"));
        assert!(!version_is_newer(
            "999999999999999999999999999.0.0",
            "0.1.0"
        ));
        assert!(!version_is_newer("01.2.3", "0.1.0"));
        assert!(!version_is_newer("1.2.3.4", "0.1.0"));
        assert_eq!(safe_version_component("../../evil"), ".._.._evil");
        assert_eq!(safe_version_component(""), "unknown");
    }

    #[test]
    fn stages_and_applies_update_to_target_file() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("bin/trihelm.exe");
        std::fs::create_dir_all(target.parent().unwrap()).unwrap();
        std::fs::write(&target, b"old-binary").unwrap();
        let new_exe = dir.path().join("new.bin");
        std::fs::write(&new_exe, b"new-binary").unwrap();
        // Use an exited PID (our own PID is alive; use a very high unlikely PID and zero timeout).
        apply_update_blocking(&new_exe, &target, u32::MAX, Duration::from_millis(10)).unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), b"new-binary");
        assert!(!target.with_extension("new").exists());

        let m = manifest();
        let staged = stage_update(
            &DownloadedUpdate {
                manifest: m,
                bytes: b"package-bytes".to_vec(),
            },
            &dir.path().join("stage"),
        )
        .unwrap();
        assert_eq!(std::fs::read(&staged).unwrap(), b"package-bytes");
    }

    #[test]
    fn apply_update_aborts_while_target_process_is_alive() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("trihelm.exe");
        std::fs::write(&target, b"old-binary").unwrap();
        let new_exe = dir.path().join("new.bin");
        std::fs::write(&new_exe, b"new-binary").unwrap();
        let err = apply_update_blocking(
            &new_exe,
            &target,
            std::process::id(),
            Duration::from_millis(200),
        )
        .unwrap_err();
        assert!(matches!(err, ClientError::Update(_)));
        assert_eq!(std::fs::read(&target).unwrap(), b"old-binary");
        assert!(!target.with_extension("new").exists());
    }

    #[test]
    fn helper_ignores_normal_args() {
        assert_eq!(maybe_run_apply_helper(&["panel".into()]), None);
    }
}
