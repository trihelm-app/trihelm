//! GitHub Releases backed self-update: signed manifest + checksum verification,
//! client package staging for `/updates/`, and privileged server installation via helper.

use std::collections::HashMap;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::time::Duration;

use futures_util::StreamExt;
use sha2::{Digest, Sha256};
use trihelm_protocol::update::{
    UPDATE_PUBLIC_KEY, UpdateApplyResponse, UpdateManifest, UpdateStatusResponse,
    valid_github_repo, valid_update_asset, valid_version, verify_ed25519_hex,
    verify_manifest_signature, version_is_newer,
};
use trihelm_protocol::{HelperRequest, now_ms};

use crate::config::AppConfig;

const DEFAULT_GITHUB_BASE: &str = "https://github.com";
const DEFAULT_REPO: &str = "trihelm-app/trihelm";
const SERVER_ARCHIVE_ASSET: &str = "trihelm-server-linux-x64.tar.gz";
const MAX_MANIFEST_BYTES: u64 = 512 * 1024;
const MAX_CLIENT_PACKAGE: u64 = 128 * 1024 * 1024;
const MAX_SERVER_PACKAGE: u64 = 128 * 1024 * 1024;
const MAX_CHECKSUM_BYTES: u64 = 1024 * 1024;

#[derive(Debug)]
pub enum UpdateError {
    Invalid(String),
    State(String),
    Helper(String),
    Internal(String),
}

impl fmt::Display for UpdateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            UpdateError::Invalid(m)
            | UpdateError::State(m)
            | UpdateError::Helper(m)
            | UpdateError::Internal(m) => f.write_str(m),
        }
    }
}

struct State {
    latest: Option<UpdateManifest>,
    checked_at_ms: Option<u64>,
    last_error: Option<String>,
    busy: bool,
}

pub struct UpdateManager {
    updates_dir: Option<PathBuf>,
    repo: String,
    helper_socket: PathBuf,
    health_url: String,
    github_base: String,
    public_key: String,
    client: reqwest::Client,
    state: tokio::sync::Mutex<State>,
}

fn default_repo(config: &AppConfig) -> String {
    config
        .updates
        .github_repo
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_REPO)
        .to_string()
}

fn health_url(health_bind: &str) -> String {
    let parsed = health_bind.parse::<SocketAddr>().ok();
    match parsed {
        Some(addr) if addr.ip().is_loopback() => format!("http://{addr}/health"),
        Some(addr) => {
            let ip: IpAddr = if addr.is_ipv4() {
                Ipv4Addr::LOCALHOST.into()
            } else {
                Ipv6Addr::LOCALHOST.into()
            };
            format!("http://{}/health", SocketAddr::new(ip, addr.port()))
        }
        None => "http://127.0.0.1:8788/health".to_string(),
    }
}

fn github_client() -> Result<reqwest::Client, String> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let policy = reqwest::redirect::Policy::custom(|attempt| {
        if attempt.previous().len() >= 5 {
            return attempt.stop();
        }
        let allowed = attempt.url().host_str().is_some_and(|host| {
            matches!(
                host,
                "github.com"
                    | "objects.githubusercontent.com"
                    | "release-assets.githubusercontent.com"
            )
        });
        if allowed {
            attempt.follow()
        } else {
            attempt.stop()
        }
    });
    reqwest::Client::builder()
        .redirect(policy)
        .timeout(Duration::from_secs(120))
        .connect_timeout(Duration::from_secs(10))
        .user_agent(format!("trihelm-agent/{}", trihelm_protocol::VERSION))
        .build()
        .map_err(|e| format!("HTTP-клиент обновлений: {e}"))
}

impl UpdateManager {
    pub fn new(config: &AppConfig) -> std::sync::Arc<Self> {
        Self::new_with(
            config,
            DEFAULT_GITHUB_BASE.to_string(),
            UPDATE_PUBLIC_KEY.to_string(),
        )
    }

    fn new_with(
        config: &AppConfig,
        github_base: String,
        public_key: String,
    ) -> std::sync::Arc<Self> {
        let client = github_client().unwrap_or_else(|_| reqwest::Client::new());
        std::sync::Arc::new(Self {
            updates_dir: config.updates.dir.clone(),
            repo: default_repo(config),
            helper_socket: config.helper_socket.clone(),
            health_url: health_url(&config.health_bind),
            github_base: github_base.trim_end_matches('/').to_string(),
            public_key,
            client,
            state: tokio::sync::Mutex::new(State {
                latest: None,
                checked_at_ms: None,
                last_error: None,
                busy: false,
            }),
        })
    }

    fn status_from(&self, state: &State) -> UpdateStatusResponse {
        let latest = state.latest.as_ref().map(|m| m.version.clone());
        let server_update_available = latest
            .as_deref()
            .is_some_and(|v| version_is_newer(v, trihelm_protocol::VERSION));
        UpdateStatusResponse {
            current_version: trihelm_protocol::VERSION.to_string(),
            repo: self.repo.clone(),
            feed_enabled: self.updates_dir.is_some(),
            latest_version: latest,
            server_update_available,
            client_package_ready: state
                .latest
                .as_ref()
                .is_some_and(|m| self.client_package_path(m).is_ok_and(|p| p.is_file())),
            notes: state
                .latest
                .as_ref()
                .map(|m| m.notes.clone())
                .unwrap_or_default(),
            checked_at_ms: state.checked_at_ms,
            last_error: state.last_error.clone(),
            busy: state.busy,
        }
    }

    pub async fn status(&self) -> UpdateStatusResponse {
        let state = self.state.lock().await;
        self.status_from(&state)
    }

    fn updates_dir(&self) -> Result<&Path, UpdateError> {
        self.updates_dir.as_deref().ok_or_else(|| {
            UpdateError::State("каталог обновлений не настроен (updates.dir)".into())
        })
    }

    fn validate_repo(&self) -> Result<&str, UpdateError> {
        let repo = self.repo.trim();
        if !valid_github_repo(repo) {
            return Err(UpdateError::Invalid(format!(
                "некорректный github_repo: {repo} (ожидается owner/repo)"
            )));
        }
        Ok(repo)
    }

    fn release_asset_url(
        &self,
        repo: &str,
        version: &str,
        asset: &str,
    ) -> Result<String, UpdateError> {
        if !valid_version(version) || !valid_update_asset(asset) {
            return Err(UpdateError::Invalid(
                "некорректное имя версии или файла".into(),
            ));
        }
        Ok(format!(
            "{}/{repo}/releases/download/v{version}/{asset}",
            self.github_base
        ))
    }

    fn manifest_asset_name(manifest: &UpdateManifest) -> Result<String, UpdateError> {
        if !valid_version(&manifest.version) {
            return Err(UpdateError::Invalid(
                "некорректная версия в подписанном манифесте".into(),
            ));
        }
        let name = manifest.url.strip_prefix("/updates/").ok_or_else(|| {
            UpdateError::Invalid("URL манифеста должен быть /updates/<файл>".into())
        })?;
        if !valid_update_asset(name) {
            return Err(UpdateError::Invalid(
                "некорректное имя пакета в манифесте".into(),
            ));
        }
        Ok(name.to_string())
    }

    fn client_package_path(&self, manifest: &UpdateManifest) -> Result<PathBuf, UpdateError> {
        let name = Self::manifest_asset_name(manifest)?;
        Ok(self.updates_dir()?.join(name))
    }

    async fn download(
        &self,
        url: &str,
        max_bytes: u64,
        label: &str,
    ) -> Result<Vec<u8>, UpdateError> {
        let resp = self
            .client
            .get(url)
            .send()
            .await
            .map_err(|e| UpdateError::Internal(format!("{label}: {e}")))?;
        let status = resp.status();
        if !status.is_success() {
            return Err(UpdateError::State(format!(
                "{label}: GitHub вернул HTTP {status}"
            )));
        }
        if let Some(len) = resp.content_length()
            && len > max_bytes
        {
            return Err(UpdateError::State(format!(
                "{label}: файл больше лимита {} МиБ",
                max_bytes / (1024 * 1024)
            )));
        }
        let mut out = Vec::with_capacity((max_bytes.min(8 * 1024 * 1024)) as usize);
        let mut stream = resp.bytes_stream();
        while let Some(chunk) = stream.next().await {
            let chunk = chunk.map_err(|e| UpdateError::Internal(format!("{label}: {e}")))?;
            if out.len() as u64 + chunk.len() as u64 > max_bytes {
                return Err(UpdateError::State(format!(
                    "{label}: файл больше лимита {} МиБ",
                    max_bytes / (1024 * 1024)
                )));
            }
            out.extend_from_slice(&chunk);
        }
        Ok(out)
    }

    fn sha256_file(path: &Path) -> Option<(u64, String)> {
        let meta = std::fs::symlink_metadata(path).ok()?;
        if !meta.file_type().is_file() {
            return None;
        }
        let mut file = std::fs::File::open(path).ok()?;
        let mut hasher = Sha256::new();
        let mut buf = [0u8; 64 * 1024];
        loop {
            let n = std::io::Read::read(&mut file, &mut buf).ok()?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
        }
        Some((meta.len(), hex::encode(hasher.finalize())))
    }

    fn write_public_file(path: &Path, bytes: &[u8]) -> Result<(), UpdateError> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| UpdateError::Internal(format!("каталог обновлений: {e}")))?;
        }
        let tmp = path.with_extension(format!("tmp-{}", std::process::id()));
        std::fs::write(&tmp, bytes)
            .map_err(|e| UpdateError::Internal(format!("запись пакета: {e}")))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o644));
        }
        std::fs::rename(&tmp, path).map_err(|e| {
            let _ = std::fs::remove_file(&tmp);
            UpdateError::Internal(format!("сохранение пакета: {e}"))
        })
    }

    fn write_private_file(path: &Path, bytes: &[u8], mode: u32) -> Result<(), UpdateError> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| UpdateError::Internal(format!("каталог обновлений: {e}")))?;
        }
        crate::crypto::write_private_file(path, bytes)
            .map_err(|e| UpdateError::Internal(format!("запись файла обновления: {e}")))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode));
        }
        Ok(())
    }

    async fn check_inner(&self) -> Result<(UpdateManifest, Vec<u8>, PathBuf), UpdateError> {
        let repo = self.validate_repo()?.to_string();
        let dir = self.updates_dir()?.to_path_buf();
        std::fs::create_dir_all(&dir)
            .map_err(|e| UpdateError::Internal(format!("каталог обновлений: {e}")))?;
        let manifest_url = format!(
            "{}/{repo}/releases/latest/download/latest.json",
            self.github_base
        );
        let manifest_bytes = self
            .download(&manifest_url, MAX_MANIFEST_BYTES, "манифест обновления")
            .await?;
        let manifest: UpdateManifest = serde_json::from_slice(&manifest_bytes)
            .map_err(|e| UpdateError::Invalid(format!("некорректный манифест обновления: {e}")))?;
        verify_manifest_signature(&manifest, &self.public_key)
            .map_err(|e| UpdateError::Invalid(format!("подпись манифеста: {e}")))?;
        let asset_name = Self::manifest_asset_name(&manifest)?;
        if manifest.size > MAX_CLIENT_PACKAGE {
            return Err(UpdateError::Invalid(
                "пакет обновления клиента слишком большой".into(),
            ));
        }
        let package_path = dir.join(&asset_name);
        let existing_ok = Self::sha256_file(&package_path).is_some_and(|(size, sha)| {
            size == manifest.size && sha.eq_ignore_ascii_case(manifest.sha256.trim())
        });
        if !existing_ok {
            let asset_url = self.release_asset_url(&repo, &manifest.version, &asset_name)?;
            let bytes = self
                .download(&asset_url, MAX_CLIENT_PACKAGE, "пакет обновления клиента")
                .await?;
            if bytes.len() as u64 != manifest.size {
                return Err(UpdateError::Invalid(
                    "размер пакета не совпадает с манифестом".into(),
                ));
            }
            let actual = hex::encode(Sha256::digest(&bytes));
            if !actual.eq_ignore_ascii_case(manifest.sha256.trim()) {
                return Err(UpdateError::Invalid(
                    "SHA-256 пакета не совпадает с манифестом".into(),
                ));
            }
            Self::write_public_file(&package_path, &bytes)?;
        }
        Self::write_public_file(&dir.join("latest.json"), &manifest_bytes)?;
        Ok((manifest, manifest_bytes, package_path))
    }

    /// Fetch the latest signed GitHub release manifest and cache the verified client package.
    pub async fn check(&self) -> Result<UpdateStatusResponse, UpdateError> {
        {
            let mut st = self.state.lock().await;
            if st.busy {
                return Err(UpdateError::State(
                    "обновление или проверка уже выполняется".into(),
                ));
            }
            st.busy = true;
        }
        match self.check_inner().await {
            Ok((manifest, _bytes, _path)) => {
                let mut st = self.state.lock().await;
                st.latest = Some(manifest);
                st.checked_at_ms = Some(now_ms());
                st.last_error = None;
                st.busy = false;
                Ok(self.status_from(&st))
            }
            Err(e) => {
                let mut st = self.state.lock().await;
                st.last_error = Some(e.to_string());
                st.checked_at_ms = Some(now_ms());
                st.busy = false;
                Err(e)
            }
        }
    }

    fn parse_checksums(bytes: &[u8]) -> Result<HashMap<String, String>, UpdateError> {
        let text = std::str::from_utf8(bytes)
            .map_err(|_| UpdateError::Invalid("SHA256SUMS не UTF-8".into()))?;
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
                return Err(UpdateError::Invalid(format!(
                    "некорректный SHA-256 в SHA256SUMS (строка {})",
                    idx + 1
                )));
            }
            if !valid_update_asset(name) {
                return Err(UpdateError::Invalid(format!(
                    "некорректное имя файла в SHA256SUMS: {name}"
                )));
            }
            if out
                .insert(name.to_string(), hash.to_ascii_lowercase())
                .is_some()
            {
                return Err(UpdateError::Invalid(format!(
                    "дублирующаяся запись SHA256SUMS: {name}"
                )));
            }
        }
        Ok(out)
    }

    /// Download and verify the signed server package, then ask the helper to install it.
    pub async fn apply(&self) -> Result<UpdateApplyResponse, UpdateError> {
        let dir = self.updates_dir()?.to_path_buf();
        // Make sure we have a verified manifest before acquiring the busy flag.
        let need_check = self.state.lock().await.latest.is_none();
        if need_check {
            self.check().await?;
        }
        let manifest = {
            let mut st = self.state.lock().await;
            if st.busy {
                return Err(UpdateError::State("обновление уже выполняется".into()));
            }
            let Some(manifest) = st.latest.clone() else {
                return Err(UpdateError::State(
                    "манифест обновления ещё не проверен".into(),
                ));
            };
            if !version_is_newer(&manifest.version, trihelm_protocol::VERSION) {
                let status = self.status_from(&st);
                return Ok(UpdateApplyResponse {
                    status,
                    restarting: false,
                    message: "Установлена последняя версия".into(),
                });
            }
            st.busy = true;
            manifest
        };
        let result = self.apply_inner(&dir, &manifest).await;
        match result {
            Ok(status) => Ok(UpdateApplyResponse {
                status,
                restarting: true,
                message: format!("Сервер обновляется до версии {}…", manifest.version),
            }),
            Err(e) => {
                let mut st = self.state.lock().await;
                st.busy = false;
                st.last_error = Some(e.to_string());
                Err(e)
            }
        }
    }

    async fn apply_inner(
        &self,
        dir: &Path,
        manifest: &UpdateManifest,
    ) -> Result<UpdateStatusResponse, UpdateError> {
        let repo = self.validate_repo()?.to_string();
        let version = manifest.version.clone();
        let checksums_url = self.release_asset_url(&repo, &version, "SHA256SUMS")?;
        let sig_url = self.release_asset_url(&repo, &version, "SHA256SUMS.sig")?;
        let archive_url = self.release_asset_url(&repo, &version, SERVER_ARCHIVE_ASSET)?;
        let checksums = self
            .download(&checksums_url, MAX_CHECKSUM_BYTES, "SHA256SUMS")
            .await?;
        let signature = self.download(&sig_url, 4096, "SHA256SUMS.sig").await?;
        let signature_text = std::str::from_utf8(&signature)
            .map_err(|_| UpdateError::Invalid("SHA256SUMS.sig не UTF-8".into()))?;
        verify_ed25519_hex(&checksums, signature_text, &self.public_key)
            .map_err(|e| UpdateError::Invalid(format!("подпись SHA256SUMS: {e}")))?;
        let sums = Self::parse_checksums(&checksums)?;
        let expected = sums.get(SERVER_ARCHIVE_ASSET).ok_or_else(|| {
            UpdateError::Invalid(format!("в SHA256SUMS нет {SERVER_ARCHIVE_ASSET}"))
        })?;
        let archive = self
            .download(
                &archive_url,
                MAX_SERVER_PACKAGE,
                "серверный пакет обновления",
            )
            .await?;
        let actual = hex::encode(Sha256::digest(&archive));
        if !actual.eq_ignore_ascii_case(expected) {
            return Err(UpdateError::Invalid(
                "SHA-256 серверного пакета не совпадает с SHA256SUMS".into(),
            ));
        }
        let staged = dir.join("staged").join(&version);
        std::fs::create_dir_all(&staged)
            .map_err(|e| UpdateError::Internal(format!("каталог staging: {e}")))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&staged, std::fs::Permissions::from_mode(0o700));
        }
        let archive_path = staged.join(SERVER_ARCHIVE_ASSET);
        let checksums_path = staged.join("SHA256SUMS");
        let sig_path = staged.join("SHA256SUMS.sig");
        Self::write_private_file(&archive_path, &archive, 0o600)?;
        Self::write_private_file(&checksums_path, &checksums, 0o600)?;
        Self::write_private_file(&sig_path, &signature, 0o600)?;
        let helper = trihelm_helper::HelperClient::new(self.helper_socket.clone())
            .with_timeout(Duration::from_secs(120));
        helper
            .call(HelperRequest::TrihelmInstall {
                version: version.clone(),
                archive_path: archive_path.to_string_lossy().into_owned(),
                checksums_path: checksums_path.to_string_lossy().into_owned(),
                signature_path: sig_path.to_string_lossy().into_owned(),
                health_url: self.health_url.clone(),
            })
            .await
            .map_err(|e| {
                UpdateError::Helper(format!("trihelm-helper не установил обновление: {}", e))
            })?;
        let st = self.state.lock().await;
        Ok(self.status_from(&st))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    use axum::Router;
    use axum::extract::{Path as AxumPath, State as AxumState};
    use axum::http::{StatusCode, header};
    use axum::response::IntoResponse;
    use axum::routing::get;
    use ed25519_dalek::{Signer, SigningKey};
    use serde_json::json;
    use trihelm_protocol::update::canonical_manifest_bytes;
    use trihelm_protocol::{HelperEnvelope, HelperResponse};

    #[derive(Clone)]
    struct Mock {
        routes: Arc<HashMap<String, Vec<u8>>>,
    }

    async fn mock_get(
        AxumState(state): AxumState<Mock>,
        AxumPath(path): AxumPath<String>,
    ) -> impl IntoResponse {
        match state.routes.get(&path) {
            Some(data) => (
                StatusCode::OK,
                [(header::CONTENT_TYPE, "application/octet-stream")],
                data.clone(),
            )
                .into_response(),
            None => (StatusCode::NOT_FOUND, "not found").into_response(),
        }
    }

    fn test_archive(version: &str) -> Vec<u8> {
        let mut tar = Vec::new();
        {
            let enc = flate2::write::GzEncoder::new(&mut tar, flate2::Compression::default());
            let mut builder = tar::Builder::new(enc);
            let root = format!("trihelm-server-linux-x64-v{version}");
            for (name, data, mode) in [
                ("trihelm-agent", "new-agent", 0o755),
                ("trihelm-helper", "new-helper", 0o755),
                ("trihelmctl", "new-ctl", 0o755),
                ("web/index.html", "new-index", 0o644),
            ] {
                let mut header = tar::Header::new_gnu();
                header.set_size(data.len() as u64);
                header.set_mode(mode);
                header.set_cksum();
                builder
                    .append_data(&mut header, format!("{root}/{name}"), data.as_bytes())
                    .unwrap();
            }
            builder.into_inner().unwrap().finish().unwrap();
        }
        tar
    }

    fn fixture(
        version: &str,
    ) -> (
        tempfile::TempDir,
        AppConfig,
        SigningKey,
        HashMap<String, Vec<u8>>,
    ) {
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path().join("data");
        std::fs::create_dir_all(&data).unwrap();
        let cfg = AppConfig {
            data_dir: data.clone(),
            health_bind: "127.0.0.1:8788".into(),
            helper_socket: dir.path().join("helper.sock"),
            updates: crate::config::UpdateSettings {
                dir: Some(data.join("updates")),
                github_repo: Some("acme/trihelm".into()),
            },
            ..Default::default()
        };
        let signing = SigningKey::from_bytes(&[9u8; 32]);
        let public = hex::encode(signing.verifying_key().to_bytes());
        let client_exe = b"new-client-exe".to_vec();
        let archive = test_archive(version);
        let mut manifest = UpdateManifest {
            version: version.into(),
            url: format!("/updates/trihelm-{version}.exe"),
            sha256: hex::encode(Sha256::digest(&client_exe)),
            size: client_exe.len() as u64,
            notes: "Test release".into(),
            signature: String::new(),
        };
        manifest.signature = hex::encode(
            signing
                .sign(&canonical_manifest_bytes(&manifest))
                .to_bytes(),
        );
        let checksums = format!(
            "{}  trihelm-server-linux-x64.tar.gz\n{}  trihelm-{version}.exe\n",
            hex::encode(Sha256::digest(&archive)),
            hex::encode(Sha256::digest(&client_exe))
        );
        let sig = hex::encode(signing.sign(checksums.as_bytes()).to_bytes());
        let mut routes = HashMap::new();
        routes.insert(
            "acme/trihelm/releases/latest/download/latest.json".into(),
            serde_json::to_vec(&manifest).unwrap(),
        );
        routes.insert(
            format!("acme/trihelm/releases/download/v{version}/trihelm-{version}.exe"),
            client_exe,
        );
        routes.insert(
            format!("acme/trihelm/releases/download/v{version}/SHA256SUMS"),
            checksums.into_bytes(),
        );
        routes.insert(
            format!("acme/trihelm/releases/download/v{version}/SHA256SUMS.sig"),
            sig.into_bytes(),
        );
        routes.insert(
            format!("acme/trihelm/releases/download/v{version}/trihelm-server-linux-x64.tar.gz"),
            archive,
        );
        let _ = public;
        (dir, cfg, signing, routes)
    }

    async fn start_mock(routes: HashMap<String, Vec<u8>>) -> (String, tokio::task::JoinHandle<()>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = Router::new()
            .route("/{*path}", get(mock_get))
            .with_state(Mock {
                routes: Arc::new(routes),
            });
        let task = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (format!("http://{addr}"), task)
    }

    fn public_hex(signing: &SigningKey) -> String {
        hex::encode(signing.verifying_key().to_bytes())
    }

    #[tokio::test]
    async fn check_downloads_and_verifies_client_package() {
        let (dir, cfg, signing, routes) = fixture("0.2.0");
        let (base, task) = start_mock(routes).await;
        let mgr = UpdateManager::new_with(&cfg, base, public_hex(&signing));
        let status = mgr.check().await.unwrap();
        assert_eq!(status.current_version, trihelm_protocol::VERSION);
        assert_eq!(status.latest_version.as_deref(), Some("0.2.0"));
        assert!(status.server_update_available);
        assert!(status.client_package_ready);
        assert_eq!(status.repo, "acme/trihelm");
        let updates = dir.path().join("data/updates");
        assert_eq!(
            std::fs::read(updates.join("trihelm-0.2.0.exe")).unwrap(),
            b"new-client-exe"
        );
        let manifest = std::fs::read(updates.join("latest.json")).unwrap();
        let parsed: UpdateManifest = serde_json::from_slice(&manifest).unwrap();
        verify_manifest_signature(&parsed, &public_hex(&signing)).unwrap();
        task.abort();
    }

    #[tokio::test]
    async fn rejects_bad_manifest_signature_and_records_error() {
        let (dir, cfg, signing, mut routes) = fixture("0.2.0");
        let key = "acme/trihelm/releases/latest/download/latest.json";
        let mut manifest: serde_json::Value = serde_json::from_slice(&routes[key]).unwrap();
        manifest["notes"] = json!("tampered");
        routes.insert(key.into(), serde_json::to_vec(&manifest).unwrap());
        let (base, task) = start_mock(routes).await;
        let mgr = UpdateManager::new_with(&cfg, base, public_hex(&signing));
        let err = mgr.check().await.unwrap_err();
        assert!(err.to_string().contains("подпись"), "{err}");
        assert!(!dir.path().join("data/updates/latest.json").exists());
        let status = mgr.status().await;
        assert!(status.last_error.is_some());
        assert!(!status.busy);
        task.abort();
    }

    #[tokio::test]
    async fn apply_stages_verified_package_and_calls_helper() {
        let (dir, cfg, signing, routes) = fixture("0.2.0");
        let (base, task) = start_mock(routes).await;
        let mgr = UpdateManager::new_with(&cfg, base, public_hex(&signing));
        let socket = cfg.helper_socket.clone();
        let listener = tokio::net::UnixListener::bind(&socket).unwrap();
        let seen = Arc::new(parking_lot::Mutex::new(Vec::new()));
        let seen_clone = seen.clone();
        let helper_task = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            use tokio::io::{AsyncBufReadExt, AsyncWriteExt};
            let mut reader = tokio::io::BufReader::new(&mut stream);
            let mut line = String::new();
            reader.read_line(&mut line).await.unwrap();
            let env: HelperEnvelope = serde_json::from_str(&line).unwrap();
            if let HelperRequest::TrihelmInstall {
                version,
                archive_path,
                checksums_path,
                signature_path,
                health_url,
            } = env.request
            {
                assert_eq!(version, "0.2.0");
                assert!(Path::new(&archive_path).is_file());
                assert!(Path::new(&checksums_path).is_file());
                assert!(Path::new(&signature_path).is_file());
                assert_eq!(health_url, "http://127.0.0.1:8788/health");
                seen_clone.lock().push(version);
            } else {
                panic!("unexpected helper request");
            }
            let resp = HelperResponse {
                v: trihelm_protocol::HELPER_PROTOCOL_VERSION,
                id: env.id,
                ok: true,
                result: Some(json!({"installed": true, "restarting": true})),
                error: None,
            };
            stream
                .write_all(format!("{}\n", serde_json::to_string(&resp).unwrap()).as_bytes())
                .await
                .unwrap();
        });
        let resp = mgr.apply().await.unwrap();
        assert!(resp.restarting);
        assert!(resp.message.contains("0.2.0"));
        helper_task.await.unwrap();
        assert_eq!(seen.lock().as_slice(), &["0.2.0".to_string()]);
        assert!(
            dir.path()
                .join("data/updates/staged/0.2.0/trihelm-server-linux-x64.tar.gz")
                .is_file()
        );
        task.abort();
    }
}
