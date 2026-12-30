//! Agent configuration loaded from TOML with environment overrides.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct AuthConfig {
    pub access_ttl_s: u64,
    pub refresh_ttl_s: u64,
    pub mfa_ticket_ttl_s: u64,
    pub pairing_ttl_s: u64,
    pub ws_ticket_ttl_s: u64,
    pub step_up_ttl_s: u64,
    pub argon2_m_cost_kib: u32,
    pub argon2_t_cost: u32,
    pub argon2_p_cost: u32,
    pub max_failures_before_lock: u32,
    pub max_verify_attempts: u32,
    pub min_password_len: usize,
    pub auth_rate_per_min: u32,
    pub auth_burst: u32,
}

impl Default for AuthConfig {
    fn default() -> Self {
        Self {
            access_ttl_s: 900,
            refresh_ttl_s: 60 * 24 * 3600,
            mfa_ticket_ttl_s: 300,
            pairing_ttl_s: 300,
            ws_ticket_ttl_s: 30,
            step_up_ttl_s: 300,
            argon2_m_cost_kib: 64 * 1024,
            argon2_t_cost: 3,
            argon2_p_cost: 1,
            max_failures_before_lock: 5,
            max_verify_attempts: 5,
            min_password_len: 12,
            auth_rate_per_min: 120,
            auth_burst: 60,
        }
    }
}

impl AuthConfig {
    /// Fast parameters for tests only.
    pub fn for_tests() -> Self {
        Self {
            argon2_m_cost_kib: 1024,
            argon2_t_cost: 1,
            argon2_p_cost: 1,
            auth_rate_per_min: 100_000,
            auth_burst: 100_000,
            ..Self::default()
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct MonitorSettings {
    pub enabled: bool,
    pub interval_ms: u64,
    pub ring_len: usize,
    pub history_1m_days: u32,
    pub history_1h_days: u32,
    pub proc_limit: u32,
    /// Physical network interface to highlight (empty = auto-detect first non-virtual).
    pub primary_iface: String,
}

impl Default for MonitorSettings {
    fn default() -> Self {
        Self {
            enabled: true,
            interval_ms: 1000,
            ring_len: 900,
            history_1m_days: 7,
            history_1h_days: 90,
            proc_limit: 200,
            primary_iface: String::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct TerminalSettings {
    pub enabled: bool,
    pub shell: Option<String>,
    pub max_sessions: usize,
    pub detach_ttl_s: u64,
    pub ring_bytes: usize,
    pub cwd: String,
    pub scrollback: usize,
}

impl Default for TerminalSettings {
    fn default() -> Self {
        Self {
            enabled: true,
            shell: None,
            max_sessions: 8,
            detach_ttl_s: 60,
            ring_bytes: 256 * 1024,
            cwd: "/home/admin".into(),
            scrollback: 5000,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct ProxySettings {
    /// Initial desired state; persisted enable/disable lives in `<data_dir>/proxy/state.json`.
    pub enabled: bool,
    pub https_bind: String,
    pub http_bind: String,
    pub acme_email: String,
    pub acme_directory_url: String,
}

impl Default for ProxySettings {
    fn default() -> Self {
        Self {
            enabled: false,
            https_bind: "0.0.0.0:443".into(),
            http_bind: "0.0.0.0:80".into(),
            acme_email: String::new(),
            acme_directory_url: "https://acme-v02.api.letsencrypt.org/directory".into(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(default)]
pub struct FilesSettings {
    /// Allowed filesystem roots; empty means the agent user's home directory.
    pub roots: Vec<PathBuf>,
}

/// Parse the colon-separated `TRIHELM_FILES_ROOTS` environment value.
pub fn parse_roots_list(value: &str) -> Vec<PathBuf> {
    value
        .split(':')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .collect()
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct TlsConfig {
    /// When false the agent serves plain HTTP (tests only).
    pub enabled: bool,
    pub cert_path: Option<PathBuf>,
    pub key_path: Option<PathBuf>,
    /// Extra SAN DNS names / IPs added to the generated self-signed certificate.
    pub san_ips: Vec<String>,
    pub san_dns: Vec<String>,
}

impl Default for TlsConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            cert_path: None,
            key_path: None,
            san_ips: vec![],
            san_dns: vec![],
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
#[derive(Default)]
pub struct UpdateSettings {
    /// Directory served at `/updates/` (signed manifest + packages). None disables the feed.
    pub dir: Option<PathBuf>,
    /// GitHub repository (`owner/repo`) whose latest release is the update source.
    /// Defaults to the upstream Trihelm repository when omitted.
    pub github_repo: Option<String>,
}

/// Optional overrides for advertised capabilities (used by constrained deployments
/// such as a Docker container without host systemd/nft access). `None` means the
/// agent default for that capability.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct CapabilitySettings {
    pub monitor: Option<bool>,
    pub terminal: Option<bool>,
    pub docker: Option<bool>,
    pub network: Option<bool>,
    pub files: Option<bool>,
    pub services: Option<bool>,
    pub resources: Option<bool>,
    pub firewall: Option<bool>,
}

/// Split a comma-separated list for environment overrides.
pub fn parse_comma_list(value: &str) -> Vec<String> {
    value
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

/// One alert delivery webhook (`[[notify.webhooks]]` in TOML).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct WebhookConfig {
    pub url: String,
    /// Optional HMAC-SHA256 signing secret; sent as `X-Trihelm-Signature`.
    pub secret: String,
}

/// SMTP email delivery for alert transitions (`[notify.email]`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct EmailConfig {
    /// SMTP server host; empty disables email delivery.
    pub smtp_host: String,
    pub smtp_port: u16,
    /// `starttls` (default), `tls` (implicit TLS, e.g. port 465) or `none` (loopback only).
    pub security: String,
    pub username: String,
    pub password: String,
    pub from: String,
    pub to: Vec<String>,
    pub subject_prefix: String,
    pub timeout_s: Option<u64>,
}

impl Default for EmailConfig {
    fn default() -> Self {
        Self {
            smtp_host: String::new(),
            smtp_port: 587,
            security: "starttls".into(),
            username: String::new(),
            password: String::new(),
            from: String::new(),
            to: Vec::new(),
            subject_prefix: "[Trihelm]".into(),
            timeout_s: None,
        }
    }
}

/// Alert notification delivery settings.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct NotificationSettings {
    pub webhooks: Vec<WebhookConfig>,
    #[serde(default)]
    pub email: EmailConfig,
    /// Per-attempt HTTP/SMTP timeout in seconds (default 8, clamped 1..=30).
    pub timeout_s: Option<u64>,
}

/// OIDC / SSO login configuration. Disabled unless `enabled = true`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct OidcSettings {
    pub enabled: bool,
    /// Issuer URL (https, or loopback http for tests); discovery is fetched from
    /// `{issuer}/.well-known/openid-configuration`.
    pub issuer: String,
    pub client_id: String,
    pub client_secret: String,
    /// Exact callback URL registered at the provider, e.g.
    /// `https://server:9443/api/v1/auth/oidc/callback`.
    pub redirect_uri: String,
    /// Defaults to `openid profile email`.
    pub scopes: Vec<String>,
    /// Claim carrying the role/roles (`owner`/`admin`/`operator`/`viewer`). Default `roles`.
    pub role_claim: String,
    /// Role when the claim is absent or unrecognized. Default `viewer`.
    pub default_role: String,
    /// Optional allow-list of email domains for OIDC users.
    pub allowed_email_domains: Vec<String>,
    /// Allow mapping the claim value `owner` to the owner role (default false: clamped to admin).
    pub allow_owner: bool,
}

/// Outbound fleet membership: when `hub_url` is set, this agent enrolls with a Trihelm
/// hub and keeps an outbound control WebSocket open (no inbound ports on this node).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct FleetConfig {
    pub hub_url: String,
    /// SHA-256 pin of the hub TLS certificate; required for https hub URLs.
    pub hub_pin: String,
    /// One-time join token from `fleet.join_token.create`; used only until identity is saved.
    pub join_token: String,
}

/// Embedded OpenTunnel remote access settings. The tunnel itself is enabled/disabled at
/// runtime from Settings (owner/admin step-up) and persisted under `data_dir/opentunnel`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct OpenTunnelSettings {
    /// Optional API base URL override for self-hosted OpenTunnel servers.
    pub api: Option<String>,
    /// Optional extra CA PEM file for the OpenTunnel API/bridge TLS connection.
    pub ca_cert: Option<PathBuf>,
    /// OpenTunnel profile name; also the identity directory under `data_dir/opentunnel`.
    pub profile: String,
    /// Optional fixed public route label; empty generates and persists 16 random hex chars.
    pub route_name: Option<String>,
}

impl Default for OpenTunnelSettings {
    fn default() -> Self {
        Self {
            api: None,
            ca_cert: None,
            profile: "trihelm".into(),
            route_name: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct AppConfig {
    pub name: String,
    pub bind: String,
    pub health_bind: String,
    /// Plain HTTP API target for OpenTunnel; loopback-only. None disables the listener.
    pub loopback_bind: Option<String>,
    pub data_dir: PathBuf,
    pub log_dir: PathBuf,
    pub helper_socket: PathBuf,
    pub auth: AuthConfig,
    pub monitor: MonitorSettings,
    pub terminal: TerminalSettings,
    pub files: FilesSettings,
    pub tls: TlsConfig,
    pub updates: UpdateSettings,
    pub capabilities: CapabilitySettings,
    pub fleet: FleetConfig,
    pub opentunnel: OpenTunnelSettings,
    pub proxy: ProxySettings,
    pub notify: NotificationSettings,
    pub oidc: OidcSettings,
    /// Directory with the compiled Rune web client (`index.html`, `app.js`, `app_bg.wasm`).
    /// Served at `/` on the same origin; None disables the web client.
    pub web_dir: Option<PathBuf>,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            name: "server".into(),
            bind: "0.0.0.0:9443".into(),
            health_bind: "127.0.0.1:8788".into(),
            loopback_bind: None,
            data_dir: "/var/lib/trihelm".into(),
            log_dir: "/var/log/trihelm".into(),
            helper_socket: "/run/trihelm/helper.sock".into(),
            auth: AuthConfig::default(),
            monitor: MonitorSettings::default(),
            terminal: TerminalSettings::default(),
            files: FilesSettings::default(),
            tls: TlsConfig::default(),
            updates: UpdateSettings::default(),
            capabilities: CapabilitySettings::default(),
            fleet: FleetConfig::default(),
            opentunnel: OpenTunnelSettings::default(),
            proxy: ProxySettings::default(),
            notify: NotificationSettings::default(),
            oidc: OidcSettings::default(),
            web_dir: None,
        }
    }
}

impl AppConfig {
    pub fn load(path: &Path) -> anyhow::Result<Self> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| anyhow::anyhow!("не удалось прочитать конфиг {}: {e}", path.display()))?;
        let cfg: AppConfig = toml::from_str(&text)?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Parse `loopback_bind` and require a loopback IP. Port 0 is allowed here so
    /// tests can request an ephemeral port; `validate` rejects it for config files.
    pub fn loopback_addr(&self) -> anyhow::Result<Option<SocketAddr>> {
        let Some(raw) = self.loopback_bind.as_deref() else {
            return Ok(None);
        };
        let addr: SocketAddr = raw
            .parse()
            .map_err(|e| anyhow::anyhow!("недопустимый loopback_bind {raw:?}: {e}"))?;
        if !addr.ip().is_loopback() {
            anyhow::bail!(
                "loopback_bind {addr} должен быть loopback-адресом (127.0.0.0/8 или ::1): \
                 plain HTTP нельзя выставлять в сеть"
            );
        }
        Ok(Some(addr))
    }

    /// Validate config loaded from disk.
    pub fn validate(&self) -> anyhow::Result<()> {
        if let Some(addr) = self.loopback_addr()?
            && addr.port() == 0
        {
            anyhow::bail!("loopback_bind {addr}: порт должен быть ненулевым");
        }
        Ok(())
    }

    pub fn load_or_default(path: Option<&Path>) -> anyhow::Result<Self> {
        let mut cfg = match path {
            Some(p) if p.exists() => Self::load(p)?,
            _ => Self::default(),
        };
        cfg.apply_env();
        cfg.migrate_legacy_db();
        Ok(cfg)
    }

    /// Move a pre-rename `panel.db` aside to `trihelm.db` on first start in a legacy data dir.
    fn migrate_legacy_db(&self) {
        let legacy = self.data_dir.join("panel.db");
        let current = self.db_path();
        if legacy.is_file() && !current.exists() {
            let _ = std::fs::rename(&legacy, &current);
        }
    }

    pub fn apply_env(&mut self) {
        let env = |name: &str, legacy: &str| {
            std::env::var(name)
                .ok()
                .or_else(|| std::env::var(legacy).ok())
        };
        if let Some(v) = env("TRIHELM_BIND", "PANEL_BIND") {
            self.bind = v;
        }
        if let Some(v) = env("TRIHELM_HEALTH_BIND", "PANEL_HEALTH_BIND") {
            self.health_bind = v;
        }
        if let Some(v) = env("TRIHELM_DATA_DIR", "PANEL_DATA_DIR") {
            self.data_dir = PathBuf::from(v);
        }
        if let Some(v) = env("TRIHELM_LOG_DIR", "PANEL_LOG_DIR") {
            self.log_dir = PathBuf::from(v);
        }
        if let Some(v) = env("TRIHELM_HELPER_SOCKET", "PANEL_HELPER_SOCKET") {
            self.helper_socket = PathBuf::from(v);
        }
        if let Some(v) = env("TRIHELM_UPDATES_DIR", "PANEL_UPDATES_DIR") {
            self.updates.dir = Some(PathBuf::from(v));
        }
        if let Some(v) = env("TRIHELM_UPDATES_REPO", "PANEL_UPDATES_REPO") {
            self.updates.github_repo = Some(v);
        }
        if let Some(v) = env("TRIHELM_WEB_DIR", "PANEL_WEB_DIR")
            && !v.trim().is_empty()
        {
            self.web_dir = Some(PathBuf::from(v));
        }
        if let Some(v) = env("TRIHELM_FILES_ROOTS", "PANEL_FILES_ROOTS") {
            self.files.roots = parse_roots_list(&v);
        }
        // Compose injects these variables as empty strings when unset; only a non-empty
        // list overrides the config file so custom SANs are not wiped.
        if let Some(v) = env("TRIHELM_TLS_SAN_IPS", "PANEL_TLS_SAN_IPS")
            && !v.trim().is_empty()
        {
            self.tls.san_ips = parse_comma_list(&v);
        }
        if let Some(v) = env("TRIHELM_TLS_SAN_DNS", "PANEL_TLS_SAN_DNS")
            && !v.trim().is_empty()
        {
            self.tls.san_dns = parse_comma_list(&v);
        }
        if let Some(v) = env("TRIHELM_NAME", "PANEL_NAME")
            && !v.trim().is_empty()
        {
            self.name = v;
        }
        if let Some(v) = env("TRIHELM_FLEET_HUB_URL", "PANEL_FLEET_HUB_URL")
            && !v.trim().is_empty()
        {
            self.fleet.hub_url = v;
        }
        if let Some(v) = env("TRIHELM_FLEET_HUB_PIN", "PANEL_FLEET_HUB_PIN") {
            self.fleet.hub_pin = v;
        }
        if let Some(v) = env("TRIHELM_FLEET_JOIN_TOKEN", "PANEL_FLEET_JOIN_TOKEN")
            && !v.trim().is_empty()
        {
            self.fleet.join_token = v;
        }
        if let Some(v) = env("TRIHELM_OPENTUNNEL_API", "PANEL_OPENTUNNEL_API")
            && !v.trim().is_empty()
        {
            self.opentunnel.api = Some(v);
        }
        if let Some(v) = env("TRIHELM_OPENTUNNEL_CA_CERT", "PANEL_OPENTUNNEL_CA_CERT")
            && !v.trim().is_empty()
        {
            self.opentunnel.ca_cert = Some(PathBuf::from(v));
        }
        if let Some(v) = env("TRIHELM_OPENTUNNEL_PROFILE", "PANEL_OPENTUNNEL_PROFILE")
            && !v.trim().is_empty()
        {
            self.opentunnel.profile = v;
        }
        if let Some(v) = env("TRIHELM_OPENTUNNEL_ROUTE", "PANEL_OPENTUNNEL_ROUTE")
            && !v.trim().is_empty()
        {
            self.opentunnel.route_name = Some(v);
        }
        if let Some(v) = env("TRIHELM_NOTIFY_WEBHOOK_URL", "PANEL_NOTIFY_WEBHOOK_URL")
            && !v.trim().is_empty()
            && !self.notify.webhooks.iter().any(|w| w.url == v)
        {
            let secret = env(
                "TRIHELM_NOTIFY_WEBHOOK_SECRET",
                "PANEL_NOTIFY_WEBHOOK_SECRET",
            )
            .unwrap_or_default();
            self.notify.webhooks.push(WebhookConfig { url: v, secret });
        }
        if let Some(v) = env("TRIHELM_NOTIFY_EMAIL_HOST", "PANEL_NOTIFY_EMAIL_HOST")
            && !v.trim().is_empty()
        {
            self.notify.email.smtp_host = v;
        }
        if let Some(v) = env("TRIHELM_NOTIFY_EMAIL_PORT", "PANEL_NOTIFY_EMAIL_PORT")
            && let Ok(port) = v.trim().parse::<u16>()
        {
            self.notify.email.smtp_port = port;
        }
        if let Some(v) = env(
            "TRIHELM_NOTIFY_EMAIL_SECURITY",
            "PANEL_NOTIFY_EMAIL_SECURITY",
        ) && !v.trim().is_empty()
        {
            self.notify.email.security = v;
        }
        if let Some(v) = env(
            "TRIHELM_NOTIFY_EMAIL_USERNAME",
            "PANEL_NOTIFY_EMAIL_USERNAME",
        ) {
            self.notify.email.username = v;
        }
        if let Some(v) = env(
            "TRIHELM_NOTIFY_EMAIL_PASSWORD",
            "PANEL_NOTIFY_EMAIL_PASSWORD",
        ) {
            self.notify.email.password = v;
        }
        if let Some(v) = env("TRIHELM_NOTIFY_EMAIL_FROM", "PANEL_NOTIFY_EMAIL_FROM")
            && !v.trim().is_empty()
        {
            self.notify.email.from = v;
        }
        if let Some(v) = env("TRIHELM_NOTIFY_EMAIL_TO", "PANEL_NOTIFY_EMAIL_TO") {
            self.notify.email.to = parse_comma_list(&v);
        }
        if let Some(v) = env("TRIHELM_OIDC_ENABLED", "PANEL_OIDC_ENABLED") {
            self.oidc.enabled = v == "1" || v.eq_ignore_ascii_case("true");
        }
        if let Some(v) = env("TRIHELM_OIDC_ISSUER", "PANEL_OIDC_ISSUER")
            && !v.trim().is_empty()
        {
            self.oidc.issuer = v;
        }
        if let Some(v) = env("TRIHELM_OIDC_CLIENT_ID", "PANEL_OIDC_CLIENT_ID") {
            self.oidc.client_id = v;
        }
        if let Some(v) = env("TRIHELM_OIDC_CLIENT_SECRET", "PANEL_OIDC_CLIENT_SECRET") {
            self.oidc.client_secret = v;
        }
        if let Some(v) = env("TRIHELM_OIDC_REDIRECT_URI", "PANEL_OIDC_REDIRECT_URI") {
            self.oidc.redirect_uri = v;
        }
        if let Some(v) = env("TRIHELM_OIDC_ROLE_CLAIM", "PANEL_OIDC_ROLE_CLAIM") {
            self.oidc.role_claim = v;
        }
        if let Some(v) = env("TRIHELM_OIDC_DEFAULT_ROLE", "PANEL_OIDC_DEFAULT_ROLE") {
            self.oidc.default_role = v;
        }
    }

    pub fn db_path(&self) -> PathBuf {
        self.data_dir.join("trihelm.db")
    }

    pub fn master_key_path(&self) -> PathBuf {
        self.data_dir.join("master.key")
    }

    pub fn tls_dir(&self) -> PathBuf {
        self.data_dir.join("tls")
    }

    pub fn tls_cert_path(&self) -> PathBuf {
        self.tls
            .cert_path
            .clone()
            .unwrap_or_else(|| self.tls_dir().join("cert.pem"))
    }

    pub fn tls_key_path(&self) -> PathBuf {
        self.tls
            .key_path
            .clone()
            .unwrap_or_else(|| self.tls_dir().join("key.pem"))
    }

    pub fn audit_jsonl_path(&self) -> PathBuf {
        self.log_dir.join("audit.jsonl")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_sane() {
        let c = AppConfig::default();
        assert_eq!(c.bind, "0.0.0.0:9443");
        assert_eq!(c.auth.access_ttl_s, 900);
        assert_eq!(c.auth.refresh_ttl_s, 60 * 24 * 3600);
        assert_eq!(c.auth.step_up_ttl_s, 300);
        assert_eq!(c.monitor.ring_len, 900);
        assert_eq!(c.terminal.detach_ttl_s, 60);
        assert!(c.tls.enabled);
    }

    #[test]
    fn helper_socket_defaults_to_run_panel() {
        let c = AppConfig::default();
        assert_eq!(c.helper_socket, PathBuf::from("/run/trihelm/helper.sock"));
        let cfg: AppConfig = toml::from_str("helper_socket = \"/tmp/helper.sock\"\n").unwrap();
        assert_eq!(cfg.helper_socket, PathBuf::from("/tmp/helper.sock"));
    }

    #[test]
    fn web_dir_is_optional() {
        let c = AppConfig::default();
        assert_eq!(c.web_dir, None);
        let cfg: AppConfig = toml::from_str("web_dir = \"/opt/trihelm/web\"\n").unwrap();
        assert_eq!(cfg.web_dir, Some(PathBuf::from("/opt/trihelm/web")));
    }

    #[test]
    fn partial_toml_uses_defaults() {
        let cfg: AppConfig =
            toml::from_str("name = \"home\"\n[monitor]\ninterval_ms = 2000\n").unwrap();
        assert_eq!(cfg.name, "home");
        assert_eq!(cfg.monitor.interval_ms, 2000);
        assert_eq!(cfg.monitor.ring_len, 900);
        assert_eq!(cfg.auth.access_ttl_s, 900);
        assert_eq!(cfg.loopback_bind, None);
        assert_eq!(cfg.opentunnel.profile, "trihelm");
        assert!(cfg.opentunnel.api.is_none());
    }

    #[test]
    fn loopback_bind_validation() {
        for good in ["127.0.0.1:8787", "127.1.2.3:1", "[::1]:8787"] {
            let cfg: AppConfig = toml::from_str(&format!("loopback_bind = {good:?}\n")).unwrap();
            cfg.validate().unwrap();
            assert_eq!(
                cfg.loopback_addr().unwrap().unwrap().to_string(),
                good.parse::<SocketAddr>().unwrap().to_string()
            );
        }
        for bad in [
            "0.0.0.0:8787",
            "192.0.2.1:8787",
            "[::]:8787",
            "127.0.0.1:0",
            "127.0.0.1:70000",
            "not-an-addr",
        ] {
            let cfg: AppConfig = toml::from_str(&format!("loopback_bind = {bad:?}\n")).unwrap();
            assert!(cfg.validate().is_err(), "{bad} must be rejected");
        }
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("trihelm.toml");
        std::fs::write(&path, "loopback_bind = \"0.0.0.0:8787\"\n").unwrap();
        let err = AppConfig::load(&path).unwrap_err();
        assert!(err.to_string().contains("loopback_bind"), "{err}");
    }

    #[test]
    fn files_settings_default_and_toml() {
        let c = AppConfig::default();
        assert!(c.files.roots.is_empty(), "empty roots mean the home dir");
        let cfg: AppConfig = toml::from_str("[files]\nroots = [\"/srv/a\", \"/srv/b\"]\n").unwrap();
        assert_eq!(
            cfg.files.roots,
            vec![PathBuf::from("/srv/a"), PathBuf::from("/srv/b")]
        );
    }

    #[test]
    fn files_roots_env_parsing_splits_on_colon() {
        assert_eq!(
            parse_roots_list("/a:/b::/c"),
            vec![
                PathBuf::from("/a"),
                PathBuf::from("/b"),
                PathBuf::from("/c")
            ]
        );
        assert!(parse_roots_list("  ").is_empty());
    }

    #[test]
    fn capability_overrides_and_comma_lists_parse() {
        assert_eq!(
            parse_comma_list("192.0.2.5, 10.0.0.1, "),
            vec!["192.0.2.5", "10.0.0.1"]
        );
        let cfg: AppConfig = toml::from_str(
            "[capabilities]\nservices = false\nfirewall = false\n\n[tls]\nsan_ips = [\"192.0.2.5\"]\n",
        )
        .unwrap();
        assert_eq!(cfg.capabilities.services, Some(false));
        assert_eq!(cfg.capabilities.firewall, Some(false));
        assert_eq!(cfg.capabilities.monitor, None);
        assert_eq!(cfg.tls.san_ips, vec!["192.0.2.5"]);
    }

    #[test]
    fn paths_are_under_data_and_log_dirs() {
        let c = AppConfig {
            data_dir: PathBuf::from("/tmp/trihelm-data"),
            log_dir: PathBuf::from("/tmp/panel-logs"),
            ..AppConfig::default()
        };
        assert_eq!(c.db_path(), PathBuf::from("/tmp/trihelm-data/trihelm.db"));
        assert_eq!(
            c.master_key_path(),
            PathBuf::from("/tmp/trihelm-data/master.key")
        );
        assert_eq!(
            c.tls_cert_path(),
            PathBuf::from("/tmp/trihelm-data/tls/cert.pem")
        );
        assert_eq!(
            c.audit_jsonl_path(),
            PathBuf::from("/tmp/panel-logs/audit.jsonl")
        );
    }
}
