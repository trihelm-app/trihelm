//! Application state, config persistence, event application and snapshot scenes.

use crate::net::ConnectionState;
use rune::{Key, KeyEvent, TextEdit, Tx, Waker};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use trihelm_protocol::*;

use crate::mock;
use crate::net::{self, FleetProbeSummary, NetCmd, NetEvent, PendingAction, ToastKind};
use crate::termtext::sanitize_terminal;
use crate::theme::{Palette, monitor as monitor_palette};
use crate::ui;

#[allow(dead_code)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum FilesTab {
    #[default]
    Files,
    Disks,
    Trash,
}

impl FilesTab {
    #[allow(dead_code)]
    pub fn label(self) -> &'static str {
        match self {
            FilesTab::Files => "Файлы",
            FilesTab::Disks => "Диски",
            FilesTab::Trash => "Корзина",
        }
    }
}

#[allow(dead_code)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StorageForm {
    RaidCreate,
    LuksFormat,
    LuksOpen,
}

#[allow(dead_code)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum NetworkTab {
    #[default]
    Topology,
    Interfaces,
    Ports,
    Connections,
    Firewall,
}

impl NetworkTab {
    #[allow(dead_code)]
    pub fn label(self) -> &'static str {
        match self {
            NetworkTab::Topology => "Топология",
            NetworkTab::Interfaces => "Интерфейсы",
            NetworkTab::Ports => "Порты",
            NetworkTab::Connections => "Соединения",
            NetworkTab::Firewall => "Защита",
        }
    }
}

#[allow(dead_code)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DockerTab {
    #[default]
    Overview,
    Ports,
    Mounts,
    Networks,
    Logs,
    Stats,
}

#[allow(dead_code)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FilesOpKind {
    Mkdir,
    Rename,
    Move,
    Copy,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Screen {
    Overview,
    Servers,
    Monitor,
    Terminal,
    Security,
    Docker,
    Network,
    Files,
    Services,
    Logs,
    Packages,
    HostUsers,
    Policies,
    Resources,
    Settings,
}

/// Sidebar navigation groups. Every existing screen stays reachable; order inside a group
/// follows the instrument IA rather than the numeric shortcut order.
pub const NAV_GROUPS: &[(&str, &[Screen])] = &[
    ("", &[Screen::Overview, Screen::Servers]),
    (
        "Система",
        &[
            Screen::Monitor,
            Screen::Services,
            Screen::Logs,
            Screen::Packages,
            Screen::HostUsers,
            Screen::Policies,
            Screen::Terminal,
            Screen::Resources,
        ],
    ),
    (
        "Инфраструктура",
        &[Screen::Docker, Screen::Network, Screen::Files],
    ),
    ("Доступ", &[Screen::Security]),
];

pub fn screen_title(screen: Screen) -> &'static str {
    match screen {
        Screen::Overview => "Обзор",
        Screen::Servers => "Серверы",
        Screen::Monitor => "Монитор",
        Screen::Terminal => "Терминал",
        Screen::Security => "Безопасность",
        Screen::Docker => "Докер",
        Screen::Network => "Сеть",
        Screen::Files => "Файлы",
        Screen::Services => "Службы",
        Screen::Logs => "Журнал",
        Screen::Packages => "Пакеты",
        Screen::HostUsers => "Пользователи ОС",
        Screen::Policies => "Политики",
        Screen::Resources => "Ресурсы",
        Screen::Settings => "Настройки",
    }
}

pub fn shortcut_for(screen: Screen) -> &'static str {
    match screen {
        Screen::Overview => "1",
        Screen::Servers => "S",
        Screen::Monitor => "2",
        Screen::Terminal => "3",
        Screen::Docker => "4",
        Screen::Services => "5",
        Screen::Logs => "L",
        Screen::Packages => "P",
        Screen::HostUsers => "U",
        Screen::Policies => "D",
        Screen::Network => "6",
        Screen::Files => "7",
        Screen::Resources => "8",
        Screen::Security => "9",
        Screen::Settings => "0",
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CommandAction {
    Navigate(Screen),
    CycleTheme,
    ToggleSidebar,
    RefreshScreen,
    NewTerminal,
    OpenContainer { id: String },
    RestartContainer { id: String, name: String },
    OpenService { name: String, scope: String },
    OpenFile { path: String, du: bool },
    OpenPort { port: u16, proto: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PaletteCommand {
    pub title: String,
    pub hint: String,
    /// Short type label shown in the palette row ("Раздел", "Контейнер", "Служба", …).
    pub category: &'static str,
    /// Extra searchable metadata not shown in the row (ids, paths, image names, states).
    pub keywords: String,
    pub action: CommandAction,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ThemeMode {
    System,
    Light,
    Dark,
}

impl ThemeMode {
    pub fn label(self) -> &'static str {
        match self {
            ThemeMode::System => "Система",
            ThemeMode::Light => "Светлая",
            ThemeMode::Dark => "Тёмная",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoginStage {
    Connect,
    Password,
    Totp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoginMethod {
    Totp,
    Recovery,
}

pub struct ConfirmDialog {
    pub title: String,
    pub message: String,
    pub confirm_label: String,
    pub action: PendingAction,
    pub danger: bool,
}

pub struct StepUpDialog {
    pub action: PendingAction,
    pub message: String,
}

pub struct Toast {
    pub text: String,
    pub kind: ToastKind,
    pub expires_at: f64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ServerProfile {
    pub id: String,
    pub name: String,
    pub base_url: String,
    pub pin: String,
}

/// Human-readable default profile name from a server URL (host:port).
pub fn profile_name_from_url(base_url: &str) -> String {
    let trimmed = base_url.trim();
    let without = trimmed
        .split_once("://")
        .map(|(_, rest)| rest)
        .unwrap_or(trimmed);
    let host = without.split('/').next().unwrap_or(without).trim();
    if host.is_empty() {
        "Сервер".into()
    } else {
        host.to_string()
    }
}

fn valid_server_pin(pin: &str) -> bool {
    pin.len() == 64 && pin.chars().all(|c| c.is_ascii_hexdigit())
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ClientConfig {
    #[serde(default)]
    pub base_url: String,
    #[serde(default)]
    pub pin: String,
    #[serde(default)]
    pub profiles: Vec<ServerProfile>,
    #[serde(default)]
    pub active_profile: String,
    #[serde(default)]
    pub theme: Option<ThemeMode>,
    #[serde(default)]
    pub device_name: String,
    #[serde(default)]
    pub sidebar_collapsed: bool,
}

#[cfg(target_arch = "wasm32")]
pub fn config_dir() -> PathBuf {
    PathBuf::new()
}

#[cfg(not(target_arch = "wasm32"))]
fn migrate_legacy_dir(new_dir: PathBuf, legacy_dir: PathBuf) -> PathBuf {
    if !new_dir.exists() && legacy_dir.exists() {
        if let Some(parent) = new_dir.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        if std::fs::rename(&legacy_dir, &new_dir).is_err()
            && copy_dir_all(&legacy_dir, &new_dir).is_ok()
        {
            let _ = std::fs::remove_dir_all(&legacy_dir);
        }
    }
    new_dir
}

#[cfg(not(target_arch = "wasm32"))]
fn copy_dir_all(src: &std::path::Path, dst: &std::path::Path) -> std::io::Result<()> {
    std::fs::create_dir_all(dst)?;
    for entry in std::fs::read_dir(src)? {
        let entry = entry?;
        let path = entry.path();
        let target = dst.join(entry.file_name());
        if path.is_dir() {
            copy_dir_all(&path, &target)?;
        } else {
            std::fs::copy(&path, &target)?;
        }
    }
    Ok(())
}

#[cfg(not(target_arch = "wasm32"))]
pub fn config_dir() -> PathBuf {
    #[cfg(windows)]
    {
        if let Ok(appdata) = std::env::var("APPDATA") {
            let base = PathBuf::from(appdata);
            return migrate_legacy_dir(base.join("Trihelm"), base.join("Panel"));
        }
    }
    if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME")
        && !xdg.is_empty()
    {
        let base = PathBuf::from(xdg);
        return migrate_legacy_dir(base.join("trihelm"), base.join("panel"));
    }
    if let Ok(home) = std::env::var("HOME") {
        let base = PathBuf::from(home).join(".config");
        return migrate_legacy_dir(base.join("trihelm"), base.join("panel"));
    }
    let base = std::env::temp_dir();
    migrate_legacy_dir(base.join("trihelm"), base.join("panel"))
}

#[cfg(not(target_arch = "wasm32"))]
pub fn load_config_from(dir: &std::path::Path) -> ClientConfig {
    std::fs::read_to_string(dir.join("config.json"))
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

#[cfg(not(target_arch = "wasm32"))]
pub fn save_config_to(dir: &std::path::Path, cfg: &ClientConfig) {
    let _ = std::fs::create_dir_all(dir);
    if let Ok(json) = serde_json::to_string_pretty(cfg) {
        let _ = std::fs::write(dir.join("config.json"), json);
    }
}

#[cfg(target_arch = "wasm32")]
pub fn load_config_from(_dir: &std::path::Path) -> ClientConfig {
    let raw = rune::web::storage::get("trihelm.config.v1")
        .ok()
        .flatten()
        .or_else(|| rune::web::storage::get("panel.config.v1").ok().flatten());
    raw.and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

#[cfg(target_arch = "wasm32")]
pub fn save_config_to(_dir: &std::path::Path, cfg: &ClientConfig) {
    if let Ok(json) = serde_json::to_string(cfg) {
        let _ = rune::web::storage::set("trihelm.config.v1", &json);
    }
}

pub struct AppState {
    // session / connection
    pub user: Option<UserInfo>,
    pub device: Option<DeviceInfo>,
    pub info: Option<ServerInfo>,
    pub conn: ConnectionState,
    pub ping_ms: Option<f32>,
    pub ping_history: Vec<f32>,
    pub ping_checked_at: f64,
    pub ping_sent_at: f64,
    pub mock: bool,
    pub now: f64,
    // navigation & appearance
    pub screen: Screen,
    pub theme_mode: ThemeMode,
    pub sidebar_collapsed: bool,
    pub palette_open: bool,
    pub palette_query: TextEdit,
    pub palette_index: usize,
    /// Narrow web layout: off-canvas navigation drawer visibility.
    pub mobile_nav_open: bool,
    pub config_dir: PathBuf,
    /// Desktop server profiles (local to this device; hidden in the web client).
    pub server_profiles: Vec<ServerProfile>,
    pub active_profile_id: String,
    pub profile_add_open: bool,
    pub profile_new_name: TextEdit,
    pub profile_new_url: TextEdit,
    pub profile_new_pin: TextEdit,
    pub profile_new_error: Option<String>,
    pub profile_error: Option<String>,
    // login form
    pub stage: LoginStage,
    pub method: LoginMethod,
    pub base_url: TextEdit,
    pub pin: TextEdit,
    pub password: TextEdit,
    pub code: TextEdit,
    pub device_name: TextEdit,
    pub login_error: Option<String>,
    pub scroll_to: Option<String>,
    pub pair_mode: bool,
    pub pair_input: TextEdit,
    pub busy: bool,
    /// True while `setup` is checking for an existing web session cookie.
    pub restoring: bool,
    // monitor data
    pub snapshot: Option<MonitorSnapshot>,
    pub history: Vec<MonitorSnapshot>,
    pub remote_history: Option<HistoryResponse>,
    pub remote_history_error: Option<String>,
    pub history_range: String,
    pub processes: Vec<ProcessInfo>,
    pub procs_total: u32,
    pub proc_sort: String,
    pub proc_filter: TextEdit,
    pub proc_paused: bool,
    pub selected_proc: Option<(u32, u64)>,
    pub alerts: Vec<AlertEvent>,
    pub tick_count: u64,
    // security / audit
    pub audit: Vec<serde_json::Value>,
    pub audit_error: Option<String>,
    pub devices: Vec<DeviceInfo>,
    pub devices_error: Option<String>,
    pub recovery_codes: Option<Vec<String>>,
    pub totp_reenroll: Option<(String, String)>,
    pub pair_code: Option<(String, u64)>,
    pub pair_code_at: f64,
    pub sec_current_pw: TextEdit,
    pub sec_new_pw: TextEdit,
    pub sec_totp: TextEdit,
    pub sec_error: Option<String>,
    pub sec_pw_busy: bool,
    // terminal
    pub term_sessions: Vec<TerminalSessionInfo>,
    pub term_active: Option<String>,
    pub term_gen: u64,
    pub term_connected: bool,
    pub term_status: String,
    pub term_exit: Option<i32>,
    pub term_raw: Vec<u8>,
    pub term_text: String,
    pub term_input: TextEdit,
    pub term_secure: bool,
    /// Interactive raw TTY capture: keys focused on the console become raw PTY bytes.
    pub term_tty_mode: bool,
    /// One-shot request from `poll` to move focus after toggling TTY mode.
    pub term_focus_pending: bool,
    /// Last PTY size requested by the console layout.
    pub term_pty_desired: Option<(u16, u16)>,
    /// Last PTY size sent on the active terminal connection.
    pub term_pty_sent: Option<(u16, u16)>,
    pub term_profiles: Vec<SshProfile>,
    pub term_profiles_loaded: bool,
    pub term_profiles_error: Option<String>,
    /// True while the SSH profiles manager is open.
    pub term_profile_form_open: bool,
    /// True while the add-profile form is shown inside the manager.
    pub term_profile_add_open: bool,
    pub term_profile_busy: bool,
    pub term_profile_form_error: Option<String>,
    pub term_new_name: TextEdit,
    pub term_new_host: TextEdit,
    pub term_new_port: TextEdit,
    pub term_new_user: TextEdit,
    pub term_new_key: TextEdit,
    // ops modules
    pub docker_containers: Vec<ContainerSummary>,
    pub docker_available: bool,
    pub docker_error: Option<String>,
    pub docker_logs: Option<(String, String)>,
    pub docker_logs_loading: bool,
    pub docker_projects: Vec<ComposeProject>,
    pub docker_projects_loaded: bool,
    pub docker_projects_error: Option<String>,
    pub docker_detail: Option<ContainerDetail>,
    pub docker_detail_loading: bool,
    pub docker_detail_error: Option<String>,
    pub docker_stats: Option<ContainerStats>,
    pub docker_stats_loading: bool,
    pub docker_stats_error: Option<String>,
    pub docker_compose_output: Option<(String, String)>,
    pub docker_compose_busy: bool,
    pub stack_templates: Vec<StackTemplate>,
    pub stacks: Vec<StackInfo>,
    pub stack_catalog_loaded: bool,
    pub stack_catalog_error: Option<String>,
    pub stack_git_project: TextEdit,
    pub stack_git_url: TextEdit,
    pub stack_git_ref: TextEdit,
    pub stack_git_path: TextEdit,
    pub stack_git_env: TextEdit,
    pub journal_scope: String,
    pub journal_lines: u32,
    pub journal_since: TextEdit,
    pub journal_priority: TextEdit,
    pub journal_unit: TextEdit,
    pub journal_grep: TextEdit,
    pub journal_logs: Option<String>,
    pub journal_error: Option<String>,
    pub journal_loaded: bool,
    pub journal_loading: bool,
    pub packages: Option<PackagesListResponse>,
    pub packages_loaded: bool,
    pub packages_loading: bool,
    pub packages_error: Option<String>,
    pub packages_busy: bool,
    pub packages_output: Option<PackagesUpgradeResponse>,
    pub policies: Vec<Policy>,
    pub policies_loaded: bool,
    pub policies_loading: bool,
    pub policies_error: Option<String>,
    pub policy_report: Option<PolicyReport>,
    pub policies_evaluating: bool,
    pub policy_busy: bool,
    pub policy_creating: bool,
    pub policy_form_open: bool,
    pub policy_new_name: TextEdit,
    pub policy_new_kind: String,
    pub policy_new_target: TextEdit,
    pub policy_new_scope: String,
    pub policy_new_error: Option<String>,
    pub policy_notice: Option<String>,
    pub policy_remediation: Option<PolicyRemediateResponse>,
    pub policies_remediating: bool,
    pub plugins: Option<PluginListResponse>,
    pub plugins_loaded: bool,
    pub plugins_loading: bool,
    pub plugins_error: Option<String>,
    pub plugin_busy: bool,
    pub plugin_selected: Option<(String, String)>,
    pub plugin_params: TextEdit,
    pub plugin_result: Option<String>,
    pub plugin_call_error: Option<String>,
    pub proxy_status: Option<ProxyStatusResponse>,
    pub proxy_loaded: bool,
    pub proxy_loading: bool,
    pub proxy_error: Option<String>,
    pub proxy_busy: bool,
    pub proxy_notice: Option<String>,
    pub proxy_domain: TextEdit,
    pub proxy_upstream: TextEdit,
    pub proxy_tls_mode: String,
    pub proxy_form_error: Option<String>,
    pub docker_selected_id: Option<String>,
    pub docker_tab: DockerTab,
    pub docker_filter: TextEdit,
    pub docker_logs_tail: u32,
    pub docker_logs_timestamps: bool,
    pub docker_logs_since: TextEdit,
    pub docker_logs_since_error: Option<String>,
    pub docker_logs_filter: TextEdit,
    pub net_interfaces: Vec<NetInterface>,
    pub net_ports: Vec<NetPort>,
    pub net_connections: Vec<NetConnection>,
    pub net_topology: Option<TopologyResponse>,
    /// Selected topology node id (highlighted in the diagram and expanded in the details bar).
    pub net_topo_selected: Option<String>,
    pub net_routes: Option<NetRoutesResponse>,
    pub net_ports_inventory: Option<PortInventoryResponse>,
    pub net_topology_error: Option<String>,
    pub net_routes_error: Option<String>,
    pub net_ports_error: Option<String>,
    pub net_tab: NetworkTab,
    pub fw_status: Option<FirewallStatusResponse>,
    pub fw_status_loaded: bool,
    pub fw_expiry_refresh_tx: Option<String>,
    pub fw_status_error: Option<String>,
    pub fw_preview: Option<FirewallPreviewResponse>,
    pub fw_draft: Vec<FirewallRule>,
    pub fw_busy: bool,
    pub fw_form_error: Option<String>,
    pub fw_action: FirewallAction,
    pub fw_proto: String,
    pub fw_port: TextEdit,
    pub fw_sources: TextEdit,
    pub fs_path: String,
    pub fs_roots: Vec<String>,
    pub fs_parent: Option<String>,
    pub fs_entries: Vec<FileEntry>,
    pub fs_preview: Option<FsReadResponse>,
    pub fs_hidden: bool,
    pub fs_trash: Vec<TrashEntry>,
    pub fs_trash_loaded: bool,
    pub fs_trash_error: Option<String>,
    pub fs_search: Option<FsSearchResponse>,
    pub fs_search_query: TextEdit,
    pub fs_search_error: Option<String>,
    pub fs_search_pending: Option<(String, String)>,
    pub fs_search_loading: bool,
    pub fs_busy: bool,
    pub fs_trash_loading: bool,
    pub disks: Option<DisksResponse>,
    pub disks_loaded: bool,
    pub disks_loading: bool,
    pub disks_error: Option<String>,
    pub storage_form: Option<StorageForm>,
    pub storage_form_error: Option<String>,
    pub storage_busy: bool,
    pub storage_notice: Option<String>,
    pub storage_raid_name: TextEdit,
    pub storage_raid_level: String,
    pub storage_raid_devices: TextEdit,
    pub storage_device: TextEdit,
    pub storage_mapper: TextEdit,
    pub storage_passphrase: TextEdit,
    pub files_tab: FilesTab,
    pub files_op_kind: Option<FilesOpKind>,
    pub files_op_target: String,
    pub files_op_entry_name: String,
    pub files_op_input: TextEdit,
    pub files_op_conflict: ConflictPolicy,
    pub files_op_error: Option<String>,
    pub fs_upload_open: bool,
    pub fs_upload_local: TextEdit,
    pub fs_upload_name: TextEdit,
    pub fs_upload_overwrite: bool,
    pub fs_upload_error: Option<String>,
    pub fs_transfer_busy: bool,
    pub services: Vec<ServiceInfo>,
    pub services_scope: String,
    pub services_logs: Option<(String, String)>,
    pub service_logs_loading: bool,
    pub service_logs_error: Option<String>,
    pub service_logs_target: Option<(String, String)>,
    pub service_logs_lines: u32,
    pub service_logs_priority: Option<String>,
    pub service_logs_since: Option<String>,
    pub service_selected: Option<(String, String)>,
    pub service_detail: Option<ServiceDetail>,
    pub service_detail_loading: bool,
    pub service_detail_error: Option<String>,
    pub service_busy: bool,
    pub services_filter: TextEdit,
    pub resources: Option<ResourcesResponse>,
    // fleet / servers
    pub fleet_nodes: Vec<trihelm_protocol::FleetNodeInfo>,
    pub fleet_loaded: bool,
    pub fleet_error: Option<String>,
    pub fleet_join_token: Option<(String, u64)>,
    pub fleet_join_busy: bool,
    pub fleet_join_error: Option<String>,
    pub fleet_selected: Option<String>,
    pub fleet_probe: Option<FleetProbeSummary>,
    pub fleet_probe_busy: bool,
    pub fleet_probe_error: Option<String>,
    pub fleet_history: Option<FleetNodeHistoryResponse>,
    pub fleet_history_busy: bool,
    pub fleet_history_error: Option<String>,
    pub fleet_history_hours: u32,
    /// Remote node currently selected for host management (`None` = local hub).
    pub active_node: Option<String>,
    pub docker_loaded: bool,
    pub net_loaded: bool,
    pub fs_loaded: bool,
    pub services_loaded: bool,
    pub resources_loaded: bool,
    pub devices_loaded: bool,
    pub audit_loaded: bool,
    pub net_error: Option<String>,
    pub fs_error: Option<String>,
    pub fs_failed_path: Option<String>,
    pub services_error: Option<String>,
    pub resources_error: Option<String>,
    pub alerts_loaded: bool,
    // dialogs & notifications
    pub confirm: Option<ConfirmDialog>,
    pub step_up: Option<StepUpDialog>,
    pub step_up_code: TextEdit,
    pub step_up_error: Option<String>,
    pub step_up_recovery: bool,
    pub step_up_busy: bool,
    pub sec_totp_recovery: bool,
    pub toast: Option<Toast>,
    pub update_status: Option<String>,
    pub notify_status: Option<NotifyStatusResponse>,
    pub notify_loaded: bool,
    pub notify_error: Option<String>,
    pub notify_testing: bool,
    pub notify_test_results: Option<NotifyTestResponse>,
    pub users: Vec<UserAccountInfo>,
    pub users_loaded: bool,
    pub users_error: Option<String>,
    pub teams: Vec<TeamInfo>,
    pub teams_loaded: bool,
    pub teams_error: Option<String>,
    pub team_new_name: TextEdit,
    pub api_tokens: Vec<ApiTokenInfo>,
    pub api_tokens_loaded: bool,
    pub api_tokens_error: Option<String>,
    pub token_created: Option<ApiTokenCreated>,
    pub token_name: TextEdit,
    pub token_scopes: TextEdit,
    pub token_projects: TextEdit,
    pub token_elevated: bool,
    pub token_busy: bool,
    pub token_form_error: Option<String>,
    pub tunnel_status: Option<TunnelStatusResponse>,
    pub tunnel_loaded: bool,
    pub tunnel_busy: bool,
    pub tunnel_error: Option<String>,
    pub tunnel_poll_at: f64,
    pub host_users: Option<HostUsersListResponse>,
    pub host_users_loaded: bool,
    pub host_users_loading: bool,
    pub host_users_error: Option<String>,
    pub host_users_busy: bool,
    pub host_users_form_error: Option<String>,
    pub host_user_new_name: TextEdit,
    pub host_user_new_shell: TextEdit,
    pub host_user_new_groups: TextEdit,
    pub host_user_edit: Option<String>,
    pub host_user_edit_shell: TextEdit,
    pub host_user_edit_groups: TextEdit,
    pub host_group_new_name: TextEdit,
    pub backups: Option<BackupListResponse>,
    pub backups_loaded: bool,
    pub backups_loading: bool,
    pub backups_error: Option<String>,
    pub backups_busy: bool,
    pub backup_notice: Option<String>,
    pub update_ready: Option<(String, String)>,
    pub update_checking: bool,
    pub update_applying: bool,
    pub update_apply: bool,
    pub server_update: Option<UpdateStatusResponse>,
    // bridge to the network thread
    pub cmd_tx: Option<tokio::sync::mpsc::UnboundedSender<NetCmd>>,
    pub term_input_tx: Option<tokio::sync::mpsc::UnboundedSender<Vec<u8>>>,
    pub rx: Option<std::sync::mpsc::Receiver<NetEvent>>,
}

/// Native onboarding starts with address/fingerprint; web already knows its same-origin server.
fn initial_stage() -> LoginStage {
    #[cfg(target_arch = "wasm32")]
    {
        LoginStage::Password
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        LoginStage::Connect
    }
}

impl AppState {
    pub fn new() -> Self {
        Self::new_in(config_dir())
    }

    fn new_in(dir: PathBuf) -> Self {
        #[allow(unused_mut)]
        let mut cfg = load_config_from(&dir);
        #[cfg(not(target_arch = "wasm32"))]
        let (server_profiles, active_profile_id, profile_base_url, profile_pin) = {
            // Migrate the pre-profiles single-server config into the "default" profile so the
            // existing saved token (stored under the same profile id) keeps working.
            if cfg.profiles.is_empty() && !cfg.pin.trim().is_empty() {
                cfg.profiles.push(ServerProfile {
                    id: "default".into(),
                    name: profile_name_from_url(&cfg.base_url),
                    base_url: cfg.base_url.clone(),
                    pin: cfg.pin.clone(),
                });
            }
            let active_id = if !cfg.active_profile.trim().is_empty()
                && cfg.profiles.iter().any(|p| p.id == cfg.active_profile)
            {
                cfg.active_profile.clone()
            } else if let Some(p) = cfg
                .profiles
                .iter()
                .find(|p| p.id == "default")
                .or_else(|| cfg.profiles.first())
            {
                p.id.clone()
            } else {
                "default".into()
            };
            let active = cfg.profiles.iter().find(|p| p.id == active_id).cloned();
            let url = active
                .as_ref()
                .map(|p| p.base_url.clone())
                .unwrap_or_else(|| {
                    if cfg.base_url.is_empty() {
                        "192.0.2.10:9443".to_string()
                    } else {
                        cfg.base_url.clone()
                    }
                });
            let pin = active
                .as_ref()
                .map(|p| p.pin.clone())
                .unwrap_or_else(|| cfg.pin.clone());
            (cfg.profiles.clone(), active_id, url, pin)
        };
        #[cfg(target_arch = "wasm32")]
        let (server_profiles, active_profile_id, profile_base_url, profile_pin) = {
            let active_id = if cfg.active_profile.trim().is_empty() {
                "default".into()
            } else {
                cfg.active_profile.clone()
            };
            (
                cfg.profiles.clone(),
                active_id,
                crate::net::web_origin(),
                cfg.pin.clone(),
            )
        };
        let device_name = if cfg.device_name.is_empty() {
            crate::net::default_device_name()
        } else {
            cfg.device_name.clone()
        };
        let stage = initial_stage();
        Self {
            user: None,
            device: None,
            info: None,
            conn: ConnectionState::Connecting,
            ping_ms: None,
            ping_history: Vec::new(),
            ping_checked_at: 0.0,
            ping_sent_at: 0.0,
            mock: false,
            now: 0.0,
            screen: Screen::Overview,
            theme_mode: cfg.theme.unwrap_or(ThemeMode::System),
            sidebar_collapsed: cfg.sidebar_collapsed,
            palette_open: false,
            palette_query: TextEdit::new(""),
            palette_index: 0,
            mobile_nav_open: false,
            config_dir: dir,
            server_profiles,
            active_profile_id,
            profile_add_open: false,
            profile_new_name: TextEdit::new(""),
            profile_new_url: TextEdit::new(""),
            profile_new_pin: TextEdit::new(""),
            profile_new_error: None,
            profile_error: None,
            stage,
            method: LoginMethod::Totp,
            base_url: TextEdit::new(profile_base_url),
            pin: TextEdit::new(profile_pin),
            password: TextEdit::new(""),
            code: TextEdit::new(""),
            device_name: TextEdit::new(device_name),
            login_error: None,
            scroll_to: None,
            pair_mode: false,
            pair_input: TextEdit::new(""),
            busy: false,
            restoring: false,
            snapshot: None,
            history: Vec::new(),
            remote_history: None,
            remote_history_error: None,
            history_range: "15m".into(),
            processes: Vec::new(),
            procs_total: 0,
            proc_sort: "cpu".into(),
            proc_filter: TextEdit::new(""),
            proc_paused: false,
            selected_proc: None,
            alerts: Vec::new(),
            tick_count: 0,
            audit: Vec::new(),
            audit_error: None,
            devices: Vec::new(),
            devices_error: None,
            recovery_codes: None,
            totp_reenroll: None,
            pair_code: None,
            pair_code_at: 0.0,
            sec_current_pw: TextEdit::new(""),
            sec_new_pw: TextEdit::new(""),
            sec_totp: TextEdit::new(""),
            sec_error: None,
            sec_pw_busy: false,
            term_sessions: Vec::new(),
            term_active: None,
            term_gen: 0,
            term_connected: false,
            term_status: "Нет активной сессии".into(),
            term_exit: None,
            term_raw: Vec::new(),
            term_text: String::new(),
            term_input: TextEdit::new(""),
            term_secure: false,
            term_tty_mode: false,
            term_focus_pending: false,
            term_pty_desired: None,
            term_pty_sent: None,
            term_profiles: Vec::new(),
            term_profiles_loaded: false,
            term_profiles_error: None,
            term_profile_form_open: false,
            term_profile_add_open: false,
            term_profile_busy: false,
            term_profile_form_error: None,
            term_new_name: TextEdit::new(""),
            term_new_host: TextEdit::new(""),
            term_new_port: TextEdit::new("22"),
            term_new_user: TextEdit::new(""),
            term_new_key: TextEdit::new(""),
            docker_containers: Vec::new(),
            docker_available: false,
            docker_error: None,
            docker_logs: None,
            docker_logs_loading: false,
            docker_projects: Vec::new(),
            docker_projects_loaded: false,
            docker_projects_error: None,
            docker_detail: None,
            docker_detail_loading: false,
            docker_detail_error: None,
            docker_stats: None,
            docker_stats_loading: false,
            docker_stats_error: None,
            docker_compose_output: None,
            docker_compose_busy: false,
            stack_templates: Vec::new(),
            stacks: Vec::new(),
            stack_catalog_loaded: false,
            stack_catalog_error: None,
            stack_git_project: TextEdit::new(""),
            stack_git_url: TextEdit::new(""),
            stack_git_ref: TextEdit::new(""),
            stack_git_path: TextEdit::new(""),
            stack_git_env: TextEdit::new(""),
            journal_scope: "system".into(),
            journal_lines: 200,
            journal_since: TextEdit::new(""),
            journal_priority: TextEdit::new(""),
            journal_unit: TextEdit::new(""),
            journal_grep: TextEdit::new(""),
            journal_logs: None,
            journal_error: None,
            journal_loaded: false,
            journal_loading: false,
            packages: None,
            packages_loaded: false,
            packages_loading: false,
            packages_error: None,
            packages_busy: false,
            packages_output: None,
            policies: Vec::new(),
            policies_loaded: false,
            policies_loading: false,
            policies_error: None,
            policy_report: None,
            policies_evaluating: false,
            policy_busy: false,
            policy_creating: false,
            policy_form_open: false,
            policy_new_name: TextEdit::new(""),
            policy_new_kind: "service_active".into(),
            policy_new_target: TextEdit::new(""),
            policy_new_scope: "system".into(),
            policy_new_error: None,
            policy_notice: None,
            policy_remediation: None,
            policies_remediating: false,
            plugins: None,
            plugins_loaded: false,
            plugins_loading: false,
            plugins_error: None,
            plugin_busy: false,
            plugin_selected: None,
            plugin_params: TextEdit::new("{}"),
            plugin_result: None,
            plugin_call_error: None,
            proxy_status: None,
            proxy_loaded: false,
            proxy_loading: false,
            proxy_error: None,
            proxy_busy: false,
            proxy_notice: None,
            proxy_domain: TextEdit::new(""),
            proxy_upstream: TextEdit::new(""),
            proxy_tls_mode: "acme".into(),
            proxy_form_error: None,
            docker_selected_id: None,
            docker_tab: DockerTab::default(),
            docker_filter: TextEdit::new(""),
            docker_logs_tail: 200,
            docker_logs_timestamps: false,
            docker_logs_since: TextEdit::new(""),
            docker_logs_since_error: None,
            docker_logs_filter: TextEdit::new(""),
            net_interfaces: Vec::new(),
            net_ports: Vec::new(),
            net_connections: Vec::new(),
            net_topology: None,
            net_topo_selected: None,
            net_routes: None,
            net_ports_inventory: None,
            net_topology_error: None,
            net_routes_error: None,
            net_ports_error: None,
            net_tab: NetworkTab::default(),
            fw_status: None,
            fw_status_loaded: false,
            fw_expiry_refresh_tx: None,
            fw_status_error: None,
            fw_preview: None,
            fw_draft: Vec::new(),
            fw_busy: false,
            fw_form_error: None,
            fw_action: FirewallAction::Block,
            fw_proto: "tcp".into(),
            fw_port: TextEdit::new(""),
            fw_sources: TextEdit::new(""),
            fs_path: String::new(),
            fs_roots: Vec::new(),
            fs_parent: None,
            fs_entries: Vec::new(),
            fs_preview: None,
            fs_hidden: false,
            fs_trash: Vec::new(),
            fs_trash_loaded: false,
            fs_trash_error: None,
            fs_search: None,
            fs_search_query: TextEdit::new(""),
            fs_search_error: None,
            fs_search_pending: None,
            fs_search_loading: false,
            fs_busy: false,
            fs_trash_loading: false,
            disks: None,
            disks_loaded: false,
            disks_loading: false,
            disks_error: None,
            storage_form: None,
            storage_form_error: None,
            storage_busy: false,
            storage_notice: None,
            storage_raid_name: TextEdit::new(""),
            storage_raid_level: "raid1".into(),
            storage_raid_devices: TextEdit::new(""),
            storage_device: TextEdit::new(""),
            storage_mapper: TextEdit::new(""),
            storage_passphrase: TextEdit::new(""),
            files_tab: FilesTab::default(),
            files_op_kind: None,
            files_op_target: String::new(),
            files_op_entry_name: String::new(),
            files_op_input: TextEdit::new(""),
            files_op_conflict: ConflictPolicy::KeepBoth,
            files_op_error: None,
            fs_upload_open: false,
            fs_upload_local: TextEdit::new(""),
            fs_upload_name: TextEdit::new(""),
            fs_upload_overwrite: false,
            fs_upload_error: None,
            fs_transfer_busy: false,
            services: Vec::new(),
            services_scope: "user".into(),
            services_logs: None,
            service_logs_loading: false,
            service_logs_error: None,
            service_logs_target: None,
            service_logs_lines: 120,
            service_logs_priority: None,
            service_logs_since: None,
            service_selected: None,
            service_detail: None,
            service_detail_loading: false,
            service_detail_error: None,
            service_busy: false,
            services_filter: TextEdit::new(""),
            resources: None,
            fleet_nodes: Vec::new(),
            fleet_loaded: false,
            fleet_error: None,
            fleet_join_token: None,
            fleet_join_busy: false,
            fleet_join_error: None,
            fleet_selected: None,
            fleet_probe: None,
            fleet_probe_busy: false,
            fleet_probe_error: None,
            fleet_history: None,
            fleet_history_busy: false,
            fleet_history_error: None,
            fleet_history_hours: 24,
            active_node: None,
            docker_loaded: false,
            net_loaded: false,
            fs_loaded: false,
            services_loaded: false,
            resources_loaded: false,
            devices_loaded: false,
            audit_loaded: false,
            net_error: None,
            fs_error: None,
            fs_failed_path: None,
            services_error: None,
            resources_error: None,
            alerts_loaded: false,
            confirm: None,
            step_up: None,
            step_up_code: TextEdit::new(""),
            step_up_error: None,
            step_up_recovery: false,
            step_up_busy: false,
            sec_totp_recovery: false,
            toast: None,
            update_status: None,
            notify_status: None,
            notify_loaded: false,
            notify_error: None,
            notify_testing: false,
            notify_test_results: None,
            users: Vec::new(),
            users_loaded: false,
            users_error: None,
            teams: Vec::new(),
            teams_loaded: false,
            teams_error: None,
            team_new_name: TextEdit::new(""),
            api_tokens: Vec::new(),
            api_tokens_loaded: false,
            api_tokens_error: None,
            token_created: None,
            token_name: TextEdit::new(""),
            token_scopes: TextEdit::new(""),
            token_projects: TextEdit::new(""),
            token_elevated: false,
            token_busy: false,
            token_form_error: None,
            tunnel_status: None,
            tunnel_loaded: false,
            tunnel_busy: false,
            tunnel_error: None,
            tunnel_poll_at: 0.0,
            host_users: None,
            host_users_loaded: false,
            host_users_loading: false,
            host_users_error: None,
            host_users_busy: false,
            host_users_form_error: None,
            host_user_new_name: TextEdit::new(""),
            host_user_new_shell: TextEdit::new("/bin/bash"),
            host_user_new_groups: TextEdit::new(""),
            host_user_edit: None,
            host_user_edit_shell: TextEdit::new(""),
            host_user_edit_groups: TextEdit::new(""),
            host_group_new_name: TextEdit::new(""),
            backups: None,
            backups_loaded: false,
            backups_loading: false,
            backups_error: None,
            backups_busy: false,
            backup_notice: None,
            update_ready: None,
            update_checking: false,
            update_applying: false,
            update_apply: false,
            server_update: None,
            cmd_tx: None,
            term_input_tx: None,
            rx: None,
        }
    }

    pub fn send(&self, cmd: NetCmd) {
        if let NetCmd::TerminalInput(data) = cmd {
            if let Some(tx) = &self.term_input_tx {
                let _ = tx.send(data);
                return;
            }
            if let Some(tx) = &self.cmd_tx {
                let _ = tx.send(NetCmd::TerminalInput(data));
            }
            return;
        }
        if let Some(tx) = &self.cmd_tx {
            let _ = tx.send(cmd);
        }
    }

    /// Record the console's current cell grid from layout and push a PTY resize when it changes.
    pub fn resize_terminal(&mut self, cols: u16, rows: u16) {
        let cols = cols.clamp(20, 500);
        let rows = rows.clamp(4, 250);
        if self.term_pty_desired == Some((cols, rows)) {
            self.flush_terminal_size();
            return;
        }
        self.term_pty_desired = Some((cols, rows));
        self.flush_terminal_size();
    }

    fn flush_terminal_size(&mut self) {
        if !self.term_connected {
            return;
        }
        let Some((cols, rows)) = self.term_pty_desired else {
            return;
        };
        if self.term_pty_sent == Some((cols, rows)) {
            return;
        }
        let Some(active) = self.term_active.clone() else {
            return;
        };
        self.term_pty_sent = Some((cols, rows));
        if let Some(sess) = self.term_sessions.iter_mut().find(|s| s.id == active) {
            sess.cols = cols;
            sess.rows = rows;
        }
        self.send(NetCmd::TerminalResize { cols, rows });
    }

    pub fn effective_dark(&self, system_dark: bool) -> bool {
        match self.theme_mode {
            ThemeMode::System => system_dark,
            ThemeMode::Light => false,
            ThemeMode::Dark => true,
        }
    }

    pub fn palette(&self, system_dark: bool) -> Palette {
        if self.screen == Screen::Monitor || self.screen == Screen::Terminal {
            monitor_palette()
        } else {
            Palette::for_mode(self.effective_dark(system_dark), false)
        }
    }

    pub fn config_snapshot(&self) -> ClientConfig {
        ClientConfig {
            base_url: self.base_url.text.clone(),
            pin: self.pin.text.clone(),
            profiles: self.server_profiles.clone(),
            active_profile: self.active_profile_id.clone(),
            theme: Some(self.theme_mode),
            device_name: self.device_name.text.clone(),
            sidebar_collapsed: self.sidebar_collapsed,
        }
    }

    pub fn persist_config(&self) {
        save_config_to(&self.config_dir, &self.config_snapshot());
    }

    pub fn toggle_sidebar(&mut self) {
        self.sidebar_collapsed = !self.sidebar_collapsed;
        self.persist_config();
    }

    pub fn cycle_theme(&mut self) {
        self.theme_mode = match self.theme_mode {
            ThemeMode::System => ThemeMode::Light,
            ThemeMode::Light => ThemeMode::Dark,
            ThemeMode::Dark => ThemeMode::System,
        };
        self.persist_config();
    }

    pub fn open_palette(&mut self) {
        self.mobile_nav_open = false;
        self.palette_open = true;
        self.palette_query = TextEdit::new("");
        self.palette_index = 0;
    }

    pub fn close_palette(&mut self) {
        self.palette_open = false;
        self.palette_query = TextEdit::new("");
        self.palette_index = 0;
    }

    pub fn dismiss_palette(&mut self) {
        if self.palette_open || !self.palette_query.text.is_empty() || self.palette_index != 0 {
            self.close_palette();
        }
    }

    pub fn toggle_palette(&mut self) {
        if self.palette_open {
            self.close_palette();
        } else {
            self.open_palette();
        }
    }

    /// Whether the server advertises this section as usable in its current deployment.
    pub fn screen_available(&self, screen: Screen) -> bool {
        let Some(caps) = self.info.as_ref().map(|i| &i.capabilities) else {
            return true;
        };
        match screen {
            Screen::Overview
            | Screen::Servers
            | Screen::Security
            | Screen::Policies
            | Screen::Settings => true,
            Screen::Monitor => caps.monitor,
            Screen::Terminal => caps.terminal,
            Screen::Docker => caps.docker,
            Screen::Network => caps.network,
            Screen::Files => caps.files,
            Screen::Services => caps.services,
            Screen::Logs | Screen::Packages | Screen::HostUsers => caps.services,
            Screen::Resources => caps.resources,
        }
    }

    pub fn firewall_available(&self) -> bool {
        self.info
            .as_ref()
            .map(|i| i.capabilities.firewall)
            .unwrap_or(true)
    }

    /// All command palette entries: available screens, global actions and searchable
    /// entities from the loaded Docker, services, files and port inventory data.
    pub fn commands(&self) -> Vec<PaletteCommand> {
        let mut out = Vec::with_capacity(32);
        for (_, screens) in NAV_GROUPS {
            for &screen in *screens {
                if !self.screen_available(screen) {
                    continue;
                }
                out.push(PaletteCommand {
                    title: screen_title(screen).to_string(),
                    hint: format!("Ctrl+{}", shortcut_for(screen)),
                    category: "Раздел",
                    keywords: String::new(),
                    action: CommandAction::Navigate(screen),
                });
            }
        }
        out.push(PaletteCommand {
            title: screen_title(Screen::Settings).to_string(),
            hint: format!("Ctrl+{}", shortcut_for(Screen::Settings)),
            category: "Раздел",
            keywords: "настройки параметры".into(),
            action: CommandAction::Navigate(Screen::Settings),
        });
        out.push(PaletteCommand {
            title: "Сменить тему".to_string(),
            hint: format!("Тема: {}", self.theme_mode.label()),
            category: "Действие",
            keywords: "тема оформление светлая темная система".into(),
            action: CommandAction::CycleTheme,
        });
        out.push(PaletteCommand {
            title: if self.sidebar_collapsed {
                "Развернуть навигацию".to_string()
            } else {
                "Свернуть навигацию".to_string()
            },
            hint: "Панель".to_string(),
            category: "Действие",
            keywords: "сайдбар боковая панель свернуть развернуть".into(),
            action: CommandAction::ToggleSidebar,
        });
        out.push(PaletteCommand {
            title: "Обновить текущий экран".to_string(),
            hint: screen_title(self.screen).to_string(),
            category: "Действие",
            keywords: "обновить перезагрузить refresh".into(),
            action: CommandAction::RefreshScreen,
        });
        if self.screen_available(Screen::Terminal) {
            out.push(PaletteCommand {
                title: "Новый терминал".to_string(),
                hint: "Shell".to_string(),
                category: "Действие",
                keywords: "терминал консоль shell новая вкладка".into(),
                action: CommandAction::NewTerminal,
            });
        }

        if self.docker_loaded && self.docker_available && self.screen_available(Screen::Docker) {
            for container in self.docker_containers.iter().take(50) {
                let state = if container.state.is_empty() {
                    container.status.clone()
                } else {
                    container.state.clone()
                };
                let keywords = format!(
                    "{} {} {} {} {}",
                    container.id,
                    container.name,
                    container.image,
                    state,
                    container.project.clone().unwrap_or_default(),
                );
                out.push(PaletteCommand {
                    title: format!("Контейнер: {}", container.name),
                    hint: format!("Docker · {state}"),
                    category: "Контейнер",
                    keywords: keywords.clone(),
                    action: CommandAction::OpenContainer {
                        id: container.id.clone(),
                    },
                });
                out.push(PaletteCommand {
                    title: format!("Перезапустить контейнер {}", container.name),
                    hint: "Docker".to_string(),
                    category: "Действие",
                    keywords: format!("restart {keywords}"),
                    action: CommandAction::RestartContainer {
                        id: container.id.clone(),
                        name: container.name.clone(),
                    },
                });
            }
        }

        if self.services_loaded && self.screen_available(Screen::Services) {
            for svc in self.services.iter().take(100) {
                let state = format!("{}/{}", svc.active, svc.sub);
                out.push(PaletteCommand {
                    title: format!("Служба: {}", svc.name),
                    hint: format!("{} · {state}", service_scope_label(&svc.scope)),
                    category: "Служба",
                    keywords: format!("{} {} {} {}", svc.name, svc.scope, svc.description, state),
                    action: CommandAction::OpenService {
                        name: svc.name.clone(),
                        scope: svc.scope.clone(),
                    },
                });
            }
        }

        if self.fs_loaded && self.screen_available(Screen::Files) {
            for entry in self.fs_entries.iter().take(40) {
                let du = entry.kind == "dir";
                out.push(PaletteCommand {
                    title: if du {
                        format!("Папка: {}", entry.name)
                    } else {
                        format!("Файл: {}", entry.name)
                    },
                    hint: entry.path.clone(),
                    category: "Файл",
                    keywords: format!("{} {}", entry.path, entry.kind),
                    action: CommandAction::OpenFile {
                        path: entry.path.clone(),
                        du,
                    },
                });
            }
        }

        if self.screen_available(Screen::Network)
            && let Some(inventory) = &self.net_ports_inventory
        {
            for port in inventory.ports.iter().take(100) {
                let owner = port
                    .container_name
                    .clone()
                    .or_else(|| port.owner_name.clone())
                    .or_else(|| port.process.clone())
                    .unwrap_or_else(|| "порт".into());
                out.push(PaletteCommand {
                    title: format!("Порт :{} {} · {owner}", port.port, port.proto),
                    hint: bind_addr_hint(&port.bind_addr, port.port),
                    category: "Порт",
                    keywords: format!(
                        "{} {} {} {} {} {}",
                        port.proto,
                        port.port,
                        port.bind_addr,
                        owner,
                        port.owner_kind,
                        port.project.clone().unwrap_or_default()
                    ),
                    action: CommandAction::OpenPort {
                        port: port.port,
                        proto: port.proto.clone(),
                    },
                });
            }
        }

        out
    }

    /// Commands matching the palette query (case-insensitive substring over titles).
    pub fn visible_commands(&self) -> Vec<PaletteCommand> {
        let query = self
            .palette_query
            .text
            .trim()
            .to_lowercase()
            .replace('ё', "е");
        let commands = self.commands();
        if query.is_empty() {
            return commands;
        }
        let matches = |c: &&PaletteCommand| {
            let haystack = format!("{} {} {} {}", c.title, c.category, c.hint, c.keywords)
                .to_lowercase()
                .replace('ё', "е");
            haystack.contains(&query)
        };
        // Title matches first, then metadata-only matches, so precise names stay at the top.
        let mut ranked: Vec<(u8, PaletteCommand)> = commands
            .into_iter()
            .filter_map(|c| {
                let title = c.title.to_lowercase().replace('ё', "е");
                if title.contains(&query) {
                    Some((0, c))
                } else if matches(&&c) {
                    Some((1, c))
                } else {
                    None
                }
            })
            .collect();
        ranked.sort_by_key(|(rank, _)| *rank);
        ranked.into_iter().map(|(_, c)| c).collect()
    }

    pub fn palette_move(&mut self, delta: isize) {
        let len = self.visible_commands().len();
        if len == 0 {
            self.palette_index = 0;
            return;
        }
        let current = self.palette_index.min(len - 1) as isize;
        self.palette_index = (current + delta).rem_euclid(len as isize) as usize;
    }

    /// Run the highlighted command. Returns false when the filter matches nothing.
    pub fn palette_execute(&mut self) -> bool {
        let commands = self.visible_commands();
        if commands.is_empty() {
            return false;
        }
        let index = self.palette_index.min(commands.len() - 1);
        let action = commands[index].action.clone();
        self.run_command(action);
        true
    }

    pub fn run_command(&mut self, action: CommandAction) {
        self.close_palette();
        match action {
            CommandAction::Navigate(screen) => self.open_screen(screen),
            CommandAction::CycleTheme => self.cycle_theme(),
            CommandAction::ToggleSidebar => self.toggle_sidebar(),
            CommandAction::RefreshScreen => self.refresh_current(),
            CommandAction::NewTerminal => {
                self.open_screen(Screen::Terminal);
                if self.screen == Screen::Terminal {
                    open_term_session(self, None);
                }
            }
            CommandAction::OpenContainer { id } => {
                self.open_screen(Screen::Docker);
                if self.screen == Screen::Docker {
                    self.docker_tab = DockerTab::Overview;
                    self.docker_selected_id = Some(id.clone());
                    self.docker_detail = None;
                    self.docker_detail_error = None;
                    self.docker_stats = None;
                    self.docker_stats_error = None;
                    self.docker_logs = None;
                    self.docker_logs_loading = false;
                    self.request_docker_detail(id);
                }
            }
            CommandAction::RestartContainer { id, name } => {
                self.confirm = Some(ConfirmDialog {
                    title: format!("Перезапустить контейнер «{name}»?"),
                    message: "Контейнер будет остановлен и запущен заново, кратковременный простой неизбежен.".into(),
                    confirm_label: "Перезапустить".into(),
                    action: PendingAction::DockerAction {
                        id,
                        name,
                        action: "restart".into(),
                    },
                    danger: false,
                });
            }
            CommandAction::OpenService { name, scope } => {
                self.open_screen(Screen::Services);
                if self.screen == Screen::Services {
                    self.service_selected = Some((name.clone(), scope.clone()));
                    self.request_service_show(name, scope);
                }
            }
            CommandAction::OpenFile { path, du } => {
                let target = if du {
                    path
                } else {
                    path.rsplit_once('/')
                        .map(|(parent, _)| {
                            if parent.is_empty() {
                                "/".to_string()
                            } else {
                                parent.to_string()
                            }
                        })
                        .unwrap_or(path)
                };
                self.fs_path = target;
                self.files_tab = FilesTab::Files;
                self.open_screen(Screen::Files);
            }
            CommandAction::OpenPort { port: _, proto: _ } => {
                self.open_screen(Screen::Network);
                if self.screen == Screen::Network {
                    self.net_tab = NetworkTab::Ports;
                }
            }
        }
    }

    /// Navigate to the Docker screen and open a container's overview.
    pub fn open_docker_container(&mut self, id: impl Into<String>) {
        self.run_command(CommandAction::OpenContainer { id: id.into() });
    }

    /// Re-request data for the screen currently on stage.
    pub fn refresh_current(&mut self) {
        match self.screen {
            Screen::Overview => {
                self.send(NetCmd::RefreshSnapshot);
                self.send(NetCmd::RefreshProcesses {
                    sort: self.proc_sort.clone(),
                    limit: 200,
                    filter: self.proc_filter.text.clone(),
                });
                self.send(NetCmd::RefreshAlerts);
                self.send(NetCmd::RefreshAudit);
            }
            Screen::Settings => self.send(NetCmd::CheckConnection),
            screen => self.request_screen_data(screen, true),
        }
    }

    pub fn toast(&mut self, kind: ToastKind, text: impl Into<String>) {
        let ttl = if kind == ToastKind::Error { 8.0 } else { 4.5 };
        self.toast = Some(Toast {
            text: text.into(),
            kind,
            expires_at: self.now + ttl,
        });
    }

    /// Switch section and request fresh data for it.
    pub fn open_screen(&mut self, screen: Screen) {
        if !self.screen_available(screen) {
            return;
        }
        self.dismiss_palette();
        self.mobile_nav_open = false;
        if screen != Screen::Terminal && self.screen == Screen::Terminal {
            // The profiles manager belongs to the terminal screen; do not reopen it later.
            self.term_profile_form_open = false;
            self.term_profile_add_open = false;
            self.term_profile_form_error = None;
            self.term_focus_pending = false;
        }
        self.screen = screen;
        if screen == Screen::Security {
            self.sec_error = None;
        }
        self.request_screen_data(screen, false);
    }

    /// Request data for `screen`. Missing phase 1 data is fetched lazily; `force`
    /// (used by the palette refresh action) reloads everything including cached tabs.
    fn request_screen_data(&mut self, screen: Screen, force: bool) {
        match screen {
            Screen::Monitor => {
                self.send(NetCmd::RefreshProcesses {
                    sort: self.proc_sort.clone(),
                    limit: 200,
                    filter: self.proc_filter.text.clone(),
                });
                self.remote_history_error = None;
                self.send(NetCmd::History {
                    range: self.history_range.clone(),
                });
                self.send(NetCmd::RefreshAlerts);
            }
            Screen::Security => {
                self.devices_error = None;
                self.audit_error = None;
                self.send(NetCmd::RefreshDevices);
                self.send(NetCmd::RefreshAudit);
            }
            Screen::Terminal => {
                self.send(NetCmd::TerminalList);
                self.refresh_term_profiles();
            }
            Screen::Docker => {
                self.send(NetCmd::DockerList);
                self.stack_catalog_error = None;
                self.send(NetCmd::StackCatalogRefresh);
                if force || !self.docker_projects_loaded {
                    if force {
                        self.docker_projects_error = None;
                    }
                    self.send(NetCmd::ComposeList);
                }
            }
            Screen::Network => {
                self.send(NetCmd::NetRefresh);
                if force || self.net_topology.is_none() {
                    if force {
                        self.net_topology_error = None;
                    }
                    self.send(NetCmd::NetTopology);
                }
                if force || self.net_routes.is_none() {
                    if force {
                        self.net_routes_error = None;
                    }
                    self.send(NetCmd::NetRoutes);
                }
                if force || self.net_ports_inventory.is_none() {
                    if force {
                        self.net_ports_error = None;
                    }
                    self.send(NetCmd::NetPortsInventory);
                }
                // Entering Network re-reads firewall status when the deployment advertises it.
                if self.firewall_available() {
                    self.fw_status_error = None;
                    self.send(NetCmd::FirewallStatus);
                }
            }
            Screen::Files => {
                self.send(NetCmd::FsList {
                    path: self.fs_path.clone(),
                    hidden: self.fs_hidden,
                });
                if force || !self.fs_trash_loaded {
                    self.request_trash();
                }
                if force || !self.disks_loaded {
                    self.request_disks();
                }
            }
            Screen::Services => {
                self.send(NetCmd::ServicesList {
                    scope: self.services_scope.clone(),
                });
                if force && let Some(detail) = &self.service_detail {
                    let name = detail.name.clone();
                    let scope = detail.scope.clone();
                    self.request_service_show(name, scope);
                }
            }
            Screen::Resources => self.send(NetCmd::ResourcesRefresh),
            Screen::Logs => {
                if force || !self.journal_loaded {
                    self.request_journal();
                }
            }
            Screen::Packages => {
                if force || !self.packages_loaded {
                    self.request_packages();
                }
            }
            Screen::HostUsers => {
                if force || !self.host_users_loaded {
                    self.request_host_users();
                }
            }
            Screen::Policies => {
                if force || !self.policies_loaded {
                    self.request_policies();
                }
            }
            Screen::Servers => {
                self.fleet_error = None;
                self.send(NetCmd::FleetRefresh);
            }
            Screen::Settings => {
                self.notify_error = None;
                self.send(NetCmd::NotifyRefresh);
                self.plugins_loading = true;
                self.plugins_error = None;
                self.send(NetCmd::PluginsRefresh);
                self.proxy_loading = true;
                self.proxy_error = None;
                self.send(NetCmd::ProxyRefresh);
                if self
                    .user
                    .as_ref()
                    .is_some_and(|u| matches!(u.role.as_str(), "owner" | "admin"))
                {
                    self.tunnel_error = None;
                    self.send(NetCmd::TunnelStatus);
                    self.backups_error = None;
                    self.send(NetCmd::BackupsRefresh);
                }
                if self.user.as_ref().is_some_and(|u| u.role == "owner") {
                    self.users_error = None;
                    self.send(NetCmd::UsersRefresh);
                    self.teams_error = None;
                    self.send(NetCmd::TeamsRefresh);
                    self.api_tokens_error = None;
                    self.send(NetCmd::TokensRefresh);
                    self.send(NetCmd::FleetRefresh);
                }
            }
            _ => {}
        }
    }

    fn apply_live_snapshot(&mut self, s: MonitorSnapshot, live: bool) {
        if live {
            self.tick_count = self.tick_count.wrapping_add(1);
        }
        self.snapshot = Some(s.clone());
        self.history.push(s);
        if self.history.len() > 900 {
            self.history.remove(0);
        }
        // Refresh process table every 2 ticks while on Monitor and not paused.
        if live
            && self.screen == Screen::Monitor
            && !self.proc_paused
            && self.tick_count.is_multiple_of(2)
        {
            self.send(NetCmd::RefreshProcesses {
                sort: self.proc_sort.clone(),
                limit: 200,
                filter: self.proc_filter.text.clone(),
            });
        }
    }

    /// Display name of the selected remote node, or `None` when managing the local hub.
    pub fn active_node_name(&self) -> Option<String> {
        let id = self.active_node.as_ref()?;
        Some(
            self.fleet_nodes
                .iter()
                .find(|n| &n.id == id)
                .map(|n| n.name.clone())
                .unwrap_or_else(|| id.clone()),
        )
    }

    /// Switch host management to a remote node (or back to the local hub). Host screen
    /// caches and the terminal are reset; the worker routes subsequent RPCs via the hub
    /// proxy and remote terminal WebSocket.
    pub fn switch_active_node(&mut self, node_id: Option<String>) {
        if self.active_node == node_id {
            return;
        }
        let label = match &node_id {
            Some(id) => self
                .fleet_nodes
                .iter()
                .find(|n| &n.id == id)
                .map(|n| n.name.clone())
                .unwrap_or_else(|| id.clone()),
            None => "локальный хаб".into(),
        };
        self.active_node = node_id.clone();
        self.send(NetCmd::SetActiveNode { node_id });
        self.term_sessions.clear();
        self.term_active = None;
        self.term_connected = false;
        self.term_exit = None;
        self.term_pty_desired = None;
        self.term_pty_sent = None;
        self.term_status = "Нет активной сессии".into();
        self.term_input = TextEdit::new("");
        self.term_secure = false;
        self.term_gen = self.term_gen.wrapping_add(1);
        self.reset_terminal_buffer();
        self.snapshot = None;
        self.history.clear();
        self.processes.clear();
        self.procs_total = 0;
        self.alerts.clear();
        self.alerts_loaded = false;
        self.remote_history = None;
        self.remote_history_error = None;
        self.tick_count = 0;
        self.docker_containers.clear();
        self.docker_loaded = false;
        self.docker_available = true;
        self.docker_error = None;
        self.docker_detail = None;
        self.docker_detail_loading = false;
        self.docker_stats = None;
        self.docker_stats_loading = false;
        self.docker_compose_output = None;
        self.docker_compose_busy = false;
        self.docker_projects.clear();
        self.docker_projects_loaded = false;
        self.docker_projects_error = None;
        self.docker_logs_loading = false;
        self.reset_docker_ui();
        self.stack_templates.clear();
        self.stacks.clear();
        self.stack_catalog_loaded = false;
        self.stack_catalog_error = None;
        self.stack_git_project = TextEdit::new("");
        self.stack_git_url = TextEdit::new("");
        self.stack_git_ref = TextEdit::new("");
        self.stack_git_path = TextEdit::new("");
        self.stack_git_env = TextEdit::new("");
        self.journal_logs = None;
        self.journal_error = None;
        self.journal_loaded = false;
        self.journal_loading = false;
        self.packages = None;
        self.packages_loaded = false;
        self.packages_loading = false;
        self.packages_error = None;
        self.packages_busy = false;
        self.packages_output = None;
        self.net_interfaces.clear();
        self.net_ports.clear();
        self.net_connections.clear();
        self.net_topology = None;
        self.net_topo_selected = None;
        self.net_routes = None;
        self.net_ports_inventory = None;
        self.net_topology_error = None;
        self.net_routes_error = None;
        self.net_ports_error = None;
        self.net_tab = NetworkTab::default();
        self.reset_firewall_ui();
        self.net_loaded = false;
        self.net_error = None;
        self.fs_path.clear();
        self.fs_roots.clear();
        self.fs_parent = None;
        self.fs_entries.clear();
        self.fs_preview = None;
        self.fs_error = None;
        self.fs_failed_path = None;
        self.fs_trash.clear();
        self.fs_trash_loaded = false;
        self.fs_trash_error = None;
        self.fs_search = None;
        self.fs_search_error = None;
        self.fs_busy = false;
        self.disks = None;
        self.disks_loaded = false;
        self.disks_error = None;
        self.files_tab = FilesTab::default();
        self.reset_files_ui();
        self.fs_loaded = false;
        self.services.clear();
        self.services_scope = "user".into();
        self.services_logs = None;
        self.service_logs_loading = false;
        self.service_logs_error = None;
        self.service_logs_target = None;
        self.service_detail = None;
        self.service_detail_loading = false;
        self.service_detail_error = None;
        self.reset_services_ui();
        self.services_loaded = false;
        self.services_error = None;
        self.resources = None;
        self.resources_loaded = false;
        self.resources_error = None;
        self.scroll_to = None;
        self.toast(ToastKind::Info, format!("Управление: {label}"));
        self.send(NetCmd::RefreshSnapshot);
        self.request_screen_data(self.screen, true);
    }

    pub fn refresh_notify(&mut self) {
        self.notify_error = None;
        self.send(NetCmd::NotifyRefresh);
    }

    pub fn test_notify(&mut self) {
        if self.notify_testing || self.update_checking || self.update_applying {
            return;
        }
        self.notify_testing = true;
        self.notify_test_results = None;
        self.send(NetCmd::NotifyTest);
    }

    pub fn open_storage_form(&mut self, form: StorageForm) {
        if self.storage_busy {
            return;
        }
        if self.storage_form == Some(form) {
            self.storage_form = None;
            self.storage_form_error = None;
            self.storage_passphrase = TextEdit::new("");
            return;
        }
        self.storage_form = Some(form);
        self.storage_form_error = None;
        self.storage_notice = None;
        self.storage_passphrase = TextEdit::new("");
        if form == StorageForm::RaidCreate {
            self.storage_raid_level = "raid1".into();
        }
    }

    pub fn storage_form_text(&mut self) {
        self.storage_form_error = None;
    }

    pub fn submit_storage_form(&mut self) {
        if self.storage_busy {
            return;
        }
        let Some(form) = self.storage_form else {
            return;
        };
        match form {
            StorageForm::RaidCreate => {
                let name = self.storage_raid_name.text.trim().to_string();
                let devices: Vec<String> = self
                    .storage_raid_devices
                    .text
                    .split(|c: char| c == ',' || c.is_whitespace())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .collect();
                if name.is_empty() {
                    self.storage_form_error =
                        Some("Укажите имя RAID-массива (например, data)".into());
                    return;
                }
                if devices.is_empty() {
                    self.storage_form_error = Some(
                        "Укажите блочные устройства через запятую: /dev/sdb1, /dev/sdc1".into(),
                    );
                    return;
                }
                let level = self.storage_raid_level.clone();
                self.confirm = Some(ConfirmDialog {
                    title: format!("Создать RAID {level} /dev/md/{name}?"),
                    message: format!(
                        "Будут перезаписаны данные на устройствах: {}. Операция требует подтверждения TOTP и необратима.",
                        devices.join(", ")
                    ),
                    confirm_label: "Создать RAID".into(),
                    danger: true,
                    action: PendingAction::StorageRaidCreate {
                        name,
                        level,
                        devices,
                    },
                });
            }
            StorageForm::LuksFormat => {
                let device = self.storage_device.text.trim().to_string();
                let pass = self.storage_passphrase.text.clone();
                if !device.starts_with("/dev/") {
                    self.storage_form_error = Some("Укажите устройство /dev/...".into());
                    return;
                }
                if pass.chars().count() < 12 {
                    self.storage_form_error =
                        Some("Парольная фраза LUKS должна быть не короче 12 символов".into());
                    return;
                }
                self.confirm = Some(ConfirmDialog {
                    title: format!("Отформатировать {device} в LUKS2?"),
                    message: "Все данные на устройстве будут перезаписаны. Парольная фраза не сохраняется и не показывается в журнале; после форматирования том нужно открыть вручную. Операция требует подтверждения TOTP.".into(),
                    confirm_label: "Форматировать".into(),
                    danger: true,
                    action: PendingAction::StorageLuksFormat {
                        device,
                        passphrase: SecretString::new(pass),
                    },
                });
            }
            StorageForm::LuksOpen => {
                let device = self.storage_device.text.trim().to_string();
                let mapper = self.storage_mapper.text.trim().to_string();
                let pass = self.storage_passphrase.text.clone();
                if !device.starts_with("/dev/") {
                    self.storage_form_error = Some("Укажите устройство /dev/...".into());
                    return;
                }
                if mapper.is_empty() {
                    self.storage_form_error = Some("Укажите имя тома (/dev/mapper/<имя>)".into());
                    return;
                }
                if pass.chars().count() < 12 {
                    self.storage_form_error =
                        Some("Парольная фраза LUKS должна быть не короче 12 символов".into());
                    return;
                }
                self.confirm = Some(ConfirmDialog {
                    title: format!("Открыть LUKS-том {device} как /dev/mapper/{mapper}?"),
                    message: "Парольная фраза передаётся только root-helper через stdin и не сохраняется. Понадобится подтверждение TOTP.".into(),
                    confirm_label: "Открыть".into(),
                    danger: false,
                    action: PendingAction::StorageLuksOpen {
                        device,
                        mapper,
                        passphrase: SecretString::new(pass),
                    },
                });
            }
        }
    }

    pub fn request_storage_raid_stop(&mut self, name: &str) {
        if self.storage_busy {
            return;
        }
        self.confirm = Some(ConfirmDialog {
            title: format!("Остановить RAID-массив /dev/md/{name}?"),
            message: "Массив будет остановлен; смонтированные тома и использующие его данные станут недоступны. Понадобится подтверждение TOTP.".into(),
            confirm_label: "Остановить".into(),
            danger: true,
            action: PendingAction::StorageRaidStop {
                name: name.to_string(),
            },
        });
    }

    pub fn request_storage_luks_close(&mut self, mapper: &str) {
        if self.storage_busy {
            return;
        }
        self.confirm = Some(ConfirmDialog {
            title: format!("Закрыть LUKS-том /dev/mapper/{mapper}?"),
            message: "Том будет закрыт; смонтированные файловые системы станут недоступны. Понадобится подтверждение TOTP.".into(),
            confirm_label: "Закрыть".into(),
            danger: true,
            action: PendingAction::StorageLuksClose {
                mapper: mapper.to_string(),
            },
        });
    }

    pub fn request_proxy_status(&mut self) {
        self.proxy_loading = true;
        self.proxy_error = None;
        self.send(NetCmd::ProxyRefresh);
    }

    pub fn request_proxy_enable(&mut self) {
        if self.proxy_busy {
            return;
        }
        self.confirm = Some(ConfirmDialog {
            title: "Включить встроенный reverse proxy?".into(),
            message: "Будут открыты HTTPS-порт (TLS, SNI по маршрутам) и HTTP-порт для ACME HTTP-01. Порты 80/443 требуют прав на привязку; измените [proxy] http_bind/https_bind при необходимости. Понадобится подтверждение TOTP.".into(),
            confirm_label: "Включить".into(),
            danger: false,
            action: PendingAction::ProxyEnable,
        });
    }

    pub fn request_proxy_disable(&mut self) {
        if self.proxy_busy {
            return;
        }
        self.confirm = Some(ConfirmDialog {
            title: "Выключить reverse proxy?".into(),
            message:
                "HTTPS- и HTTP-слушатели будут остановлены; маршруты и сертификаты сохранятся."
                    .into(),
            confirm_label: "Выключить".into(),
            danger: true,
            action: PendingAction::ProxyDisable,
        });
    }

    pub fn submit_proxy_route(&mut self) {
        if self.proxy_busy {
            return;
        }
        let domain = self.proxy_domain.text.trim().to_ascii_lowercase();
        let upstream = self.proxy_upstream.text.trim().to_string();
        if domain.is_empty() || upstream.is_empty() {
            self.proxy_form_error = Some("Укажите домен и upstream http://host:port".into());
            return;
        }
        self.proxy_form_error = None;
        self.confirm = Some(ConfirmDialog {
            title: format!("Добавить маршрут {domain}?"),
            message: format!(
                "Домен {domain} будет проксироваться на {upstream} с TLS-терминацией. Для режима self_signed сертификат создаётся сразу; для acme затем выпустите сертификат Let's Encrypt (HTTP-01). Понадобится подтверждение TOTP."
            ),
            confirm_label: "Сохранить маршрут".into(),
            danger: false,
            action: PendingAction::ProxyRouteSet {
                domain,
                upstream,
                tls_mode: self.proxy_tls_mode.clone(),
            },
        });
    }

    pub fn request_proxy_route_delete(&mut self, domain: &str) {
        if self.proxy_busy {
            return;
        }
        self.confirm = Some(ConfirmDialog {
            title: format!("Удалить маршрут {domain}?"),
            message: "Маршрут и его файлы сертификата будут удалены.".into(),
            confirm_label: "Удалить".into(),
            danger: true,
            action: PendingAction::ProxyRouteDelete {
                domain: domain.to_string(),
            },
        });
    }

    pub fn request_proxy_issue(&mut self, domain: &str) {
        if self.proxy_busy {
            return;
        }
        self.confirm = Some(ConfirmDialog {
            title: format!("Выпустить сертификат для {domain}?"),
            message: "Агент создаст ACME-аккаунт/заказ, ответит на HTTP-01 challenge на http_bind и установит полученный сертификат. Нужны настроенный [proxy] acme_email и доступность домена по HTTP на порту 80. Понадобится подтверждение TOTP.".into(),
            confirm_label: "Выпустить".into(),
            danger: false,
            action: PendingAction::ProxyIssue {
                domain: domain.to_string(),
            },
        });
    }

    pub fn request_plugins(&mut self) {
        self.plugins_loading = true;
        self.plugins_error = None;
        self.send(NetCmd::PluginsRefresh);
    }

    pub fn select_plugin_method(&mut self, plugin: &str, method: &str) {
        if self.plugin_busy {
            return;
        }
        self.plugin_selected = Some((plugin.to_string(), method.to_string()));
        self.plugin_params = TextEdit::new("{}");
        self.plugin_result = None;
        self.plugin_call_error = None;
    }

    pub fn cancel_plugin_call(&mut self) {
        if self.plugin_busy {
            return;
        }
        self.plugin_selected = None;
        self.plugin_result = None;
        self.plugin_call_error = None;
    }

    pub fn call_plugin_method(&mut self) {
        if self.plugin_busy {
            return;
        }
        let Some((plugin, method)) = self.plugin_selected.clone() else {
            return;
        };
        let raw = self.plugin_params.text.trim().to_string();
        let params = if raw.is_empty() {
            "{}".to_string()
        } else {
            raw
        };
        if let Err(e) = serde_json::from_str::<serde_json::Value>(&params) {
            self.plugin_call_error = Some(format!("Некорректный JSON параметров: {e}"));
            return;
        }
        self.plugin_busy = true;
        self.plugin_call_error = None;
        self.plugin_result = None;
        self.send(NetCmd::PluginCall {
            plugin,
            method,
            params,
        });
    }

    pub fn request_policies(&mut self) {
        self.policies_loading = true;
        self.policies_error = None;
        self.send(NetCmd::PoliciesRefresh);
    }

    pub fn toggle_policy_form(&mut self) {
        self.policy_form_open = !self.policy_form_open;
        self.policy_new_error = None;
        if self.policy_form_open {
            self.policy_new_name = TextEdit::new("");
            self.policy_new_kind = "service_active".into();
            self.policy_new_target = TextEdit::new("");
            self.policy_new_scope = "system".into();
        }
    }

    pub fn select_policy_kind(&mut self, kind: &str) {
        self.policy_new_kind = kind.to_string();
        self.policy_new_error = None;
    }

    pub fn submit_policy(&mut self) {
        if self.policy_busy || self.policies_evaluating {
            return;
        }
        let name = self.policy_new_name.text.trim().to_string();
        let target = self.policy_new_target.text.trim().to_string();
        if name.is_empty() {
            self.policy_new_error = Some("Укажите название политики".into());
            return;
        }
        if target.is_empty() {
            self.policy_new_error = Some("Укажите цель проверки".into());
            return;
        }
        let kind = self.policy_new_kind.clone();
        let scope = if matches!(kind.as_str(), "service_active" | "service_enabled") {
            Some(self.policy_new_scope.clone())
        } else {
            None
        };
        self.policy_new_error = None;
        self.policy_busy = true;
        self.policy_creating = true;
        self.policy_form_open = false;
        self.send(NetCmd::PolicyCreate {
            request: PolicyCreateRequest {
                name,
                kind,
                target,
                scope,
                enabled: Some(true),
            },
        });
    }

    pub fn toggle_policy_enabled(&mut self, id: &str, enabled: bool) {
        if self.policy_busy || self.policies_evaluating {
            return;
        }
        self.policy_busy = true;
        self.policy_notice = None;
        self.send(NetCmd::PolicyUpdate {
            request: PolicyUpdateRequest {
                id: id.to_string(),
                name: None,
                kind: None,
                target: None,
                scope: None,
                enabled: Some(enabled),
            },
        });
    }

    pub fn request_policy_delete(&mut self, id: &str, name: &str) {
        if self.policy_busy || self.policies_evaluating {
            return;
        }
        self.confirm = Some(ConfirmDialog {
            title: format!("Удалить политику «{name}»?"),
            message: "Политика будет удалена из списка проверок; состояние сервера не изменится."
                .into(),
            confirm_label: "Удалить".into(),
            danger: true,
            action: PendingAction::PolicyDelete {
                id: id.to_string(),
                name: name.to_string(),
            },
        });
    }

    pub fn delete_policy(&mut self, id: &str) {
        if self.policy_busy || self.policies_evaluating {
            return;
        }
        self.policy_busy = true;
        self.policy_notice = None;
        self.send(NetCmd::PolicyDelete { id: id.to_string() });
    }

    pub fn request_policy_remediate(&mut self, id: Option<String>) {
        if self.policy_busy || self.policies_evaluating || self.policies_remediating {
            return;
        }
        self.confirm = Some(ConfirmDialog {
            title: if id.is_some() {
                "Устранить дрейф политики?".into()
            } else {
                "Устранить дрейф всех политик?".into()
            },
            message: "Для политик в состоянии дрейфа будут выполнены безопасные действия: systemctl start/enable (system), apt-get install, useradd/groupadd, docker start. file_exists и пользовательские службы автоматически не исправляются. После действий политики проверяются повторно. Понадобится подтверждение TOTP.".into(),
            confirm_label: "Устранить дрейф".into(),
            danger: false,
            action: PendingAction::PolicyRemediate { id },
        });
    }

    pub fn request_policy_evaluate(&mut self, id: Option<String>) {
        if self.policies_evaluating || self.policy_busy {
            return;
        }
        self.policies_evaluating = true;
        self.policy_notice = None;
        self.send(NetCmd::PolicyEvaluate { id });
    }

    pub fn request_packages(&mut self) {
        self.packages_loading = true;
        self.packages_error = None;
        self.send(NetCmd::PackagesList);
    }

    pub fn confirm_packages_upgrade(&mut self) {
        if self.packages_busy {
            return;
        }
        let count = self
            .packages
            .as_ref()
            .map(|p| p.packages.len())
            .unwrap_or(0);
        self.confirm = Some(ConfirmDialog {
            title: "Обновить пакеты системы?".into(),
            message: format!(
                "Будет запущен apt-get upgrade для {count} пакет(ов). Изменения затронут систему и могут потребовать перезапуска служб; операция требует подтверждения TOTP."
            ),
            confirm_label: "Обновить".into(),
            danger: true,
            action: PendingAction::PackagesUpgrade,
        });
    }

    pub fn request_journal(&mut self) {
        let opt = |edit: &TextEdit| {
            let v = edit.text.trim();
            (!v.is_empty()).then(|| v.to_string())
        };
        self.journal_loading = true;
        self.journal_error = None;
        self.send(NetCmd::JournalQuery {
            request: JournalQueryRequest {
                scope: Some(self.journal_scope.clone()),
                lines: Some(self.journal_lines),
                since: opt(&self.journal_since),
                priority: opt(&self.journal_priority),
                unit: opt(&self.journal_unit),
                grep: opt(&self.journal_grep),
            },
        });
    }

    pub fn set_journal_scope(&mut self, scope: &str) {
        if self.journal_scope == scope {
            return;
        }
        self.journal_scope = scope.to_string();
        self.request_journal();
    }

    pub fn deploy_stack_template(&mut self, template_id: &str, project: &str) {
        if self.docker_compose_busy {
            return;
        }
        self.docker_compose_busy = true;
        self.docker_compose_output = None;
        self.send(NetCmd::StackDeploy {
            request: StackDeployRequest {
                project: project.to_string(),
                source: "template".into(),
                template_id: Some(template_id.to_string()),
                ..Default::default()
            },
        });
    }

    pub fn deploy_git_stack(&mut self) {
        if self.docker_compose_busy {
            return;
        }
        let project = self.stack_git_project.text.trim().to_string();
        let url = self.stack_git_url.text.trim().to_string();
        if project.is_empty() || url.is_empty() {
            self.toast(ToastKind::Error, "Укажите имя проекта и Git URL стека");
            return;
        }
        let reference = self.stack_git_ref.text.trim();
        let path = self.stack_git_path.text.trim();
        let mut env = std::collections::BTreeMap::new();
        for part in self.stack_git_env.text.split([';', '\n']) {
            let part = part.trim();
            if part.is_empty() {
                continue;
            }
            let Some((k, v)) = part.split_once('=') else {
                self.toast(
                    ToastKind::Error,
                    "ENV должен быть в формате KEY=VALUE;KEY2=VALUE2",
                );
                return;
            };
            env.insert(k.trim().to_string(), v.trim().to_string());
        }
        self.docker_compose_busy = true;
        self.docker_compose_output = None;
        self.send(NetCmd::StackDeploy {
            request: StackDeployRequest {
                project,
                source: "git".into(),
                git_url: Some(url),
                git_ref: (!reference.is_empty()).then(|| reference.to_string()),
                compose_path: (!path.is_empty()).then(|| path.to_string()),
                env,
                ..Default::default()
            },
        });
    }

    pub fn redeploy_stack(&mut self, stack: &StackInfo) {
        if self.docker_compose_busy {
            return;
        }
        let request = match stack.source.as_str() {
            "template" => StackDeployRequest {
                project: stack.project.clone(),
                source: "template".into(),
                template_id: stack.template_id.clone(),
                ..Default::default()
            },
            "git" => StackDeployRequest {
                project: stack.project.clone(),
                source: "git".into(),
                git_url: stack.git_url.clone(),
                git_ref: stack.git_ref.clone(),
                ..Default::default()
            },
            _ => return,
        };
        self.docker_compose_busy = true;
        self.docker_compose_output = None;
        self.send(NetCmd::StackDeploy { request });
    }

    fn reset_api_tokens_ui(&mut self) {
        self.api_tokens.clear();
        self.api_tokens_loaded = false;
        self.api_tokens_error = None;
        self.token_created = None;
        self.token_name = TextEdit::new("");
        self.token_scopes = TextEdit::new("");
        self.token_projects = TextEdit::new("");
        self.token_elevated = false;
        self.token_busy = false;
        self.token_form_error = None;
        self.tunnel_status = None;
        self.tunnel_loaded = false;
        self.tunnel_busy = false;
        self.tunnel_error = None;
        self.tunnel_poll_at = 0.0;
        self.host_users = None;
        self.host_users_loaded = false;
        self.host_users_loading = false;
        self.host_users_error = None;
        self.host_users_busy = false;
        self.host_users_form_error = None;
        self.host_user_new_name = TextEdit::new("");
        self.host_user_new_shell = TextEdit::new("/bin/bash");
        self.host_user_new_groups = TextEdit::new("");
        self.host_user_edit = None;
        self.host_user_edit_shell = TextEdit::new("");
        self.host_user_edit_groups = TextEdit::new("");
        self.host_group_new_name = TextEdit::new("");
        self.backups = None;
        self.backups_loaded = false;
        self.backups_loading = false;
        self.backups_error = None;
        self.backups_busy = false;
        self.backup_notice = None;
        self.reset_policies_ui();
        self.reset_storage_ui();
        self.reset_plugins_ui();
        self.reset_proxy_ui();
    }

    fn reset_proxy_ui(&mut self) {
        self.proxy_status = None;
        self.proxy_loaded = false;
        self.proxy_loading = false;
        self.proxy_error = None;
        self.proxy_busy = false;
        self.proxy_notice = None;
        self.proxy_domain = TextEdit::new("");
        self.proxy_upstream = TextEdit::new("");
        self.proxy_tls_mode = "acme".into();
        self.proxy_form_error = None;
    }

    fn reset_plugins_ui(&mut self) {
        self.plugins = None;
        self.plugins_loaded = false;
        self.plugins_loading = false;
        self.plugins_error = None;
        self.plugin_busy = false;
        self.plugin_selected = None;
        self.plugin_params = TextEdit::new("{}");
        self.plugin_result = None;
        self.plugin_call_error = None;
    }

    fn reset_storage_ui(&mut self) {
        self.storage_form = None;
        self.storage_form_error = None;
        self.storage_busy = false;
        self.storage_notice = None;
        self.storage_raid_name = TextEdit::new("");
        self.storage_raid_level = "raid1".into();
        self.storage_raid_devices = TextEdit::new("");
        self.storage_device = TextEdit::new("");
        self.storage_mapper = TextEdit::new("");
        self.storage_passphrase = TextEdit::new("");
    }

    fn reset_policies_ui(&mut self) {
        self.policies.clear();
        self.policies_loaded = false;
        self.policies_loading = false;
        self.policies_error = None;
        self.policy_report = None;
        self.policies_evaluating = false;
        self.policy_busy = false;
        self.policy_creating = false;
        self.policy_form_open = false;
        self.policy_new_name = TextEdit::new("");
        self.policy_new_kind = "service_active".into();
        self.policy_new_target = TextEdit::new("");
        self.policy_new_scope = "system".into();
        self.policy_new_error = None;
        self.policy_notice = None;
        self.policy_remediation = None;
        self.policies_remediating = false;
    }

    pub fn active_profile_name(&self) -> String {
        self.server_profiles
            .iter()
            .find(|p| p.id == self.active_profile_id)
            .map(|p| p.name.clone())
            .unwrap_or_else(|| profile_name_from_url(&self.base_url.text))
    }

    /// Persist the current connection fields into the active profile after a successful login.
    fn sync_active_profile_from_fields(&mut self) {
        let url = crate::net::normalize_base_url(&self.base_url.text)
            .unwrap_or_else(|_| self.base_url.text.trim().to_string());
        let pin = self.pin.text.trim().to_lowercase();
        if let Some(profile) = self
            .server_profiles
            .iter_mut()
            .find(|p| p.id == self.active_profile_id)
        {
            profile.base_url = url;
            profile.pin = pin;
            return;
        }
        if !url.is_empty() && valid_server_pin(&pin) {
            let id = if self.active_profile_id.trim().is_empty() {
                "default".into()
            } else {
                self.active_profile_id.clone()
            };
            self.active_profile_id = id.clone();
            self.server_profiles.push(ServerProfile {
                id,
                name: profile_name_from_url(&url),
                base_url: url,
                pin,
            });
        }
    }

    pub fn toggle_profile_add(&mut self) {
        self.profile_add_open = !self.profile_add_open;
        self.profile_new_error = None;
        if self.profile_add_open {
            self.profile_new_name = TextEdit::new("");
            self.profile_new_url = TextEdit::new("");
            self.profile_new_pin = TextEdit::new("");
        }
    }

    pub fn cancel_profile_add(&mut self) {
        self.profile_add_open = false;
        self.profile_new_error = None;
    }

    pub fn add_profile_and_switch(&mut self) {
        if self.busy {
            return;
        }
        let name = self.profile_new_name.text.trim().to_string();
        let url = match crate::net::normalize_base_url(&self.profile_new_url.text) {
            Ok(u) => u,
            Err(e) => {
                self.profile_new_error = Some(ui::capitalize_first(&e));
                return;
            }
        };
        let pin = self.profile_new_pin.text.trim().to_lowercase();
        if !valid_server_pin(&pin) {
            self.profile_new_error =
                Some("Отпечаток должен состоять из 64 шестнадцатеричных символов".into());
            return;
        }
        if let Some(existing) = self
            .server_profiles
            .iter()
            .find(|p| p.base_url == url && p.pin.eq_ignore_ascii_case(&pin))
        {
            self.profile_new_error = Some(format!("Этот сервер уже добавлен: «{}»", existing.name));
            return;
        }
        if name.chars().count() > 64 {
            self.profile_new_error = Some("Название профиля длиннее 64 символов".into());
            return;
        }
        let name = if name.is_empty() {
            profile_name_from_url(&url)
        } else {
            name
        };
        let id = self.new_profile_id();
        self.server_profiles.push(ServerProfile {
            id: id.clone(),
            name,
            base_url: url,
            pin,
        });
        self.profile_add_open = false;
        self.profile_new_error = None;
        self.switch_profile(&id);
    }

    fn new_profile_id(&self) -> String {
        #[cfg(not(target_arch = "wasm32"))]
        let base = format!(
            "srv_{:x}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_millis())
                .unwrap_or(0)
        );
        #[cfg(target_arch = "wasm32")]
        let base = format!("srv_{}", self.server_profiles.len() + 1);
        let mut id = base.clone();
        let mut n = 1;
        while self.server_profiles.iter().any(|p| p.id == id) {
            id = format!("{base}_{n}");
            n += 1;
        }
        id
    }

    /// Switch the desktop client to another saved server profile. The current session is
    /// detached locally (RPC/terminal closed) without revoking the device or clearing tokens.
    pub fn switch_profile(&mut self, id: &str) {
        if id == self.active_profile_id || self.busy {
            return;
        }
        let Some(profile) = self.server_profiles.iter().find(|p| p.id == id).cloned() else {
            return;
        };
        if self.user.is_some() {
            self.sync_active_profile_from_fields();
        }
        self.active_profile_id = profile.id.clone();
        self.base_url = TextEdit::new(profile.base_url.clone());
        self.pin = TextEdit::new(profile.pin.clone());
        self.profile_error = None;
        self.profile_add_open = false;
        self.profile_new_error = None;
        if self.user.is_some() {
            self.apply_event(NetEvent::LoggedOut { revoked: false });
        }
        self.base_url = TextEdit::new(profile.base_url.clone());
        self.pin = TextEdit::new(profile.pin.clone());
        self.active_profile_id = profile.id.clone();
        self.busy = true;
        self.restoring = true;
        self.login_error = None;
        self.stage = initial_stage();
        self.persist_config();
        self.send(NetCmd::SwitchProfile {
            profile: profile.id,
            base_url: profile.base_url,
            pin: profile.pin,
        });
    }

    pub fn request_delete_server_profile(&mut self, id: &str) {
        if id == self.active_profile_id || self.busy {
            return;
        }
        let Some(profile) = self.server_profiles.iter().find(|p| p.id == id).cloned() else {
            return;
        };
        self.confirm = Some(ConfirmDialog {
            title: format!("Удалить профиль «{}»?", profile.name),
            message: "Профиль и сохранённый на этом устройстве вход будут удалены. Сервер и устройство на нём не изменятся.".into(),
            confirm_label: "Удалить".into(),
            danger: true,
            action: PendingAction::ServerProfileDelete {
                id: profile.id.clone(),
                name: profile.name,
            },
        });
    }

    pub fn delete_server_profile(&mut self, id: &str) {
        if id == self.active_profile_id || self.busy {
            return;
        }
        let before = self.server_profiles.len();
        self.server_profiles.retain(|p| p.id != id);
        if self.server_profiles.len() != before {
            self.send(NetCmd::ProfileDelete {
                profile: id.to_string(),
            });
            self.persist_config();
        }
    }

    pub fn request_backups(&mut self) {
        self.backups_loading = true;
        self.backups_error = None;
        self.send(NetCmd::BackupsRefresh);
    }

    pub fn request_backup_create(&mut self) {
        if self.backups_busy {
            return;
        }
        self.confirm = Some(ConfirmDialog {
            title: "Создать резервную копию состояния?".into(),
            message: "В архив попадут снимок базы данных, master.key, TLS-ключи и файлы состояния. Храните архив как секрет. Понадобится подтверждение TOTP.".into(),
            confirm_label: "Создать".into(),
            danger: false,
            action: PendingAction::BackupCreate,
        });
    }

    pub fn request_backup_verify(&mut self, id: &str) {
        if self.backups_busy {
            return;
        }
        self.backups_busy = true;
        self.backup_notice = Some(format!("Проверяем архив {id}…"));
        self.send(NetCmd::BackupVerify { id: id.to_string() });
    }

    pub fn request_backup_restore(&mut self, id: &str) {
        if self.backups_busy {
            return;
        }
        self.confirm = Some(ConfirmDialog {
            title: format!("Восстановить состояние из {id}?"),
            message: "Архив будет проверен, текущее состояние автоматически сохранится как страховочная копия, а восстановление применится только после перезапуска trihelm-agent. Понадобится подтверждение TOTP.".into(),
            confirm_label: "Восстановить".into(),
            danger: true,
            action: PendingAction::BackupRestore { id: id.to_string() },
        });
    }

    pub fn request_host_users(&mut self) {
        self.host_users_loading = true;
        self.host_users_error = None;
        self.send(NetCmd::HostUsersRefresh);
    }

    fn split_host_groups(raw: &str) -> Vec<String> {
        raw.split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect()
    }

    pub fn request_host_user_create(&mut self) {
        if self.host_users_busy {
            return;
        }
        let username = self.host_user_new_name.text.trim().to_string();
        if username.is_empty() {
            self.host_users_form_error = Some("Укажите имя пользователя.".into());
            return;
        }
        let shell = self.host_user_new_shell.text.trim();
        let request = HostUserCreateRequest {
            username,
            shell: (!shell.is_empty()).then(|| shell.to_string()),
            groups: Self::split_host_groups(&self.host_user_new_groups.text),
        };
        self.host_users_busy = true;
        self.host_users_form_error = None;
        self.send(NetCmd::HostUserCreate { request });
    }

    pub fn start_host_user_edit(&mut self, username: &str) {
        let Some(user) = self
            .host_users
            .as_ref()
            .and_then(|list| list.users.iter().find(|u| u.username == username))
            .cloned()
        else {
            return;
        };
        self.host_user_edit = Some(username.to_string());
        self.host_user_edit_shell = TextEdit::new(user.shell);
        self.host_user_edit_groups = TextEdit::new(user.groups.join(", "));
        self.host_users_form_error = None;
    }

    pub fn cancel_host_user_edit(&mut self) {
        self.host_user_edit = None;
        self.host_user_edit_shell = TextEdit::new("");
        self.host_user_edit_groups = TextEdit::new("");
        self.host_users_form_error = None;
    }

    pub fn submit_host_user_edit(&mut self) {
        if self.host_users_busy {
            return;
        }
        let Some(username) = self.host_user_edit.clone() else {
            return;
        };
        let shell = self.host_user_edit_shell.text.trim();
        let request = HostUserUpdateRequest {
            username,
            shell: Some(shell.to_string()),
            locked: None,
            groups: Some(Self::split_host_groups(&self.host_user_edit_groups.text)),
        };
        self.host_users_busy = true;
        self.host_users_form_error = None;
        self.send(NetCmd::HostUserUpdate { request });
    }

    pub fn request_host_user_lock(&mut self, username: &str, locked: bool) {
        if self.host_users_busy {
            return;
        }
        self.host_users_busy = true;
        self.host_users_form_error = None;
        self.send(NetCmd::HostUserUpdate {
            request: HostUserUpdateRequest {
                username: username.to_string(),
                shell: None,
                locked: Some(locked),
                groups: None,
            },
        });
    }

    pub fn request_host_user_delete(&mut self, username: &str) {
        if self.host_users_busy {
            return;
        }
        self.confirm = Some(ConfirmDialog {
            title: format!("Удалить пользователя ОС {username}?"),
            message: "Учётная запись будет удалена; домашний каталог сохраняется. Потребуется подтверждение TOTP.".into(),
            confirm_label: "Удалить".into(),
            danger: true,
            action: PendingAction::HostUserDelete {
                request: HostUserDeleteRequest {
                    username: username.to_string(),
                    remove_home: false,
                },
            },
        });
    }

    pub fn request_host_group_create(&mut self) {
        if self.host_users_busy {
            return;
        }
        let name = self.host_group_new_name.text.trim().to_string();
        if name.is_empty() {
            self.host_users_form_error = Some("Укажите имя группы.".into());
            return;
        }
        self.host_users_busy = true;
        self.host_users_form_error = None;
        self.send(NetCmd::HostGroupCreate { name });
    }

    pub fn request_host_group_delete(&mut self, name: &str) {
        if self.host_users_busy {
            return;
        }
        self.confirm = Some(ConfirmDialog {
            title: format!("Удалить группу ОС {name}?"),
            message: "Группа будет удалена. Системные и основные группы пользователей удалить нельзя. Потребуется подтверждение TOTP.".into(),
            confirm_label: "Удалить".into(),
            danger: true,
            action: PendingAction::HostGroupDelete {
                name: name.to_string(),
            },
        });
    }

    pub fn refresh_tunnel(&mut self) {
        self.tunnel_error = None;
        self.send(NetCmd::TunnelStatus);
    }

    pub fn request_tunnel_enable(&mut self) {
        if self.tunnel_busy {
            return;
        }
        self.confirm = Some(ConfirmDialog {
            title: "Включить удалённый доступ через OpenTunnel?".into(),
            message: "Агент создаст или переиспользует туннель opentunnel.xyz и направит его на loopback-слушатель Trihelm. Публичный URL — не аутентификация: вход по паролю и TOTP остаётся обязательным. Понадобится подтверждение личности (TOTP)."
                .into(),
            confirm_label: "Включить".into(),
            danger: false,
            action: PendingAction::TunnelEnable,
        });
    }

    pub fn request_tunnel_disable(&mut self) {
        if self.tunnel_busy {
            return;
        }
        self.confirm = Some(ConfirmDialog {
            title: "Отключить удалённый доступ?".into(),
            message: "Туннель будет остановлен, публичный URL перестанет работать, а динамический loopback-слушатель закроется. Сохранённый туннель можно будет включить снова с тем же URL."
                .into(),
            confirm_label: "Отключить".into(),
            danger: true,
            action: PendingAction::TunnelDisable,
        });
    }

    pub fn refresh_api_tokens(&mut self) {
        self.api_tokens_error = None;
        self.send(NetCmd::TokensRefresh);
    }

    pub fn submit_api_token(&mut self) {
        if self.token_busy {
            return;
        }
        let name = self.token_name.text.trim().to_string();
        if name.is_empty() {
            self.token_form_error = Some("Укажите имя токена.".into());
            return;
        }
        let mut scopes: Vec<String> = self
            .token_scopes
            .text
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect();
        for raw in self.token_projects.text.split(',') {
            let project = raw.trim();
            if project.is_empty() {
                continue;
            }
            let scope = if project == "*" {
                "project:*".to_string()
            } else {
                format!("project:{project}")
            };
            if !scopes.iter().any(|s| s == &scope) {
                scopes.push(scope);
            }
        }
        if scopes.is_empty() {
            scopes.push("read".into());
        }
        self.token_busy = true;
        self.token_form_error = None;
        self.token_created = None;
        self.send(NetCmd::TokenCreate {
            request: ApiTokenCreateRequest {
                name,
                scopes,
                elevated: self.token_elevated,
                expires_in_days: None,
            },
        });
    }

    pub fn dismiss_created_token(&mut self) {
        self.token_created = None;
    }

    pub fn revoke_api_token(&mut self, id: &str) {
        self.send(NetCmd::TokenRevoke { id: id.to_string() });
    }

    pub fn refresh_users(&mut self) {
        self.users_error = None;
        self.send(NetCmd::UsersRefresh);
    }

    pub fn set_user_role(&mut self, id: i64, role: &str) {
        if self.users.iter().any(|u| u.id == id && u.role == role) {
            return;
        }
        self.send(NetCmd::UserRoleSet {
            id,
            role: role.to_string(),
        });
    }

    pub fn request_delete_user(&mut self, id: i64, username: &str) {
        self.confirm = Some(ConfirmDialog {
            title: format!("Удалить пользователя {username}?"),
            message: "Учётная запись OIDC-пользователя будет удалена, все его устройства и сессии отозваны. Войти снова можно будет только через OIDC-провайдера.".into(),
            confirm_label: "Удалить".into(),
            danger: true,
            action: PendingAction::UserDelete {
                id,
                username: username.to_string(),
            },
        });
    }

    pub fn refresh_teams(&mut self) {
        self.teams_error = None;
        self.send(NetCmd::TeamsRefresh);
    }

    pub fn create_team(&mut self) {
        let name = self.team_new_name.text.trim().to_string();
        if name.is_empty() {
            return;
        }
        self.team_new_name = TextEdit::new("");
        self.send(NetCmd::TeamCreate { name });
    }

    pub fn toggle_team_member(&mut self, team_id: i64, user_id: i64) {
        let Some(team) = self.teams.iter().find(|t| t.id == team_id) else {
            return;
        };
        let mut ids = team.members.clone();
        if let Some(pos) = ids.iter().position(|id| *id == user_id) {
            ids.remove(pos);
        } else {
            ids.push(user_id);
        }
        self.send(NetCmd::TeamSetMembers {
            team_id,
            user_ids: ids,
        });
    }

    pub fn toggle_team_node(&mut self, team_id: i64, node_id: &str) {
        let Some(team) = self.teams.iter().find(|t| t.id == team_id) else {
            return;
        };
        let mut ids = team.nodes.clone();
        if let Some(pos) = ids.iter().position(|id| id == node_id) {
            ids.remove(pos);
        } else {
            ids.push(node_id.to_string());
        }
        self.send(NetCmd::TeamSetNodes {
            team_id,
            node_ids: ids,
        });
    }

    /// Reload the fleet inventory (local hub + connected nodes).
    pub fn refresh_fleet(&mut self) {
        self.fleet_error = None;
        self.send(NetCmd::FleetRefresh);
    }

    /// Ask the hub for a one-time join token (step-up dialog opens if required).
    pub fn create_fleet_join_token(&mut self) {
        if self.fleet_join_busy {
            return;
        }
        self.fleet_join_busy = true;
        self.fleet_join_error = None;
        self.send(NetCmd::FleetJoinTokenCreate);
    }

    pub fn dismiss_fleet_join_token(&mut self) {
        self.fleet_join_token = None;
        self.fleet_join_error = None;
    }

    pub fn revoke_fleet_node(&mut self, node_id: String) {
        if node_id == "local" {
            return;
        }
        if self.fleet_selected.as_deref() == Some(node_id.as_str()) {
            self.fleet_selected = None;
            self.fleet_probe = None;
            self.fleet_probe_error = None;
            self.fleet_history = None;
            self.fleet_history_busy = false;
            self.fleet_history_error = None;
        }
        if self.active_node.as_deref() == Some(node_id.as_str()) {
            self.switch_active_node(None);
        }
        self.send(NetCmd::FleetNodeRevoke { node_id });
    }

    /// Select a server row; remote nodes are probed through the hub for a live summary.
    pub fn select_fleet_node(&mut self, node_id: String) {
        self.fleet_selected = Some(node_id.clone());
        self.fleet_probe = None;
        self.fleet_probe_error = None;
        self.fleet_probe_busy = node_id != "local";
        self.fleet_history = None;
        self.fleet_history_error = None;
        self.fleet_history_busy = true;
        self.send(NetCmd::FleetNodeHistory {
            node_id: node_id.clone(),
            hours: self.fleet_history_hours,
        });
        if node_id != "local" {
            self.send(NetCmd::FleetNodeProbe { node_id });
        }
    }

    /// Reload saved SSH profiles (terminal screen and profile manager).
    pub fn refresh_term_profiles(&mut self) {
        self.term_profiles_error = None;
        self.send(NetCmd::TerminalProfilesList);
    }

    /// Request service details and mark the detail pane as loading.
    pub fn request_service_show(&mut self, name: impl Into<String>, scope: impl Into<String>) {
        let name = name.into();
        let scope = scope.into();
        self.service_detail_loading = true;
        self.service_detail_error = None;
        self.send(NetCmd::ServicesShow { name, scope });
    }

    /// Request journal lines for a service and mark logs as loading.
    #[allow(dead_code)]
    pub fn request_service_logs(
        &mut self,
        name: impl Into<String>,
        scope: impl Into<String>,
        lines: u32,
        since: Option<String>,
        priority: Option<String>,
    ) {
        let name = name.into();
        let scope = scope.into();
        if self.service_logs_target.as_ref() != Some(&(name.clone(), scope.clone())) {
            self.services_logs = None;
        }
        self.service_logs_target = Some((name.clone(), scope.clone()));
        self.service_logs_loading = true;
        self.service_logs_error = None;
        self.send(NetCmd::ServicesLogs {
            name,
            scope,
            lines,
            since,
            priority,
        });
    }

    /// Reload compose projects explicitly (initial load is lazy in `open_screen`).
    #[allow(dead_code)]
    pub fn request_compose_list(&mut self) {
        self.docker_projects_error = None;
        self.send(NetCmd::ComposeList);
    }

    /// Request container details.
    #[allow(dead_code)]
    pub fn request_docker_detail(&mut self, id: impl Into<String>) {
        self.docker_detail_loading = true;
        self.docker_detail_error = None;
        self.send(NetCmd::DockerGet { id: id.into() });
    }

    /// Request one-shot container statistics.
    #[allow(dead_code)]
    pub fn request_docker_stats(&mut self, id: impl Into<String>) {
        self.docker_stats_loading = true;
        self.docker_stats_error = None;
        self.send(NetCmd::DockerStats { id: id.into() });
    }

    /// Request container logs with optional filters.
    #[allow(dead_code)]
    pub fn request_docker_logs(
        &mut self,
        id: impl Into<String>,
        tail: Option<u32>,
        since: Option<u64>,
        timestamps: Option<bool>,
    ) {
        self.docker_logs_loading = true;
        self.send(NetCmd::DockerLogs {
            id: id.into(),
            tail,
            since,
            timestamps,
        });
    }

    /// Request a file name search.
    #[allow(dead_code)]
    pub fn request_fs_search(&mut self, root: impl Into<String>, query: impl Into<String>) {
        let root = root.into();
        let query = query.into();
        if root.is_empty() {
            self.fs_search_pending = None;
            self.fs_search_loading = false;
            self.fs_search = None;
            self.fs_search_error = Some("Сначала дождитесь загрузки каталога.".into());
            return;
        }
        self.fs_search = None;
        self.fs_search_error = None;
        self.fs_search_pending = Some((root.clone(), query.clone()));
        self.fs_search_loading = true;
        self.send(NetCmd::FsSearch { root, query });
    }

    /// Request the trash listing.
    #[allow(dead_code)]
    pub fn request_trash(&mut self) {
        self.fs_trash_loading = true;
        self.fs_trash_error = None;
        self.send(NetCmd::TrashList);
    }

    /// Request disks and mounted filesystems.
    #[allow(dead_code)]
    pub fn request_disks(&mut self) {
        self.disks_loading = true;
        self.disks_error = None;
        self.send(NetCmd::DisksList);
    }

    /// Close the step-up dialog and release busy guards held by its pending action.
    pub fn cancel_step_up(&mut self) {
        if let Some(dialog) = &self.step_up {
            match &dialog.action {
                PendingAction::ComposeAction { .. } => self.docker_compose_busy = false,
                PendingAction::ServiceAction { .. } => self.service_busy = false,
                PendingAction::FsDelete { .. }
                | PendingAction::FsMkdir { .. }
                | PendingAction::FsRename { .. }
                | PendingAction::FsMove { .. }
                | PendingAction::FsCopy { .. }
                | PendingAction::TrashRestore { .. }
                | PendingAction::TrashDelete { .. }
                | PendingAction::TrashEmpty => self.fs_busy = false,
                PendingAction::FsUpload { .. } => self.fs_transfer_busy = false,
                PendingAction::TokenCreate { .. } => self.token_busy = false,
                PendingAction::TunnelEnable | PendingAction::TunnelDisable => {
                    self.tunnel_busy = false
                }
                PendingAction::HostUserCreate { .. }
                | PendingAction::HostUserUpdate { .. }
                | PendingAction::HostUserDelete { .. }
                | PendingAction::HostGroupCreate { .. }
                | PendingAction::HostGroupDelete { .. } => self.host_users_busy = false,
                PendingAction::BackupCreate | PendingAction::BackupRestore { .. } => {
                    self.backups_busy = false
                }
                PendingAction::StorageRaidCreate { .. }
                | PendingAction::StorageRaidStop { .. }
                | PendingAction::StorageLuksFormat { .. }
                | PendingAction::StorageLuksOpen { .. }
                | PendingAction::StorageLuksClose { .. } => self.storage_busy = false,
                PendingAction::PolicyRemediate { .. } => self.policies_remediating = false,
                PendingAction::PluginCall { .. } => self.plugin_busy = false,
                PendingAction::ProxyEnable
                | PendingAction::ProxyDisable
                | PendingAction::ProxyRouteSet { .. }
                | PendingAction::ProxyRouteDelete { .. }
                | PendingAction::ProxyIssue { .. } => self.proxy_busy = false,
                PendingAction::FirewallApply { .. } | PendingAction::FirewallConfirm { .. } => {
                    self.fw_busy = false
                }
                PendingAction::FleetJoinToken => self.fleet_join_busy = false,
                _ => {}
            }
        }
        self.step_up = None;
        self.step_up_error = None;
        self.step_up_busy = false;
    }

    fn upsert_alert(&mut self, ev: AlertEvent) {
        self.alerts.retain(|a| a.rule != ev.rule);
        if ev.active {
            self.alerts.push(ev);
        }
    }

    fn reset_terminal_buffer(&mut self) {
        self.term_raw.clear();
        self.term_text.clear();
        self.term_exit = None;
    }

    fn reset_term_profile_form(&mut self) {
        self.term_new_name = TextEdit::new("");
        self.term_new_host = TextEdit::new("");
        self.term_new_port = TextEdit::new("22");
        self.term_new_user = TextEdit::new("");
        self.term_new_key = TextEdit::new("");
        self.term_profile_form_error = None;
        self.term_profile_busy = false;
        self.term_profile_add_open = false;
    }

    fn reset_term_profiles(&mut self) {
        self.term_profiles.clear();
        self.term_profiles_loaded = false;
        self.term_profiles_error = None;
        self.term_profile_form_open = false;
        self.term_profile_add_open = false;
        self.term_tty_mode = false;
        self.term_focus_pending = false;
        self.reset_term_profile_form();
    }

    fn reset_docker_ui(&mut self) {
        self.docker_selected_id = None;
        self.docker_tab = DockerTab::default();
        self.docker_filter = TextEdit::new("");
        self.docker_logs_tail = 200;
        self.docker_logs_timestamps = false;
        self.docker_logs_since = TextEdit::new("");
        self.docker_logs_since_error = None;
        self.docker_logs_filter = TextEdit::new("");
    }

    fn reset_services_ui(&mut self) {
        self.service_selected = None;
        self.service_logs_target = None;
        self.services_logs = None;
        self.service_logs_lines = 120;
        self.service_logs_priority = None;
        self.service_logs_since = None;
        self.service_busy = false;
    }

    fn reset_files_ui(&mut self) {
        self.files_op_kind = None;
        self.files_op_target.clear();
        self.files_op_entry_name.clear();
        self.files_op_input = TextEdit::new("");
        self.files_op_conflict = ConflictPolicy::KeepBoth;
        self.files_op_error = None;
        self.fs_upload_open = false;
        self.fs_upload_local = TextEdit::new("");
        self.fs_upload_name = TextEdit::new("");
        self.fs_upload_overwrite = false;
        self.fs_upload_error = None;
        self.fs_transfer_busy = false;
    }

    fn reset_firewall_ui(&mut self) {
        self.fw_status = None;
        self.fw_status_loaded = false;
        self.fw_expiry_refresh_tx = None;
        self.fw_status_error = None;
        self.fw_preview = None;
        self.fw_draft.clear();
        self.fw_busy = false;
        self.fw_form_error = None;
        self.fw_action = FirewallAction::Block;
        self.fw_proto = "tcp".into();
        self.fw_port = TextEdit::new("");
        self.fw_sources = TextEdit::new("");
    }

    pub fn apply_event(&mut self, ev: NetEvent) {
        match ev {
            NetEvent::RestoreResult { ok, error } => {
                self.restoring = false;
                if !ok {
                    self.busy = false;
                    if let Some(e) = error {
                        self.login_error = Some(e);
                    }
                }
            }
            NetEvent::LoggedIn {
                user,
                device,
                info,
                restored,
            } => {
                self.user = Some(user);
                self.device = Some(device);
                self.info = Some(info);
                self.busy = false;
                self.restoring = false;
                self.login_error = None;
                self.stage = LoginStage::Connect;
                self.pair_mode = false;
                self.pair_input = TextEdit::new("");
                self.step_up = None;
                self.step_up_error = None;
                self.step_up_code = TextEdit::new("");
                self.step_up_busy = false;
                self.sec_error = None;
                self.sec_pw_busy = false;
                self.docker_loaded = false;
                self.net_loaded = false;
                self.fs_loaded = false;
                self.services_loaded = false;
                self.resources_loaded = false;
                self.fleet_nodes.clear();
                self.fleet_loaded = false;
                self.fleet_error = None;
                self.fleet_join_token = None;
                self.fleet_join_busy = false;
                self.fleet_join_error = None;
                self.fleet_selected = None;
                self.fleet_probe = None;
                self.fleet_probe_busy = false;
                self.fleet_probe_error = None;
                self.fleet_history = None;
                self.fleet_history_busy = false;
                self.fleet_history_error = None;
                self.active_node = None;
                self.devices_loaded = false;
                self.audit_loaded = false;
                self.alerts_loaded = false;
                self.docker_projects.clear();
                self.docker_projects_loaded = false;
                self.docker_projects_error = None;
                self.stack_templates.clear();
                self.stacks.clear();
                self.stack_catalog_loaded = false;
                self.stack_catalog_error = None;
                self.stack_git_project = TextEdit::new("");
                self.stack_git_url = TextEdit::new("");
                self.stack_git_ref = TextEdit::new("");
                self.stack_git_path = TextEdit::new("");
                self.stack_git_env = TextEdit::new("");
                self.journal_logs = None;
                self.journal_error = None;
                self.journal_loaded = false;
                self.journal_loading = false;
                self.packages = None;
                self.packages_loaded = false;
                self.packages_loading = false;
                self.packages_error = None;
                self.packages_busy = false;
                self.packages_output = None;
                self.docker_detail = None;
                self.docker_detail_loading = false;
                self.docker_detail_error = None;
                self.docker_stats = None;
                self.docker_stats_loading = false;
                self.docker_stats_error = None;
                self.docker_compose_output = None;
                self.docker_compose_busy = false;
                self.docker_logs_loading = false;
                self.reset_docker_ui();
                self.net_topology = None;
                self.net_topo_selected = None;
                self.net_routes = None;
                self.net_ports_inventory = None;
                self.net_topology_error = None;
                self.net_routes_error = None;
                self.net_ports_error = None;
                self.net_tab = NetworkTab::default();
                self.reset_firewall_ui();
                self.fs_path.clear();
                self.fs_roots.clear();
                self.fs_parent = None;
                self.fs_entries.clear();
                self.fs_preview = None;
                self.fs_error = None;
                self.fs_failed_path = None;
                self.fs_trash.clear();
                self.fs_trash_loaded = false;
                self.fs_trash_error = None;
                self.fs_trash_loading = false;
                self.fs_search = None;
                self.fs_search_query = TextEdit::new("");
                self.fs_search_error = None;
                self.fs_search_pending = None;
                self.fs_search_loading = false;
                self.fs_busy = false;
                self.disks = None;
                self.disks_loaded = false;
                self.disks_loading = false;
                self.disks_error = None;
                self.files_tab = FilesTab::default();
                self.reset_files_ui();
                self.service_detail = None;
                self.service_detail_loading = false;
                self.service_detail_error = None;
                self.service_logs_loading = false;
                self.service_logs_error = None;
                self.reset_services_ui();
                self.devices_error = None;
                self.audit_error = None;
                self.remote_history_error = None;
                self.password = TextEdit::new("");
                self.code = TextEdit::new("");
                self.pair_input = TextEdit::new("");
                self.method = LoginMethod::Totp;
                self.term_input = TextEdit::new("");
                self.term_secure = false;
                self.reset_term_profiles();
                self.sec_totp_recovery = false;
                self.step_up_recovery = false;
                self.update_status = None;
                self.notify_status = None;
                self.notify_loaded = false;
                self.notify_error = None;
                self.notify_testing = false;
                self.notify_test_results = None;
                self.users.clear();
                self.users_loaded = false;
                self.users_error = None;
                self.teams.clear();
                self.teams_loaded = false;
                self.teams_error = None;
                self.team_new_name = TextEdit::new("");
                self.reset_api_tokens_ui();
                self.update_ready = None;
                self.server_update = None;
                self.update_checking = false;
                self.update_applying = false;
                self.update_apply = false;
                self.scroll_to = None;
                self.proc_paused = false;
                self.selected_proc = None;
                self.conn = ConnectionState::Connected;
                self.ping_ms = None;
                self.ping_history.clear();
                self.ping_checked_at = 0.0;
                self.ping_sent_at = 0.0;
                self.screen = Screen::Overview;
                self.mobile_nav_open = false;
                self.close_palette();
                self.profile_add_open = false;
                self.profile_new_error = None;
                self.profile_error = None;
                self.sync_active_profile_from_fields();
                self.persist_config();
                if restored {
                    self.toast(ToastKind::Info, "Сессия восстановлена");
                }
                if self.info.as_ref().is_some_and(|i| i.capabilities.updates) {
                    self.send(NetCmd::CheckUpdate);
                }
            }
            NetEvent::ServerChecked { base_url, pin } => {
                self.base_url = TextEdit::new(base_url);
                self.pin = TextEdit::new(pin);
                self.busy = false;
                self.login_error = None;
                self.stage = LoginStage::Password;
            }
            NetEvent::LoginPasswordVerified { base_url, pin } => {
                self.base_url = TextEdit::new(base_url);
                self.pin = TextEdit::new(pin);
                self.busy = false;
                self.login_error = None;
                self.method = LoginMethod::Totp;
                self.password = TextEdit::new("");
                self.code = TextEdit::new("");
                self.stage = LoginStage::Totp;
            }
            NetEvent::LoginFailed(e) => {
                self.busy = false;
                self.restoring = false;
                if self.stage == LoginStage::Totp && e.contains("Сессия входа истекла")
                {
                    self.stage = LoginStage::Password;
                    self.code = TextEdit::new("");
                }
                self.login_error = Some(ui::capitalize_first(&e));
            }
            NetEvent::LoggedOut { revoked } => {
                self.user = None;
                self.ping_ms = None;
                self.ping_history.clear();
                self.ping_checked_at = 0.0;
                self.ping_sent_at = 0.0;
                self.device = None;
                self.info = None;
                self.snapshot = None;
                self.history.clear();
                self.remote_history = None;
                self.processes.clear();
                self.alerts.clear();
                self.audit.clear();
                self.devices.clear();
                self.docker_containers.clear();
                self.docker_available = false;
                self.docker_error = None;
                self.docker_logs = None;
                self.docker_logs_loading = false;
                self.docker_projects.clear();
                self.docker_projects_loaded = false;
                self.docker_projects_error = None;
                self.stack_templates.clear();
                self.stacks.clear();
                self.stack_catalog_loaded = false;
                self.stack_catalog_error = None;
                self.stack_git_project = TextEdit::new("");
                self.stack_git_url = TextEdit::new("");
                self.stack_git_ref = TextEdit::new("");
                self.stack_git_path = TextEdit::new("");
                self.stack_git_env = TextEdit::new("");
                self.journal_logs = None;
                self.journal_error = None;
                self.journal_loaded = false;
                self.journal_loading = false;
                self.packages = None;
                self.packages_loaded = false;
                self.packages_loading = false;
                self.packages_error = None;
                self.packages_busy = false;
                self.packages_output = None;
                self.docker_detail = None;
                self.docker_detail_loading = false;
                self.docker_detail_error = None;
                self.docker_stats = None;
                self.docker_stats_loading = false;
                self.docker_stats_error = None;
                self.docker_compose_output = None;
                self.docker_compose_busy = false;
                self.reset_docker_ui();
                self.selected_proc = None;
                self.proc_paused = false;
                self.net_interfaces.clear();
                self.net_ports.clear();
                self.net_connections.clear();
                self.net_topology = None;
                self.net_topo_selected = None;
                self.net_routes = None;
                self.net_ports_inventory = None;
                self.net_topology_error = None;
                self.net_routes_error = None;
                self.net_ports_error = None;
                self.net_tab = NetworkTab::default();
                self.reset_firewall_ui();
                self.fs_path.clear();
                self.fs_roots.clear();
                self.fs_parent = None;
                self.fs_entries.clear();
                self.fs_preview = None;
                self.fs_hidden = false;
                self.fs_trash.clear();
                self.fs_trash_loaded = false;
                self.fs_trash_error = None;
                self.fs_trash_loading = false;
                self.fs_search = None;
                self.fs_search_query = TextEdit::new("");
                self.fs_search_error = None;
                self.fs_search_pending = None;
                self.fs_search_loading = false;
                self.fs_busy = false;
                self.disks = None;
                self.disks_loaded = false;
                self.disks_loading = false;
                self.disks_error = None;
                self.files_tab = FilesTab::default();
                self.reset_files_ui();
                self.services.clear();
                self.services_scope = "user".into();
                self.services_logs = None;
                self.service_logs_loading = false;
                self.service_logs_error = None;
                self.reset_services_ui();
                self.service_detail = None;
                self.service_detail_loading = false;
                self.service_detail_error = None;
                self.devices_error = None;
                self.audit_error = None;
                self.remote_history_error = None;
                self.resources = None;
                self.fleet_nodes.clear();
                self.fleet_loaded = false;
                self.fleet_error = None;
                self.fleet_join_token = None;
                self.fleet_join_busy = false;
                self.fleet_join_error = None;
                self.fleet_selected = None;
                self.fleet_probe = None;
                self.fleet_probe_busy = false;
                self.fleet_probe_error = None;
                self.fleet_history = None;
                self.fleet_history_busy = false;
                self.fleet_history_error = None;
                self.active_node = None;
                self.docker_loaded = false;
                self.net_loaded = false;
                self.fs_loaded = false;
                self.services_loaded = false;
                self.resources_loaded = false;
                self.devices_loaded = false;
                self.audit_loaded = false;
                self.alerts_loaded = false;
                self.net_error = None;
                self.fs_error = None;
                self.fs_failed_path = None;
                self.services_error = None;
                self.resources_error = None;
                self.term_sessions.clear();
                self.term_active = None;
                self.term_connected = false;
                self.term_exit = None;
                self.term_pty_desired = None;
                self.term_pty_sent = None;
                self.term_status = "Нет активной сессии".into();
                self.term_input = TextEdit::new("");
                self.term_secure = false;
                // Bump the generation so late events from the old session are ignored.
                self.term_gen = self.term_gen.wrapping_add(1);
                self.reset_terminal_buffer();
                self.reset_term_profiles();
                self.recovery_codes = None;
                self.totp_reenroll = None;
                self.pair_code = None;
                self.pair_code_at = 0.0;
                self.confirm = None;
                self.step_up = None;
                self.step_up_code = TextEdit::new("");
                self.step_up_busy = false;
                self.update_status = None;
                self.notify_status = None;
                self.notify_loaded = false;
                self.notify_error = None;
                self.notify_testing = false;
                self.notify_test_results = None;
                self.users.clear();
                self.users_loaded = false;
                self.users_error = None;
                self.teams.clear();
                self.teams_loaded = false;
                self.teams_error = None;
                self.team_new_name = TextEdit::new("");
                self.reset_api_tokens_ui();
                self.update_ready = None;
                self.server_update = None;
                self.update_checking = false;
                self.update_applying = false;
                self.sec_current_pw = TextEdit::new("");
                self.sec_new_pw = TextEdit::new("");
                self.sec_totp = TextEdit::new("");
                self.sec_error = None;
                self.sec_pw_busy = false;
                self.sec_totp_recovery = false;
                self.password = TextEdit::new("");
                self.code = TextEdit::new("");
                self.method = LoginMethod::Totp;
                self.login_error = None;
                self.scroll_to = None;
                self.pair_mode = false;
                self.pair_input = TextEdit::new("");
                self.step_up_error = None;
                self.step_up_recovery = false;
                self.step_up_busy = false;
                self.update_apply = false;
                self.busy = false;
                self.conn = ConnectionState::Connecting;
                self.stage = initial_stage();
                self.screen = Screen::Overview;
                self.mobile_nav_open = false;
                self.close_palette();
                if revoked {
                    self.toast(ToastKind::Error, "Устройство отозвано. Войдите заново");
                }
                // Otherwise the worker sends an explicit toast describing whether revocation
                // and local token deletion actually succeeded.
            }
            NetEvent::Connection(state) => {
                let connected = matches!(state, ConnectionState::Connected);
                if self.user.is_some() {
                    self.conn = state;
                    if !matches!(self.conn, ConnectionState::Connected) {
                        self.ping_ms = None;
                    }
                }
                if connected && self.update_applying && !self.update_apply {
                    self.update_applying = false;
                    self.update_status = Some("Сервер обновлён".into());
                }
            }
            NetEvent::Ping { ms } => {
                self.ping_checked_at = self.now;
                match ms {
                    Some(v) => {
                        self.ping_ms = Some(v);
                        self.ping_history.push(v);
                        if self.ping_history.len() > 24 {
                            self.ping_history.remove(0);
                        }
                    }
                    None => self.ping_ms = None,
                }
            }
            NetEvent::Snapshot(s) => self.apply_live_snapshot(s, false),
            NetEvent::Tick(s) => {
                // Local hub push notifications are ignored while a remote node is selected;
                // the worker polls that node and emits NodeSnapshot instead.
                if self.active_node.is_none() {
                    self.apply_live_snapshot(s, true);
                }
            }
            NetEvent::NodeSnapshot(s) => self.apply_live_snapshot(s, true),
            NetEvent::NodeAlerts(a) => {
                self.alerts = a.active;
                self.alerts_loaded = true;
            }
            NetEvent::Alert(a) => {
                if a.active {
                    self.toast(ToastKind::Error, format!("{}: {}", a.title, a.message));
                }
                self.upsert_alert(a);
            }
            NetEvent::Processes(p) => {
                self.processes = p.procs;
                self.procs_total = p.total;
            }
            NetEvent::History(h) => {
                if h.range == self.history_range {
                    self.remote_history = Some(h);
                    self.remote_history_error = None;
                }
            }
            NetEvent::HistoryFailed { range, message } => {
                if range == self.history_range {
                    self.remote_history_error = Some(message);
                }
            }
            NetEvent::Alerts(a) => {
                self.alerts = a.active;
                self.alerts_loaded = true;
            }
            NetEvent::Devices(d) => {
                self.devices = d;
                self.devices_loaded = true;
                self.devices_error = None;
            }
            NetEvent::DevicesFailed(message) => {
                self.devices_loaded = true;
                self.devices_error = Some(message);
            }
            NetEvent::Audit(a) => {
                self.audit = a;
                self.audit_loaded = true;
                self.audit_error = None;
            }
            NetEvent::AuditFailed(message) => {
                self.audit_loaded = true;
                self.audit_error = Some(message);
            }
            NetEvent::RecoveryCodes(codes) => {
                self.recovery_codes = Some(codes);
            }
            NetEvent::TotpReenrolled {
                otpauth_uri,
                secret,
            } => {
                self.totp_reenroll = Some((otpauth_uri, secret));
                self.sec_totp = TextEdit::new("");
                self.toast(
                    ToastKind::Success,
                    "TOTP перепривязан. Добавьте новый секрет в приложение",
                );
            }
            NetEvent::PairCode { code, expires_in } => {
                self.pair_code = Some((code, expires_in));
                self.pair_code_at = self.now;
            }
            NetEvent::StepUpRequired(action) => {
                self.confirm = None;
                self.close_palette();
                match &action {
                    PendingAction::ServiceAction { .. } => self.service_busy = false,
                    PendingAction::FsDelete { .. }
                    | PendingAction::FsMkdir { .. }
                    | PendingAction::FsRename { .. }
                    | PendingAction::FsMove { .. }
                    | PendingAction::FsCopy { .. }
                    | PendingAction::TrashRestore { .. }
                    | PendingAction::TrashDelete { .. }
                    | PendingAction::TrashEmpty => self.fs_busy = false,
                    PendingAction::FsUpload { .. } => self.fs_transfer_busy = false,
                    PendingAction::TokenCreate { .. } => self.token_busy = false,
                    PendingAction::TunnelEnable | PendingAction::TunnelDisable => {
                        self.tunnel_busy = false
                    }
                    PendingAction::HostUserCreate { .. }
                    | PendingAction::HostUserUpdate { .. }
                    | PendingAction::HostUserDelete { .. }
                    | PendingAction::HostGroupCreate { .. }
                    | PendingAction::HostGroupDelete { .. } => self.host_users_busy = false,
                    PendingAction::BackupCreate | PendingAction::BackupRestore { .. } => {
                        self.backups_busy = false
                    }
                    PendingAction::StorageRaidCreate { .. }
                    | PendingAction::StorageRaidStop { .. }
                    | PendingAction::StorageLuksFormat { .. }
                    | PendingAction::StorageLuksOpen { .. }
                    | PendingAction::StorageLuksClose { .. } => self.storage_busy = false,
                    PendingAction::PolicyRemediate { .. } => self.policies_remediating = false,
                    PendingAction::PluginCall { .. } => self.plugin_busy = false,
                    PendingAction::ProxyEnable
                    | PendingAction::ProxyDisable
                    | PendingAction::ProxyRouteSet { .. }
                    | PendingAction::ProxyRouteDelete { .. }
                    | PendingAction::ProxyIssue { .. } => self.proxy_busy = false,
                    PendingAction::ApplyReleaseUpdate { .. } => self.update_applying = false,
                    PendingAction::FleetJoinToken => self.fleet_join_busy = false,
                    _ => {}
                }
                let message = action.step_up_message();
                self.step_up = Some(StepUpDialog { action, message });
                self.step_up_code = TextEdit::new("");
                self.step_up_error = None;
                self.step_up_recovery = false;
                self.step_up_busy = false;
            }
            NetEvent::Toast { text, kind } => {
                self.toast(kind, text);
            }
            NetEvent::TerminalCreated(resp) => {
                if !self.term_sessions.iter().any(|s| s.id == resp.session_id) {
                    self.term_sessions.push(resp.info.clone());
                }
                self.term_active = Some(resp.session_id.clone());
                self.reset_terminal_buffer();
                self.term_connected = false;
                self.term_pty_sent = None;
                self.term_secure = false;
                self.term_input = TextEdit::new("");
                self.term_status = "Подключение…".into();
                self.term_gen = self.term_gen.wrapping_add(1);
                self.send(NetCmd::TerminalConnect {
                    session_id: resp.session_id,
                });
            }
            NetEvent::TerminalList(list) => {
                self.term_sessions = list.sessions;
            }
            NetEvent::TerminalConnected {
                session_id,
                generation,
            } => {
                self.term_gen = generation;
                self.term_active = Some(session_id);
                self.term_connected = true;
                self.term_pty_sent = None;
                self.term_secure = false;
                self.term_input = TextEdit::new("");
                self.term_status = "Подключено".into();
                self.flush_terminal_size();
            }
            NetEvent::TerminalOutput { generation, data } => {
                if generation == self.term_gen {
                    self.term_raw.extend_from_slice(&data);
                    if self.term_raw.len() > 256 * 1024 {
                        let cut = self.term_raw.len() - 192 * 1024;
                        self.term_raw.drain(0..cut);
                    }
                    self.term_text = sanitize_terminal(&self.term_raw, 24_000);
                    if !self.term_secure
                        && !self.term_text.is_empty()
                        && is_password_prompt(&self.term_text)
                    {
                        // A password prompt is shown: mask subsequent typing until sent.
                        self.term_secure = true;
                        self.term_input = TextEdit::new("");
                    }
                }
            }
            NetEvent::TerminalMeta { generation, stale } => {
                if generation == self.term_gen {
                    self.term_connected = true;
                    self.flush_terminal_size();
                    if stale {
                        // The server already replayed the ring before this Meta frame.
                        self.toast(
                            ToastKind::Info,
                            "Буфер терминала устарел, показаны последние 256 КиБ",
                        );
                    }
                    self.term_status = "Подключено".into();
                }
            }
            NetEvent::TerminalExit { generation, code } => {
                if generation == self.term_gen {
                    self.term_exit = Some(code);
                    self.term_connected = false;
                    self.term_input = TextEdit::new("");
                    self.term_secure = false;
                    self.term_status = format!("Процесс завершён (код {code})");
                }
            }
            NetEvent::TerminalClosed { generation } => {
                if generation == self.term_gen {
                    self.term_connected = false;
                    self.term_secure = false;
                    self.term_input = TextEdit::new("");
                    if self.term_exit.is_some() {
                        // Keep the exited tab so the output and exit code stay visible.
                        if let Some(code) = self.term_exit {
                            self.term_status = format!("Процесс завершён (код {code})");
                        }
                    } else {
                        self.term_status = "Сессия закрыта".into();
                        if let Some(id) = &self.term_active {
                            self.term_sessions.retain(|s| &s.id != id);
                        }
                        self.term_active = None;
                    }
                }
            }
            NetEvent::TerminalConnectFailed {
                session_id,
                message,
            } => {
                // Keep the tab so a transient network failure can be retried or closed explicitly.
                if self.term_active.as_deref() == Some(session_id.as_str()) {
                    self.term_connected = false;
                    self.term_status = format!("Не удалось подключиться: {message}");
                }
            }
            NetEvent::TerminalRemoved { session_id } => {
                self.term_sessions.retain(|s| s.id != session_id);
                if self.term_active.as_deref() == Some(session_id.as_str()) {
                    self.term_active = None;
                    self.reset_terminal_buffer();
                    self.term_connected = false;
                    self.term_input = TextEdit::new("");
                    self.term_status = "Сессия закрыта".into();
                }
            }
            NetEvent::TerminalReconnecting {
                generation,
                attempt,
            } => {
                if generation == self.term_gen {
                    self.term_connected = false;
                    self.term_status = format!("Переподключение… попытка {}", attempt + 1);
                }
            }
            NetEvent::TerminalProfiles(profiles) => {
                self.term_profiles = profiles;
                self.term_profiles_loaded = true;
                self.term_profiles_error = None;
                self.term_profile_busy = false;
            }
            NetEvent::TerminalProfileCreated(profile) => {
                if !self.term_profiles.iter().any(|p| p.id == profile.id) {
                    self.term_profiles.push(profile);
                }
                self.term_profiles_error = None;
                self.reset_term_profile_form();
            }
            NetEvent::TerminalProfileCreateFailed(message) => {
                self.term_profile_busy = false;
                self.term_profile_form_error = Some(message.clone());
                self.toast(
                    ToastKind::Error,
                    format!("Не удалось сохранить профиль SSH: {message}"),
                );
            }
            NetEvent::TerminalProfileDeleteFailed(message) => {
                self.term_profile_busy = false;
                self.toast(
                    ToastKind::Error,
                    format!("Не удалось удалить профиль SSH: {message}"),
                );
            }
            NetEvent::DockerContainers(r) => {
                self.docker_containers = r.containers;
                self.docker_available = r.available;
                self.docker_error = r.error;
                self.docker_loaded = true;
                // Actions (docker/compose) refresh the list; keep the selected inspector in sync.
                if self.screen == Screen::Docker
                    && let Some(id) = self.docker_selected_id.clone()
                {
                    self.request_docker_detail(id.clone());
                    if self.docker_tab == DockerTab::Stats {
                        self.request_docker_stats(id);
                    }
                }
            }
            NetEvent::DockerLogs { id, logs } => {
                self.docker_logs = Some((id, logs));
                self.docker_logs_loading = false;
            }
            NetEvent::DockerLogsFailed(message) => {
                self.docker_logs_loading = false;
                self.toast(
                    ToastKind::Error,
                    format!("Не удалось загрузить логи: {message}"),
                );
            }
            NetEvent::DockerDetail(detail) => {
                self.docker_detail = Some(detail);
                self.docker_detail_loading = false;
                self.docker_detail_error = None;
            }
            NetEvent::DockerDetailFailed(message) => {
                self.docker_detail = None;
                self.docker_detail_loading = false;
                self.docker_detail_error = Some(message);
            }
            NetEvent::DockerStats(stats) => {
                self.docker_stats = Some(stats);
                self.docker_stats_loading = false;
                self.docker_stats_error = None;
            }
            NetEvent::DockerStatsFailed(message) => {
                self.docker_stats = None;
                self.docker_stats_loading = false;
                self.docker_stats_error = Some(message);
            }
            NetEvent::DockerProjects(r) => {
                self.docker_projects = r.projects;
                self.docker_projects_loaded = true;
                self.docker_projects_error = r.error;
            }
            NetEvent::DockerComposeOutput {
                ok,
                message,
                output,
            } => {
                self.docker_compose_busy = false;
                if ok {
                    self.toast(ToastKind::Success, message.clone());
                } else {
                    self.toast(ToastKind::Error, message.clone());
                }
                self.docker_compose_output = Some((message, output));
                self.scroll_to = Some("compose-output".into());
            }
            NetEvent::NetData {
                interfaces,
                ports,
                connections,
            } => {
                self.net_interfaces = interfaces.interfaces;
                self.net_ports = ports.ports;
                self.net_connections = connections.connections;
                self.net_loaded = true;
                self.net_error = None;
            }
            NetEvent::NetTopology(r) => {
                self.net_topo_selected = self
                    .net_topo_selected
                    .take()
                    .filter(|id| r.nodes.iter().any(|node| &node.id == id));
                self.net_topology = Some(r);
                self.net_topology_error = None;
            }
            NetEvent::NetRoutes(r) => {
                self.net_routes = Some(r);
                self.net_routes_error = None;
            }
            NetEvent::NetPortsInventory(r) => {
                self.net_ports_inventory = Some(r);
                self.net_ports_error = None;
            }
            NetEvent::FirewallStatus(r) => {
                // A status event always reflects the committed/pending server state;
                // resync the draft and drop a stale preview (applying or confirming resets draft).
                if r.pending.is_none() {
                    self.fw_expiry_refresh_tx = None;
                }
                self.fw_draft = r.rules.clone();
                self.fw_preview = None;
                self.fw_form_error = None;
                self.fw_status = Some(r);
                self.fw_status_loaded = true;
                self.fw_status_error = None;
            }
            NetEvent::FirewallPreview(r) => {
                self.fw_preview = Some(r);
                self.fw_form_error = None;
                self.fw_busy = false;
                self.scroll_to = Some("fw-preview-panel".into());
            }
            NetEvent::FirewallApplied {
                tx_id,
                expires_at_ms,
            } => {
                self.fw_busy = false;
                self.fw_preview = None;
                self.fw_form_error = None;
                let short_id: String = tx_id.chars().take(8).collect();
                let deadline = ui::format_datetime_ms(expires_at_ms.min(i64::MAX as u64) as i64);
                self.toast(
                    ToastKind::Success,
                    format!("Правила применены, транзакция {short_id}. Подтвердите до {deadline}"),
                );
            }
            NetEvent::FirewallConfirmed => {
                self.fw_busy = false;
                self.fw_preview = None;
                self.fw_form_error = None;
                self.toast(ToastKind::Success, "Правила защиты портов подтверждены");
            }
            NetEvent::FirewallCancelled => {
                self.fw_busy = false;
                self.fw_preview = None;
                self.fw_form_error = None;
                self.toast(ToastKind::Info, "Изменения защиты портов отменены");
            }
            NetEvent::FirewallError(message) => {
                self.fw_busy = false;
                self.fw_form_error = Some(message.clone());
                self.toast(ToastKind::Error, message);
            }
            NetEvent::FsListed(r) => {
                let dir_changed = r.path != self.fs_path;
                let preview_gone = self
                    .fs_preview
                    .as_ref()
                    .is_some_and(|p| !r.entries.iter().any(|e| e.path == p.path));
                self.fs_roots = r.roots;
                self.fs_path = r.path;
                self.fs_parent = r.parent;
                self.fs_entries = r.entries;
                self.fs_loaded = true;
                self.fs_error = None;
                self.fs_failed_path = None;
                if dir_changed {
                    self.fs_search = None;
                    self.fs_search_query = TextEdit::new("");
                    self.fs_search_error = None;
                    self.fs_search_pending = None;
                    self.fs_search_loading = false;
                    self.fs_preview = None;
                } else if preview_gone {
                    self.fs_preview = None;
                }
            }
            NetEvent::FsRead(r) => {
                // Ignore a late preview if the user already moved to another directory.
                let parent_ok = std::path::Path::new(&r.path)
                    .parent()
                    .map(|p| p.to_string_lossy() == self.fs_path)
                    .unwrap_or(false);
                if parent_ok {
                    self.fs_preview = Some(r);
                }
            }
            NetEvent::FsSearchResults {
                root,
                query,
                response,
            } => {
                let matches = self.fs_search_pending.as_ref() == Some(&(root, query));
                if matches {
                    self.fs_search = Some(response);
                    self.fs_search_error = None;
                    self.fs_search_loading = false;
                    self.fs_search_pending = None;
                }
            }
            NetEvent::FsSearchFailed {
                root,
                query,
                message,
            } => {
                let matches = self.fs_search_pending.as_ref() == Some(&(root, query));
                if matches {
                    self.fs_search = None;
                    self.fs_search_error = Some(message);
                    self.fs_search_loading = false;
                    self.fs_search_pending = None;
                }
            }
            NetEvent::FsTrashListed(r) => {
                self.fs_trash = r.entries;
                self.fs_trash_loaded = true;
                self.fs_trash_error = None;
                self.fs_trash_loading = false;
            }
            NetEvent::FsOpResult {
                ok,
                message,
                refresh_trash,
            } => {
                self.fs_busy = false;
                if ok {
                    self.toast(ToastKind::Success, message);
                } else {
                    self.toast(ToastKind::Error, message);
                }
                self.send(NetCmd::FsList {
                    path: self.fs_path.clone(),
                    hidden: self.fs_hidden,
                });
                if refresh_trash {
                    self.fs_trash_loading = true;
                    self.send(NetCmd::TrashList);
                }
            }
            NetEvent::FsDownloaded {
                path,
                local_path,
                bytes,
            } => {
                self.fs_transfer_busy = false;
                self.toast(
                    ToastKind::Success,
                    format!("Скачано: {local_path} ({bytes} байт)"),
                );
                let _ = path;
            }
            NetEvent::FsDownloadFailed { path, message } => {
                self.fs_transfer_busy = false;
                self.toast(
                    ToastKind::Error,
                    format!("Не удалось скачать {path}: {message}"),
                );
            }
            NetEvent::FsUploaded { remote_path, entry } => {
                self.fs_transfer_busy = false;
                let _ = remote_path;
                self.toast(
                    ToastKind::Success,
                    format!("Загружено: {} ({} байт)", entry.path, entry.size),
                );
                self.send(NetCmd::FsList {
                    path: self.fs_path.clone(),
                    hidden: self.fs_hidden,
                });
            }
            NetEvent::FsUploadFailed {
                remote_path,
                message,
            } => {
                self.fs_transfer_busy = false;
                self.toast(
                    ToastKind::Error,
                    format!("Не удалось загрузить {remote_path}: {message}"),
                );
            }
            NetEvent::ApiTokens(tokens) => {
                self.api_tokens = tokens;
                self.api_tokens_loaded = true;
                self.api_tokens_error = None;
            }
            NetEvent::ApiTokensFailed(message) => {
                self.api_tokens_loaded = true;
                self.api_tokens_error = Some(message);
            }
            NetEvent::ApiTokenCreated(created) => {
                self.token_busy = false;
                self.token_form_error = None;
                self.token_name = TextEdit::new("");
                self.token_scopes = TextEdit::new("");
                self.token_projects = TextEdit::new("");
                self.token_elevated = false;
                self.token_created = Some(created);
                self.toast(
                    ToastKind::Success,
                    "API-токен создан: секрет показан один раз".to_string(),
                );
            }
            NetEvent::ApiTokenFailed(message) => {
                self.token_busy = false;
                self.token_form_error = Some(message.clone());
                self.toast(ToastKind::Error, message);
            }
            NetEvent::TunnelStatus(status) => {
                self.tunnel_loaded = true;
                self.tunnel_error = None;
                self.tunnel_busy = false;
                self.tunnel_status = Some(status);
            }
            NetEvent::TunnelFailed(message) => {
                self.tunnel_busy = false;
                self.tunnel_loaded = true;
                self.tunnel_error = Some(message.clone());
                self.toast(ToastKind::Error, message);
            }
            NetEvent::HostUsers(response) => {
                self.host_users = Some(response);
                self.host_users_loaded = true;
                self.host_users_loading = false;
                self.host_users_error = None;
            }
            NetEvent::HostUsersFailed(message) => {
                self.host_users_loaded = true;
                self.host_users_loading = false;
                self.host_users_error = Some(message);
            }
            NetEvent::HostUserActionDone(_) => {
                self.host_users_busy = false;
                self.host_users_form_error = None;
                self.host_user_new_name = TextEdit::new("");
                self.host_user_new_groups = TextEdit::new("");
                self.host_group_new_name = TextEdit::new("");
                self.host_user_edit = None;
                self.host_user_edit_shell = TextEdit::new("");
                self.host_user_edit_groups = TextEdit::new("");
            }
            NetEvent::HostUserActionFailed(message) => {
                self.host_users_busy = false;
                self.host_users_form_error = Some(message.clone());
                self.toast(ToastKind::Error, message);
            }
            NetEvent::Backups(list) => {
                self.backups = Some(list);
                self.backups_loaded = true;
                self.backups_loading = false;
                self.backups_error = None;
            }
            NetEvent::BackupsFailed(message) => {
                self.backups_loaded = true;
                self.backups_loading = false;
                self.backups_error = Some(message);
            }
            NetEvent::BackupActionDone(message) => {
                self.backups_busy = false;
                self.backup_notice = Some(message.clone());
                self.toast(ToastKind::Success, message);
            }
            NetEvent::BackupActionFailed(message) => {
                self.backups_busy = false;
                self.backup_notice = Some(message.clone());
                self.toast(ToastKind::Error, message);
            }
            NetEvent::BackupVerifyDone(resp) => {
                self.backups_busy = false;
                if resp.ok {
                    let text = format!(
                        "Архив {} исправен: файлов {}, sha256 {}",
                        resp.id,
                        resp.entries.len(),
                        resp.sha256
                    );
                    self.backup_notice = Some(text.clone());
                    self.toast(ToastKind::Success, text);
                } else {
                    let text = format!(
                        "Архив {} повреждён: {}",
                        resp.id,
                        resp.error.unwrap_or_else(|| "неизвестная ошибка".into())
                    );
                    self.backup_notice = Some(text.clone());
                    self.toast(ToastKind::Error, text);
                }
            }
            NetEvent::Policies(list) => {
                self.policies = list.policies;
                self.policies_loaded = true;
                self.policies_loading = false;
                self.policies_error = None;
            }
            NetEvent::PoliciesFailed(message) => {
                self.policies_loaded = true;
                self.policies_loading = false;
                self.policies_error = Some(message);
            }
            NetEvent::PolicyActionDone(message) => {
                self.policy_busy = false;
                let was_creating = self.policy_creating;
                self.policy_creating = false;
                self.policy_notice = Some(message.clone());
                if was_creating {
                    self.policy_form_open = false;
                    self.policy_new_error = None;
                    self.policy_new_name = TextEdit::new("");
                    self.policy_new_target = TextEdit::new("");
                }
                self.toast(ToastKind::Success, message);
            }
            NetEvent::PolicyActionFailed(message) => {
                self.policy_busy = false;
                if self.policy_creating {
                    self.policy_form_open = true;
                    self.policy_new_error = Some(message.clone());
                }
                self.policy_creating = false;
                self.policy_notice = Some(message.clone());
                self.toast(ToastKind::Error, message);
            }
            NetEvent::PolicyEvaluated(report) => {
                self.policies_evaluating = false;
                let summary = format!(
                    "Проверено: {} · ok: {} · дрейф: {} · ошибок: {} · пропущено: {}",
                    report.total, report.ok, report.drift, report.errors, report.skipped
                );
                self.policy_notice = Some(summary.clone());
                let has_issues = report.drift > 0 || report.errors > 0;
                self.policy_report = Some(report);
                self.toast(
                    if has_issues {
                        ToastKind::Error
                    } else {
                        ToastKind::Success
                    },
                    summary,
                );
            }
            NetEvent::PolicyEvaluateFailed(message) => {
                self.policies_evaluating = false;
                self.policy_notice = Some(message.clone());
                self.toast(ToastKind::Error, message);
            }
            NetEvent::PolicyRemediated(response) => {
                self.policies_remediating = false;
                let summary = format!(
                    "Исправлено: {} · пропущено: {} · не поддерживается: {} · ошибок: {}",
                    response.remediated, response.skipped, response.unsupported, response.errors
                );
                self.policy_notice = Some(summary.clone());
                let kind = if response.errors > 0 || response.unsupported > 0 {
                    ToastKind::Error
                } else if response.remediated > 0 {
                    ToastKind::Success
                } else {
                    ToastKind::Info
                };
                self.policy_remediation = Some(response);
                self.toast(kind, summary);
            }
            NetEvent::PolicyRemediateFailed(message) => {
                self.policies_remediating = false;
                self.policy_notice = Some(message.clone());
                self.toast(ToastKind::Error, message);
            }
            NetEvent::Plugins(list) => {
                self.plugins = Some(list);
                self.plugins_loaded = true;
                self.plugins_loading = false;
                self.plugins_error = None;
            }
            NetEvent::PluginsFailed(message) => {
                self.plugins_loaded = true;
                self.plugins_loading = false;
                self.plugins_error = Some(message);
            }
            NetEvent::PluginCalled(response) => {
                self.plugin_busy = false;
                self.plugin_call_error = None;
                let pretty = serde_json::to_string_pretty(&response.result)
                    .unwrap_or_else(|_| response.result.to_string());
                self.plugin_result = Some(pretty);
                self.toast(
                    ToastKind::Success,
                    format!("Плагин {}.{} ответил", response.plugin, response.method),
                );
            }
            NetEvent::PluginCallFailed(message) => {
                self.plugin_busy = false;
                self.plugin_call_error = Some(message.clone());
                self.toast(ToastKind::Error, message);
            }
            NetEvent::ProxyStatus(status) => {
                self.proxy_status = Some(status);
                self.proxy_loaded = true;
                self.proxy_loading = false;
                self.proxy_error = None;
            }
            NetEvent::ProxyFailed(message) => {
                self.proxy_loading = false;
                self.proxy_loaded = true;
                self.proxy_busy = false;
                self.proxy_error = Some(message.clone());
                self.proxy_notice = Some(message.clone());
                self.toast(ToastKind::Error, message);
            }
            NetEvent::ProxyActionDone(message) => {
                self.proxy_busy = false;
                self.proxy_notice = Some(message.clone());
                self.proxy_domain = TextEdit::new("");
                self.proxy_upstream = TextEdit::new("");
                self.proxy_form_error = None;
                self.toast(ToastKind::Success, message);
            }
            NetEvent::StorageActionDone(message) => {
                self.storage_busy = false;
                self.storage_form = None;
                self.storage_form_error = None;
                self.storage_passphrase = TextEdit::new("");
                self.storage_notice = Some(message.clone());
                self.toast(ToastKind::Success, message);
            }
            NetEvent::StorageActionFailed(message) => {
                self.storage_busy = false;
                self.storage_notice = Some(message.clone());
                if self.storage_form.is_some() {
                    self.storage_form_error = Some(message.clone());
                }
                self.toast(ToastKind::Error, message);
            }
            NetEvent::DisksListed(r) => {
                self.disks = Some(r);
                self.disks_loaded = true;
                self.disks_error = None;
                self.disks_loading = false;
            }
            NetEvent::ServicesListed(r) => {
                if r.scope == self.services_scope {
                    if r.error.is_some() {
                        self.services.clear();
                    } else {
                        self.services = r.services;
                    }
                    self.services_error = r.error;
                    self.services_loaded = true;
                }
            }
            NetEvent::ServiceDetail(detail) => {
                let selected = self
                    .service_selected
                    .as_ref()
                    .is_some_and(|(name, scope)| name == &detail.name && scope == &detail.scope);
                if selected {
                    self.service_detail = Some(detail);
                    self.service_detail_loading = false;
                    self.service_detail_error = None;
                }
            }
            NetEvent::ServiceDetailFailed {
                name,
                scope,
                message,
            } => {
                let selected = self
                    .service_selected
                    .as_ref()
                    .is_some_and(|(n, sc)| n == &name && sc == &scope);
                if selected {
                    self.service_detail = None;
                    self.service_detail_loading = false;
                    self.service_detail_error = Some(message);
                }
            }
            NetEvent::ServiceLogs { name, scope, logs } => {
                let target = self
                    .service_logs_target
                    .as_ref()
                    .is_some_and(|(n, sc)| n == &name && sc == &scope);
                if target {
                    self.services_logs = Some((name, logs));
                    self.service_logs_loading = false;
                    self.service_logs_error = None;
                }
            }
            NetEvent::ServiceLogsFailed {
                name,
                scope,
                message,
            } => {
                let target = self
                    .service_logs_target
                    .as_ref()
                    .is_some_and(|(n, sc)| n == &name && sc == &scope);
                if target {
                    self.service_logs_loading = false;
                    self.service_logs_error = Some(message);
                }
            }
            NetEvent::ServiceActionFinished { name, scope } => {
                if self
                    .service_selected
                    .as_ref()
                    .is_some_and(|(n, sc)| n == &name && sc == &scope)
                {
                    self.service_detail_loading = false;
                }
                self.service_busy = false;
            }
            NetEvent::ResourcesData(r) => {
                self.resources = Some(r);
                self.resources_loaded = true;
                self.resources_error = None;
            }
            NetEvent::FleetNodes(nodes) => {
                if self
                    .fleet_selected
                    .as_ref()
                    .is_some_and(|id| !nodes.iter().any(|n| &n.id == id))
                {
                    self.fleet_selected = None;
                    self.fleet_probe = None;
                    self.fleet_probe_error = None;
                    self.fleet_history = None;
                    self.fleet_history_busy = false;
                    self.fleet_history_error = None;
                }
                let active_missing = self
                    .active_node
                    .as_ref()
                    .is_some_and(|id| !nodes.iter().any(|n| &n.id == id));
                self.fleet_nodes = nodes;
                self.fleet_loaded = true;
                self.fleet_error = None;
                if active_missing {
                    self.switch_active_node(None);
                }
            }
            NetEvent::FleetNodesFailed(message) => {
                self.fleet_loaded = true;
                self.fleet_error = Some(message);
            }
            NetEvent::FleetJoinToken { token, expires_at } => {
                self.fleet_join_token = Some((token, expires_at));
                self.fleet_join_busy = false;
                self.fleet_join_error = None;
            }
            NetEvent::FleetActionFailed(message) => {
                let was_join = self.fleet_join_busy;
                self.fleet_join_busy = false;
                if was_join {
                    self.fleet_join_error = Some(message);
                } else {
                    self.toast(ToastKind::Error, message);
                }
            }
            NetEvent::FleetProbe(probe) => {
                if self.fleet_selected.as_deref() == Some(probe.node_id.as_str())
                    || self.fleet_selected.is_none()
                {
                    self.fleet_selected = Some(probe.node_id.clone());
                    self.fleet_probe = Some(probe);
                    self.fleet_probe_busy = false;
                    self.fleet_probe_error = None;
                }
            }
            NetEvent::FleetProbeFailed { node_id, message } => {
                if self.fleet_selected.as_deref() == Some(node_id.as_str()) {
                    self.fleet_probe_busy = false;
                    self.fleet_probe_error = Some(message);
                }
            }
            NetEvent::FleetHistory(history) => {
                if self.fleet_selected.as_deref() == Some(history.node_id.as_str()) {
                    self.fleet_history = Some(history);
                    self.fleet_history_busy = false;
                    self.fleet_history_error = None;
                }
            }
            NetEvent::FleetHistoryFailed { node_id, message } => {
                if self.fleet_selected.as_deref() == Some(node_id.as_str()) {
                    self.fleet_history_busy = false;
                    self.fleet_history_error = Some(message);
                }
            }
            NetEvent::OpsError { target, message } => {
                if let Some(path) = target.strip_prefix("files:") {
                    self.fs_error = Some(message);
                    self.fs_failed_path = Some(path.to_string());
                    self.fs_loaded = true;
                } else if let Some(scope) = target.strip_prefix("services:") {
                    if scope == self.services_scope {
                        self.services.clear();
                        self.services_error = Some(message);
                        self.services_loaded = true;
                    }
                } else {
                    match target.as_str() {
                        "docker" => {
                            self.docker_loaded = true;
                            self.docker_available = false;
                            self.docker_error = Some(message);
                        }
                        "net" => {
                            self.net_error = Some(message);
                            self.net_loaded = true;
                        }
                        "services" => {
                            self.services.clear();
                            self.services_error = Some(message);
                            self.services_loaded = true;
                        }
                        "docker-compose" => {
                            self.docker_projects_loaded = true;
                            self.docker_projects_error = Some(message.clone());
                            self.toast(
                                ToastKind::Error,
                                format!("Не удалось загрузить compose-проекты: {message}"),
                            );
                        }
                        "trash" => {
                            self.fs_trash_loaded = true;
                            self.fs_trash_error = Some(message.clone());
                            self.fs_trash_loading = false;
                            self.toast(
                                ToastKind::Error,
                                format!("Не удалось загрузить корзину: {message}"),
                            );
                        }
                        "disks" => {
                            self.disks_loaded = true;
                            self.disks_error = Some(message.clone());
                            self.disks_loading = false;
                            self.toast(
                                ToastKind::Error,
                                format!("Не удалось загрузить диски: {message}"),
                            );
                        }
                        "fs-search" => {
                            self.fs_search = None;
                            self.fs_search_error = Some(message.clone());
                            self.fs_search_loading = false;
                            self.fs_search_pending = None;
                        }
                        "net-topology" => {
                            self.net_topology_error = Some(message.clone());
                            self.toast(
                                ToastKind::Error,
                                format!("Не удалось загрузить топологию: {message}"),
                            );
                        }
                        "net-routes" => {
                            self.net_routes_error = Some(message.clone());
                            self.toast(
                                ToastKind::Error,
                                format!("Не удалось загрузить маршруты: {message}"),
                            );
                        }
                        "net-ports" => {
                            self.net_ports_error = Some(message.clone());
                            self.toast(
                                ToastKind::Error,
                                format!("Не удалось загрузить порты: {message}"),
                            );
                        }
                        "net-firewall" => {
                            self.fw_status_loaded = true;
                            self.fw_status_error = Some(message);
                        }
                        "resources" => {
                            self.resources_error = Some(message);
                            self.resources_loaded = true;
                        }
                        "term-profiles" => {
                            self.term_profiles_loaded = true;
                            self.term_profiles_error = Some(message);
                            self.term_profile_busy = false;
                        }
                        _ => {}
                    }
                }
            }
            NetEvent::FsReadFailed(message) => {
                self.fs_preview = None;
                self.toast(
                    ToastKind::Error,
                    format!("Не удалось открыть файл: {message}"),
                );
            }
            NetEvent::PasswordChanged => {
                self.sec_current_pw = TextEdit::new("");
                self.sec_new_pw = TextEdit::new("");
                self.sec_error = None;
                self.sec_pw_busy = false;
                self.pair_code = None;
                self.pair_code_at = 0.0;
            }
            NetEvent::ChangePasswordFailed(message) => {
                self.sec_pw_busy = false;
                let text = if message.contains("неверный логин или пароль") {
                    "Текущий пароль указан неверно".to_string()
                } else {
                    ui::capitalize_first(&message)
                };
                self.sec_error = Some(text);
            }
            NetEvent::PairCodeCleared => {
                self.pair_code = None;
                self.pair_code_at = 0.0;
            }
            NetEvent::StepUpSucceeded => {
                self.step_up = None;
                self.step_up_error = None;
                self.step_up_code = TextEdit::new("");
                self.step_up_busy = false;
                self.toast(ToastKind::Success, "Личность подтверждена");
            }
            NetEvent::StepUpFailed(message) => {
                self.step_up_busy = false;
                if let Some(dialog) = &self.step_up {
                    match &dialog.action {
                        PendingAction::ServiceAction { .. } => self.service_busy = false,
                        PendingAction::FsDelete { .. }
                        | PendingAction::FsMkdir { .. }
                        | PendingAction::FsRename { .. }
                        | PendingAction::FsMove { .. }
                        | PendingAction::FsCopy { .. }
                        | PendingAction::TrashRestore { .. }
                        | PendingAction::TrashDelete { .. }
                        | PendingAction::TrashEmpty => self.fs_busy = false,
                        PendingAction::FsUpload { .. } => self.fs_transfer_busy = false,
                        PendingAction::TokenCreate { .. } => self.token_busy = false,
                        PendingAction::TunnelEnable | PendingAction::TunnelDisable => {
                            self.tunnel_busy = false
                        }
                        PendingAction::HostUserCreate { .. }
                        | PendingAction::HostUserUpdate { .. }
                        | PendingAction::HostUserDelete { .. }
                        | PendingAction::HostGroupCreate { .. }
                        | PendingAction::HostGroupDelete { .. } => self.host_users_busy = false,
                        PendingAction::BackupCreate | PendingAction::BackupRestore { .. } => {
                            self.backups_busy = false
                        }
                        PendingAction::StorageRaidCreate { .. }
                        | PendingAction::StorageRaidStop { .. }
                        | PendingAction::StorageLuksFormat { .. }
                        | PendingAction::StorageLuksOpen { .. }
                        | PendingAction::StorageLuksClose { .. } => self.storage_busy = false,
                        PendingAction::PolicyRemediate { .. } => self.policies_remediating = false,
                        PendingAction::PluginCall { .. } => self.plugin_busy = false,
                        PendingAction::ProxyEnable
                        | PendingAction::ProxyDisable
                        | PendingAction::ProxyRouteSet { .. }
                        | PendingAction::ProxyRouteDelete { .. }
                        | PendingAction::ProxyIssue { .. } => self.proxy_busy = false,
                        PendingAction::ApplyReleaseUpdate { .. } => self.update_applying = false,
                        PendingAction::FleetJoinToken => self.fleet_join_busy = false,
                        _ => {}
                    }
                }
                self.step_up_error = Some(ui::capitalize_first(&message));
            }
            NetEvent::Users(users) => {
                self.users = users;
                self.users_loaded = true;
                self.users_error = None;
            }
            NetEvent::UsersFailed(message) => {
                self.users_loaded = true;
                self.users_error = Some(message);
            }
            NetEvent::StackCatalog { templates, stacks } => {
                self.stack_templates = templates;
                self.stacks = stacks;
                self.stack_catalog_loaded = true;
                self.stack_catalog_error = None;
            }
            NetEvent::StackCatalogFailed(message) => {
                self.stack_catalog_loaded = true;
                self.stack_catalog_error = Some(message);
            }
            NetEvent::Journal(resp) => {
                self.journal_loading = false;
                self.journal_loaded = true;
                self.journal_scope = resp.scope;
                self.journal_error = resp.error;
                self.journal_logs = Some(resp.logs);
            }
            NetEvent::JournalFailed(message) => {
                self.journal_loading = false;
                self.journal_loaded = true;
                self.journal_error = Some(message);
            }
            NetEvent::PackagesListed(resp) => {
                self.packages = Some(resp);
                self.packages_loaded = true;
                self.packages_loading = false;
                self.packages_error = None;
            }
            NetEvent::PackagesListFailed(message) => {
                self.packages_loaded = true;
                self.packages_loading = false;
                self.packages_error = Some(message);
            }
            NetEvent::PackagesUpgradeDone(resp) => {
                self.packages_busy = false;
                if resp.ok {
                    self.toast(ToastKind::Success, resp.message.clone());
                } else {
                    self.toast(ToastKind::Error, resp.message.clone());
                }
                self.packages_output = Some(resp);
            }
            NetEvent::Teams(teams) => {
                self.teams = teams;
                self.teams_loaded = true;
                self.teams_error = None;
            }
            NetEvent::TeamsFailed(message) => {
                self.teams_loaded = true;
                self.teams_error = Some(message);
            }
            NetEvent::ServerInfo(info) => {
                self.info = Some(info);
            }
            NetEvent::NotifyStatus(status) => {
                self.notify_status = Some(status);
                self.notify_loaded = true;
                self.notify_error = None;
            }
            NetEvent::NotifyStatusFailed(message) => {
                self.notify_loaded = true;
                self.notify_error = Some(message);
            }
            NetEvent::NotifyTestDone(resp) => {
                self.notify_testing = false;
                let all_ok = resp.results.iter().all(|r| r.ok);
                if all_ok {
                    self.toast(ToastKind::Success, "Тестовый webhook доставлен");
                } else {
                    self.toast(ToastKind::Error, "Не все webhook-и приняли тест");
                }
                self.notify_test_results = Some(resp);
                self.request_screen_data(Screen::Settings, false);
            }
            NetEvent::NotifyTestFailed(message) => {
                self.notify_testing = false;
                self.notify_error = Some(message.clone());
                self.toast(
                    ToastKind::Error,
                    format!("Тест webhook не выполнен: {message}"),
                );
            }
            NetEvent::UpdateCheckStarted => {
                self.update_checking = true;
                self.update_applying = false;
                self.update_ready = None;
                self.update_status = Some("Проверяем обновления…".into());
            }
            NetEvent::UpdateStatus(text) => {
                self.update_checking = false;
                self.update_status = Some(text);
            }
            NetEvent::UpdateReady { version, path } => {
                self.update_ready = Some((version, path));
                self.update_checking = false;
            }
            NetEvent::UpdateCleared => {
                self.update_ready = None;
            }
            NetEvent::UpdateApplying => {
                self.update_applying = true;
                self.update_checking = false;
                self.update_apply = true;
            }
            NetEvent::UpdateApplyFailed(message) => {
                self.update_applying = false;
                self.update_apply = false;
                self.update_status = Some(format!("Не удалось запустить обновление: {message}"));
                self.toast(ToastKind::Error, message);
            }
            NetEvent::ServerUpdateStatus(status) => {
                self.server_update = Some(status);
            }
            NetEvent::ServerUpdateApplying(message) => {
                self.update_applying = true;
                self.update_apply = false;
                self.update_status = Some(message.clone());
                self.toast(ToastKind::Info, message);
            }
        }
    }
}

impl Default for AppState {
    fn default() -> Self {
        Self::new()
    }
}

/// Global keyboard shortcuts: Ctrl/Cmd+K toggles the command palette, Ctrl/Cmd+1..0 switch
/// sections, arrows/Enter drive the palette and Escape closes the top layer (palette, confirm,
/// step-up).
pub fn on_key(s: &mut AppState, ev: &KeyEvent, _tx: &mut Tx) -> bool {
    if (ev.mods.cmd || ev.mods.ctrl)
        && let Key::Command(c) = ev.key
        && (c == 'k' || c == 'K')
        && s.user.is_some()
        && s.confirm.is_none()
        && s.step_up.is_none()
    {
        s.toggle_palette();
        return true;
    }
    if matches!(ev.key, Key::Escape) {
        if s.palette_open {
            s.close_palette();
            return true;
        }
        if s.confirm.is_some() {
            s.confirm = None;
            return true;
        }
        if s.step_up.is_some() && !s.step_up_busy {
            s.cancel_step_up();
            return true;
        }
        if s.mobile_nav_open {
            s.mobile_nav_open = false;
            return true;
        }
    }
    if matches!(ev.key, Key::Escape)
        && s.term_profile_form_open
        && s.screen == Screen::Terminal
        && s.confirm.is_none()
        && s.step_up.is_none()
    {
        close_term_profiles(s);
        return true;
    }
    if s.palette_open && s.user.is_some() && s.confirm.is_none() && s.step_up.is_none() {
        match ev.key {
            Key::Up => {
                s.palette_move(-1);
                return true;
            }
            Key::Down => {
                s.palette_move(1);
                return true;
            }
            Key::Enter => {
                s.palette_execute();
                return true;
            }
            _ => {}
        }
    }
    if (ev.mods.cmd || ev.mods.ctrl)
        && let Key::Command(c) = ev.key
        && s.user.is_some()
        && s.confirm.is_none()
        && s.step_up.is_none()
    {
        let screen = match c {
            '1' => Screen::Overview,
            's' | 'S' => Screen::Servers,
            'l' | 'L' => Screen::Logs,
            'p' | 'P' => Screen::Packages,
            'u' | 'U' => Screen::HostUsers,
            'd' | 'D' => Screen::Policies,
            '2' => Screen::Monitor,
            '3' => Screen::Terminal,
            '4' => Screen::Docker,
            '5' => Screen::Services,
            '6' => Screen::Network,
            '7' => Screen::Files,
            '8' => Screen::Resources,
            '9' => Screen::Security,
            '0' => Screen::Settings,
            _ => return false,
        };
        if !s.screen_available(screen) {
            return false;
        }
        s.open_screen(screen);
        return true;
    }
    false
}

/// Onboarding step 1: validate address/fingerprint and verify the server via `CheckServer`,
/// or complete a pairing code. Enter in any field of the step triggers this.
pub fn connect_next(s: &mut AppState) {
    if s.busy {
        return;
    }
    #[cfg(target_arch = "wasm32")]
    {
        connect_next_web(s);
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        connect_next_native(s);
    }
}

#[cfg(target_arch = "wasm32")]
fn connect_next_web(s: &mut AppState) {
    let origin = crate::net::web_origin();
    let norm = crate::net::normalize_base_url(&origin).unwrap_or(origin);
    s.base_url = TextEdit::new(norm.clone());
    s.pin = TextEdit::new("");
    s.login_error = None;
    if s.pair_mode {
        let code = s.pair_input.text.trim().to_string();
        if code.is_empty() {
            s.login_error = Some("Введите код сопряжения".into());
            return;
        }
        s.busy = true;
        s.send(NetCmd::PairComplete {
            base_url: norm,
            pin: String::new(),
            code,
            device_name: s.device_name.text.trim().to_string(),
            profile: s.active_profile_id.clone(),
        });
    } else {
        s.stage = LoginStage::Password;
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn connect_next_native(s: &mut AppState) {
    let url = s.base_url.text.trim().to_string();
    let norm = match crate::net::normalize_base_url(&url) {
        Ok(n) => n,
        Err(e) => {
            s.login_error = Some(ui::capitalize_first(&e));
            return;
        }
    };
    let pin = s.pin.text.trim().to_lowercase();
    if pin.len() != 64 || !pin.chars().all(|c| c.is_ascii_hexdigit()) {
        s.login_error = Some("Отпечаток должен состоять из 64 шестнадцатеричных символов".into());
        return;
    }
    s.base_url = TextEdit::new(norm.clone());
    s.pin = TextEdit::new(pin.clone());
    s.login_error = None;
    if s.pair_mode {
        let code = s.pair_input.text.trim().to_string();
        if code.is_empty() {
            s.login_error = Some("Введите код сопряжения".into());
            return;
        }
        s.busy = true;
        s.send(NetCmd::PairComplete {
            base_url: norm,
            pin,
            code,
            device_name: s.device_name.text.trim().to_string(),
            profile: s.active_profile_id.clone(),
        });
    } else {
        s.busy = true;
        s.send(NetCmd::CheckServer {
            base_url: norm,
            pin,
        });
    }
}

/// Onboarding step 2: verify the password on the server and request an MFA ticket.
pub fn password_next(s: &mut AppState) {
    if s.busy {
        return;
    }
    if s.password.text.is_empty() {
        s.login_error = Some("Введите пароль".into());
        return;
    }
    s.login_error = None;
    s.busy = true;
    s.send(NetCmd::BeginLogin {
        base_url: s.base_url.text.trim().to_string(),
        pin: s.pin.text.trim().to_lowercase(),
        password: s.password.text.clone(),
        profile: s.active_profile_id.clone(),
    });
}

/// Onboarding step 3: submit TOTP/recovery code with the pending MFA ticket.
pub fn submit_login(s: &mut AppState) {
    if s.busy {
        return;
    }
    let code = s.code.text.trim().to_string();
    if code.is_empty() {
        s.login_error = Some(
            if s.method == LoginMethod::Recovery {
                "Введите резервный код"
            } else {
                "Введите код из приложения"
            }
            .into(),
        );
        return;
    }
    s.login_error = None;
    s.busy = true;
    s.send(NetCmd::CompleteLogin {
        method: if s.method == LoginMethod::Recovery {
            MfaMethod::Recovery
        } else {
            MfaMethod::Totp
        },
        code,
        device_name: s.device_name.text.trim().to_string(),
    });
}

/// Security screen: validate and send a password change; errors stay inline in the section.
pub fn submit_password_change(s: &mut AppState) {
    if s.sec_pw_busy {
        return;
    }
    let cur = s.sec_current_pw.text.clone();
    let new = s.sec_new_pw.text.clone();
    if cur.is_empty() || new.is_empty() {
        s.sec_error = Some("Заполните оба поля пароля".into());
        return;
    }
    if new == cur {
        s.sec_error = Some("Новый пароль должен отличаться от текущего".into());
        return;
    }
    if new.chars().count() < 12 {
        s.sec_error = Some("Новый пароль должен быть не короче 12 символов".into());
        return;
    }
    s.sec_error = None;
    s.sec_pw_busy = true;
    s.send(NetCmd::ChangePassword {
        current: cur,
        new_password: new,
    });
}

/// Switch the terminal to `session_id` and start a fresh connection.
pub fn terminal_connect(s: &mut AppState, session_id: String) {
    s.term_active = Some(session_id.clone());
    s.term_raw.clear();
    s.term_text.clear();
    s.term_exit = None;
    s.term_connected = false;
    s.term_pty_sent = None;
    s.term_secure = false;
    s.term_input = TextEdit::new("");
    s.term_status = "Подключение…".into();
    s.term_gen = s.term_gen.wrapping_add(1);
    s.send(NetCmd::TerminalConnect { session_id });
}

fn service_scope_label(scope: &str) -> &'static str {
    match scope {
        "user" => "пользовательская",
        "system" => "системная",
        _ => "служба",
    }
}

fn bind_addr_hint(addr: &str, port: u16) -> String {
    if addr.contains(':') && !addr.starts_with('[') {
        format!("[{addr}]:{port}")
    } else {
        format!("{addr}:{port}")
    }
}

/// Open a new terminal session: a local shell, or SSH when `ssh_profile` is set.
pub fn open_term_session(s: &mut AppState, ssh_profile: Option<String>) {
    let (cols, rows) = s.term_pty_desired.unwrap_or((120, 32));
    s.send(NetCmd::TerminalCreate {
        cols,
        rows,
        ssh_profile,
    });
}

/// Open the SSH profiles manager and refresh the list.
pub fn open_term_profiles(s: &mut AppState) {
    s.term_profile_form_open = true;
    s.term_profile_add_open = false;
    s.term_profile_form_error = None;
    s.refresh_term_profiles();
}

/// Show the add-profile form inside the SSH profiles manager.
pub fn open_term_profile_add(s: &mut AppState) {
    s.term_profile_add_open = true;
    s.term_profile_form_error = None;
}

/// Return from the add-profile form to the saved profiles list.
pub fn close_term_profile_add(s: &mut AppState) {
    if s.term_profile_busy {
        return;
    }
    s.term_profile_add_open = false;
    s.term_profile_form_error = None;
}

/// Retry loading saved SSH profiles from the manager error state.
pub fn refresh_term_profiles(s: &mut AppState) {
    s.refresh_term_profiles();
}

/// Close the SSH profiles manager.
pub fn close_term_profiles(s: &mut AppState) {
    s.term_profile_form_open = false;
    s.term_profile_add_open = false;
    s.term_profile_form_error = None;
}

/// Toggle raw interactive TTY capture; focus moves to the console or back to line input.
pub fn toggle_term_tty(s: &mut AppState) {
    s.term_tty_mode = !s.term_tty_mode;
    s.term_focus_pending = true;
}

/// Start an SSH session from a saved profile and close the manager.
pub fn connect_term_profile(s: &mut AppState, profile_id: String) {
    s.term_profile_form_open = false;
    s.term_profile_add_open = false;
    s.term_profile_form_error = None;
    open_term_session(s, Some(profile_id));
}

/// Delete a saved SSH profile; the worker refreshes the list and clears busy afterwards.
pub fn delete_term_profile(s: &mut AppState, profile_id: String) {
    if s.term_profile_busy {
        return;
    }
    s.term_profile_busy = true;
    s.term_profile_form_error = None;
    s.send(NetCmd::TerminalProfileDelete { id: profile_id });
}

/// Validate the SSH profile add form and build the `terminal.profiles.create` request.
/// Mirrors the server rules so obvious mistakes are reported before the RPC.
pub fn profile_form_request(
    name: &str,
    host: &str,
    port: &str,
    user: &str,
    key_path: &str,
) -> Result<SshProfileCreateRequest, String> {
    let name = name.trim();
    if name.is_empty() {
        return Err("Введите имя профиля".into());
    }
    if name.chars().count() > 64 {
        return Err("Имя профиля: не больше 64 символов".into());
    }
    if name
        .chars()
        .any(|c| c.is_control() || (c.is_whitespace() && c != ' '))
    {
        return Err("Имя профиля: без переводов строк и табуляции".into());
    }
    let host = host.trim();
    if host.is_empty() {
        return Err("Введите хост или IP-адрес".into());
    }
    if !valid_profile_host(host) {
        return Err("Хост: имя хоста или IP-адрес без пробелов".into());
    }
    let port_num: u16 = port
        .trim()
        .parse()
        .map_err(|_| "Порт: число от 1 до 65535".to_string())?;
    if port_num == 0 {
        return Err("Порт: число от 1 до 65535".into());
    }
    let user = user.trim();
    if user.is_empty() {
        return Err("Введите пользователя SSH".into());
    }
    if !valid_profile_user(user) {
        return Err("Пользователь: латиница, цифры и . _ -, до 32 символов".into());
    }
    let key = key_path.trim();
    let key = if key.is_empty() {
        None
    } else {
        if key.len() > 4096 {
            return Err("Путь к ключу: не длиннее 4096 символов".into());
        }
        if key.chars().any(forbidden_key_path_char) {
            return Err("Путь к ключу содержит недопустимые символы".into());
        }
        if !key.starts_with('/') {
            return Err(
                "Путь к ключу должен быть абсолютным, например /home/admin/.ssh/id_ed25519".into(),
            );
        }
        Some(key.to_string())
    };
    Ok(SshProfileCreateRequest {
        name: name.to_string(),
        host: host.to_string(),
        port: port_num,
        user: user.to_string(),
        key_path: key,
    })
}

fn valid_profile_host(host: &str) -> bool {
    if host.is_empty()
        || host.len() > 254
        || host.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return false;
    }
    if host.parse::<std::net::Ipv4Addr>().is_ok() || host.parse::<std::net::Ipv6Addr>().is_ok() {
        return true;
    }
    let trimmed = host.strip_suffix('.').unwrap_or(host);
    if trimmed.is_empty() || trimmed.len() > 253 {
        return false;
    }
    if trimmed.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
        return false;
    }
    trimmed.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    })
}

fn valid_profile_user(user: &str) -> bool {
    !user.is_empty()
        && user.len() <= 32
        && !user.starts_with('-')
        && user
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn forbidden_key_path_char(c: char) -> bool {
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
}

/// Validate and submit the add-profile form.
pub fn submit_term_profile(s: &mut AppState) {
    if s.term_profile_busy {
        return;
    }
    match profile_form_request(
        &s.term_new_name.text,
        &s.term_new_host.text,
        &s.term_new_port.text,
        &s.term_new_user.text,
        &s.term_new_key.text,
    ) {
        Ok(req) => {
            s.term_profile_form_error = None;
            s.term_profile_busy = true;
            s.send(NetCmd::TerminalProfileCreate {
                name: req.name,
                host: req.host,
                port: req.port,
                user: req.user,
                key_path: req.key_path,
            });
        }
        Err(message) => {
            s.term_profile_form_error = Some(message);
        }
    }
}

/// Rune `AppSpec::setup` callback: start the network thread and try to restore a saved session.
pub fn setup(s: &mut AppState, waker: Waker) {
    let handle = net::spawn(waker, s.config_dir.clone());
    s.cmd_tx = Some(handle.cmd_tx);
    s.term_input_tx = Some(handle.term_input_tx);
    s.rx = Some(handle.rx);
    if s.mock {
        return;
    }
    #[cfg(target_arch = "wasm32")]
    {
        // Browsers authenticate with HttpOnly cookies on the same origin; there is no pin
        // and no stored address to wait for.
        let base_url = crate::net::web_origin();
        s.base_url = TextEdit::new(base_url.clone());
        s.restoring = true;
        s.busy = true;
        s.send(NetCmd::Restore {
            base_url,
            pin: String::new(),
            profile: "default".into(),
        });
        s.send(NetCmd::FetchInfo);
    }
    #[cfg(not(target_arch = "wasm32"))]
    if !s.base_url.text.trim().is_empty() && !s.pin.text.trim().is_empty() {
        s.busy = true;
        s.send(NetCmd::Restore {
            base_url: s.base_url.text.clone(),
            pin: s.pin.text.clone(),
            profile: s.active_profile_id.clone(),
        });
    }
}

/// Rune `AppSpec::poll` callback: drain network events, expire toasts and run pending scrolls.
pub fn poll(s: &mut AppState, now: f64, tx: &mut Tx) -> bool {
    s.now = now;
    let mut changed = false;
    let mut events = Vec::new();
    if let Some(rx) = &s.rx {
        for _ in 0..128 {
            match rx.try_recv() {
                Ok(ev) => events.push(ev),
                Err(std::sync::mpsc::TryRecvError::Empty) => break,
                Err(std::sync::mpsc::TryRecvError::Disconnected) => break,
            }
        }
    }
    for ev in events {
        s.apply_event(ev);
        changed = true;
    }
    if let Some(t) = &s.toast
        && now > t.expires_at
    {
        s.toast = None;
        changed = true;
    }
    // A dialog is above the palette: never leave the palette flag open underneath it.
    if s.palette_open && (s.confirm.is_some() || s.step_up.is_some()) {
        s.close_palette();
        changed = true;
    }
    // Poll the firewall status once when a pending transaction passes its deadline so the
    // watchdog rollback clears the stale pending banner. The tx id guard prevents repeats.
    if !s.fw_busy {
        let expiry = s
            .fw_status
            .as_ref()
            .and_then(|st| st.pending.as_ref())
            .map(|p| (p.tx_id.clone(), p.expires_at_ms));
        if let Some((tx_id, expires_at_ms)) = expiry {
            let now_ms = (now * 1000.0).max(0.0) as u64;
            if now_ms >= expires_at_ms && s.fw_expiry_refresh_tx.as_deref() != Some(tx_id.as_str())
            {
                s.fw_expiry_refresh_tx = Some(tx_id);
                s.fw_status_error = None;
                s.send(NetCmd::FirewallStatus);
                changed = true;
            }
        }
    }
    if s.user.is_some()
        && matches!(s.conn, ConnectionState::Connected)
        && s.cmd_tx.is_some()
        && now - s.ping_sent_at >= 10.0
    {
        s.ping_sent_at = now;
        s.send(NetCmd::Ping);
    }
    if s.screen == Screen::Settings
        && s.tunnel_loaded
        && !s.tunnel_busy
        && s.user
            .as_ref()
            .is_some_and(|u| matches!(u.role.as_str(), "owner" | "admin"))
        && s.tunnel_status
            .as_ref()
            .is_some_and(|st| matches!(st.phase.as_str(), "connecting" | "reconnecting"))
        && now - s.tunnel_poll_at >= 1.0
    {
        s.tunnel_poll_at = now;
        s.send(NetCmd::TunnelStatus);
    }
    if let Some(key) = s.scroll_to.take() {
        tx.scroll_into_view(key);
        changed = true;
    }
    if s.term_focus_pending {
        s.term_focus_pending = false;
        if s.term_tty_mode && s.term_active.is_some() {
            tx.focus("term-console", true);
        } else if !s.term_tty_mode {
            tx.focus("term-input", true);
        }
        changed = true;
    }
    if s.update_apply {
        // The helper process is already waiting for this PID to exit.
        #[cfg(not(target_arch = "wasm32"))]
        std::process::exit(0);
        #[cfg(target_arch = "wasm32")]
        {
            s.update_apply = false;
            changed = true;
        }
    }
    changed
}

/// Password prompts live on the last output line and end with `:`/`?`. Looking only at the
/// tail prevents an old prompt in scrollback from re-enabling secure input after sending.
fn is_password_prompt(text: &str) -> bool {
    let tail = text.rsplit('\n').next().unwrap_or("").trim();
    if tail.is_empty() {
        return false;
    }
    let lower = tail.to_lowercase();
    (lower.ends_with(':') || lower.ends_with('?'))
        && (lower.contains("password") || lower.contains("пароль") || lower.contains("passphrase"))
}

/// Build a mock logged-in state for headless snapshots.
fn mock_state(screen: Screen, dark: bool) -> AppState {
    let mut s = AppState::new();
    s.mock = true;
    s.sidebar_collapsed = false;
    s.close_palette();
    s.theme_mode = if dark {
        ThemeMode::Dark
    } else {
        ThemeMode::Light
    };
    s.screen = screen;
    s.stage = LoginStage::Connect;
    s.user = Some(UserInfo {
        username: "admin".into(),
        role: "owner".into(),
    });
    s.device = Some(DeviceInfo {
        id: "dev-win11".into(),
        name: "Win11 ноутбук".into(),
        created_at: 1,
        last_seen_at: 2,
        current: true,
    });
    s.info = Some(ServerInfo {
        name: "server".into(),
        version: "0.1.0".into(),
        protocol_min: 1,
        protocol_max: 1,
        modules: vec![
            ModuleSummary {
                id: "system".into(),
                version: "0.1.0".into(),
                ui: None,
            },
            ModuleSummary {
                id: "terminal".into(),
                version: "0.1.0".into(),
                ui: None,
            },
        ],
        capabilities: Capabilities {
            monitor: true,
            terminal: true,
            pairing: true,
            updates: true,
            docker: true,
            network: true,
            files: true,
            services: true,
            resources: true,
            firewall: true,
            oidc: false,
        },
    });
    s.conn = ConnectionState::Connected;
    s.ping_ms = Some(12.0);
    s.ping_history = vec![
        14.0, 13.0, 15.0, 12.0, 13.0, 11.0, 12.0, 14.0, 12.0, 13.0, 12.0, 12.0, 13.0, 11.0, 12.0,
        12.0, 12.0, 13.0, 12.0, 11.0, 12.0, 12.0,
    ];
    let now = mock::DEMO_NOW_MS;
    s.ping_checked_at = now as f64 / 1000.0;
    s.base_url = TextEdit::new("192.0.2.10:9443");
    s.pin = TextEdit::new("3f9a1c2b7d4e5f60718293a4b5c6d7e8f90123456789abcdef0123456789abcd");
    let history = mock::demo_history(now);
    s.snapshot = history.last().cloned();
    s.history = history;
    s.processes = mock::demo_processes();
    s.procs_total = 403;
    s.alerts = mock::demo_alerts();
    s.alerts_loaded = true;
    s.audit = mock::demo_audit();
    s.devices = mock::demo_devices();
    s.docker_loaded = true;
    s.net_loaded = true;
    s.fs_loaded = true;
    s.services_loaded = true;
    s.resources_loaded = true;
    s.fleet_nodes = vec![
        FleetNodeInfo {
            id: "local".into(),
            name: "server".into(),
            online: true,
            version: Some("0.1.0".into()),
            protocol: Some(1),
            created_at: now - 86_400_000,
            last_seen_at: now,
            modules: vec![
                ModuleSummary {
                    id: "system".into(),
                    version: "0.1.0".into(),
                    ui: None,
                },
                ModuleSummary {
                    id: "docker".into(),
                    version: "0.1.0".into(),
                    ui: None,
                },
                ModuleSummary {
                    id: "files".into(),
                    version: "0.1.0".into(),
                    ui: None,
                },
            ],
            capabilities: s.info.as_ref().unwrap().capabilities,
        },
        FleetNodeInfo {
            id: "node_a1b2c3d4".into(),
            name: "vps-frankfurt".into(),
            online: true,
            version: Some("0.1.0".into()),
            protocol: Some(1),
            created_at: now - 72_000_000,
            last_seen_at: now - 2_000,
            modules: vec![ModuleSummary {
                id: "system".into(),
                version: "0.1.0".into(),
                ui: None,
            }],
            capabilities: s.info.as_ref().unwrap().capabilities,
        },
        FleetNodeInfo {
            id: "node_f5e6d7c8".into(),
            name: "backup-nas".into(),
            online: false,
            version: Some("0.1.0".into()),
            protocol: Some(1),
            created_at: now - 14 * 86_400_000,
            last_seen_at: now - 5 * 3600 * 1000,
            modules: vec![ModuleSummary {
                id: "system".into(),
                version: "0.1.0".into(),
                ui: None,
            }],
            capabilities: s.info.as_ref().unwrap().capabilities,
        },
    ];
    s.fleet_loaded = true;
    s.journal_loaded = true;
    s.packages_loaded = true;
    s.packages = Some(PackagesListResponse {
        available: true,
        error: None,
        packages: vec![
            PackageUpdate {
                name: "nginx".into(),
                new_version: "1.25.0-1".into(),
                old_version: Some("1.24.0-1".into()),
                arch: Some("amd64".into()),
            },
            PackageUpdate {
                name: "openssl".into(),
                new_version: "3.0.2-0ubuntu1.15".into(),
                old_version: Some("3.0.2-0ubuntu1.10".into()),
                arch: Some("amd64".into()),
            },
        ],
    });
    s.journal_logs = Some(
        "2026-12-20T16:42:00+0300 server systemd[1]: Started trihelm-agent.service - Trihelm server agent.\n2026-12-20T16:41:38+0300 server sshd[1841]: Accepted publickey for admin from 192.0.2.25 port 51422\n2026-12-20T16:40:12+0300 server kernel: eth0: link up\n2026-12-20T16:39:55+0300 server nginx[902]: 192.0.2.25 - - [20/Dec/2026:16:39:55 +0300] \"GET / HTTP/1.1\" 200 612\n".into(),
    );
    s.stack_catalog_loaded = true;
    s.stack_templates = vec![StackTemplate {
        id: "nginx".into(),
        title: "Nginx".into(),
        description: "Веб-сервер и обратный прокси на порту 8080.".into(),
        category: "web".into(),
        default_project: "nginx".into(),
        compose_yaml: "services:\n  nginx:\n    image: nginx:alpine\n".into(),
    }];
    s.stacks = vec![StackInfo {
        project: "uptime-kuma".into(),
        source: "template".into(),
        directory: "/var/lib/trihelm/stacks/uptime-kuma".into(),
        compose_file: "/var/lib/trihelm/stacks/uptime-kuma/compose.yaml".into(),
        template_id: Some("uptime-kuma".into()),
        git_url: None,
        git_ref: None,
        env_keys: Vec::new(),
    }];
    s.notify_loaded = true;
    s.teams_loaded = true;
    s.teams = vec![TeamInfo {
        id: 1,
        name: "ops".into(),
        created_at: now - 2 * 86_400_000,
        members: vec![2],
        nodes: vec!["node_a1b2c3d4".into()],
    }];
    s.users_loaded = true;
    s.users = vec![
        UserAccountInfo {
            id: 1,
            username: "admin".into(),
            role: "owner".into(),
            auth_source: "local".into(),
            created_at: now - 30 * 86_400_000,
        },
        UserAccountInfo {
            id: 2,
            username: "alice".into(),
            role: "operator".into(),
            auth_source: "oidc".into(),
            created_at: now - 3 * 86_400_000,
        },
    ];
    s.notify_status = Some(NotifyStatusResponse {
        configured: true,
        webhooks: vec![WebhookStatus {
            index: 0,
            host: "hooks.example.ru".into(),
            signed: true,
            last_attempt_ms: Some(now - 42_000),
            last_ok: Some(true),
            last_error: None,
            delivered: 3,
            failed: 0,
        }],
        email: Some(EmailStatus {
            configured: true,
            host: "smtp.example.ru".into(),
            port: 587,
            security: "starttls".into(),
            recipients: 2,
            last_attempt_ms: Some(now - 35_000),
            last_ok: Some(true),
            last_error: None,
            delivered: 7,
            failed: 0,
        }),
    });
    s.devices_loaded = true;
    s.audit_loaded = true;
    s.docker_available = true;
    s.docker_containers = vec![
        ContainerSummary {
            id: "9f2c1a4b7e".into(),
            name: "demo-web".into(),
            image: "ghcr.io/example/demo-web:1.4.2".into(),
            state: "running".into(),
            status: "Up 3 hours".into(),
            ports: "127.0.0.1:4096->4096/tcp".into(),
            project: Some("trihelm".into()),
            service: Some("demo-web".into()),
        },
        ContainerSummary {
            id: "3b7d8e1f20".into(),
            name: "relay".into(),
            image: "node:24-alpine".into(),
            state: "running".into(),
            status: "Up 2 days".into(),
            ports: "0.0.0.0:8787->8787/tcp".into(),
            project: Some("relay".into()),
            service: Some("relay".into()),
        },
        ContainerSummary {
            id: "c4a9f0d312".into(),
            name: "beszel-agent".into(),
            image: "henrygd/beszel-agent:latest".into(),
            state: "exited".into(),
            status: "Exited (0) 4 hours ago".into(),
            ports: String::new(),
            project: None,
            service: None,
        },
    ];
    s.docker_projects = mock::demo_compose_projects();
    s.docker_projects_loaded = true;
    s.docker_projects_error = None;
    s.docker_detail = Some(mock::demo_docker_detail());
    s.docker_detail_loading = false;
    s.docker_detail_error = None;
    s.docker_stats = Some(mock::demo_docker_stats());
    s.docker_stats_loading = false;
    s.docker_stats_error = None;
    s.docker_compose_output = None;
    s.docker_compose_busy = false;
    s.net_interfaces = vec![
        NetInterface {
            name: "lo".into(),
            addrs: vec!["127.0.0.1".into(), "::1".into()],
            mac: "00:00:00:00:00:00".into(),
            state: "unknown".into(),
            mtu: 65536,
            rx_bytes: 1_240_000_000,
            tx_bytes: 1_240_000_000,
            speed_mbps: None,
        },
        NetInterface {
            name: "enp1s0".into(),
            addrs: vec!["192.0.2.10".into(), "fe80::1".into()],
            mac: "02:00:5e:10:00:01".into(),
            state: "up".into(),
            mtu: 1500,
            rx_bytes: 4_820_000_000_000,
            tx_bytes: 1_310_000_000_000,
            speed_mbps: Some(1000),
        },
        NetInterface {
            name: "docker0".into(),
            addrs: vec!["172.17.0.1".into()],
            mac: "02:42:9c:4e:5f:60".into(),
            state: "up".into(),
            mtu: 1500,
            rx_bytes: 84_000_000,
            tx_bytes: 126_000_000,
            speed_mbps: None,
        },
    ];
    s.net_tab = NetworkTab::Topology;
    s.net_topology = Some(mock::demo_topology());
    s.net_routes = Some(mock::demo_routes());
    s.net_ports_inventory = Some(mock::demo_port_inventory());
    s.net_topology_error = None;
    s.net_routes_error = None;
    s.net_ports_error = None;
    s.fw_status = Some(mock::demo_firewall_status());
    s.fw_status_loaded = true;
    s.fw_status_error = None;
    s.fw_preview = None;
    s.fw_draft = s
        .fw_status
        .as_ref()
        .map(|status| status.rules.clone())
        .unwrap_or_default();
    s.fw_busy = false;
    s.fw_form_error = None;
    s.fw_action = FirewallAction::Block;
    s.fw_proto = "tcp".into();
    s.fw_port = TextEdit::new("");
    s.fw_sources = TextEdit::new("");
    s.net_ports = vec![
        NetPort {
            proto: "tcp".into(),
            addr: "0.0.0.0".into(),
            port: 22,
            state: "LISTEN".into(),
            process: Some("sshd".into()),
            pid: Some(812),
        },
        NetPort {
            proto: "tcp".into(),
            addr: "0.0.0.0".into(),
            port: 9443,
            state: "LISTEN".into(),
            process: Some("trihelm-agent".into()),
            pid: Some(1542),
        },
        NetPort {
            proto: "tcp".into(),
            addr: "127.0.0.1".into(),
            port: 4096,
            state: "LISTEN".into(),
            process: Some("docker-proxy".into()),
            pid: Some(2210),
        },
    ];
    s.net_connections = vec![NetConnection {
        proto: "tcp".into(),
        local_addr: "192.0.2.10".into(),
        local_port: 9443,
        remote_addr: "192.0.2.45".into(),
        remote_port: 51842,
        state: "ESTABLISHED".into(),
        process: Some("trihelm-agent".into()),
        pid: Some(1542),
    }];
    s.fs_path = "/home/admin".into();
    s.fs_roots = vec!["/home/admin".into()];
    s.fs_parent = None;
    s.fs_entries = vec![
        FileEntry {
            name: "trihelm".into(),
            path: "/home/admin/apps/demo".into(),
            kind: "dir".into(),
            size: 0,
            mtime_ms: now,
        },
        FileEntry {
            name: "notes.md".into(),
            path: "/home/admin/notes.md".into(),
            kind: "file".into(),
            size: 2840,
            mtime_ms: now - 3_600_000,
        },
        FileEntry {
            name: "backup.tar.zst".into(),
            path: "/home/admin/backup.tar.zst".into(),
            kind: "file".into(),
            size: 1_240_000_000,
            mtime_ms: now - 86_400_000,
        },
    ];
    s.fs_trash = mock::demo_trash();
    s.fs_trash_loaded = true;
    s.fs_trash_error = None;
    s.fs_trash_loading = false;
    s.fs_search = None;
    s.fs_search_query = TextEdit::new("");
    s.fs_search_error = None;
    s.fs_search_pending = None;
    s.fs_search_loading = false;
    s.fs_busy = false;
    s.disks = Some(mock::demo_disks());
    s.disks_loaded = true;
    s.disks_loading = false;
    s.disks_error = None;
    s.files_tab = FilesTab::Files;
    s.services_scope = "user".into();
    s.services = vec![
        ServiceInfo {
            name: "demo-web.service".into(),
            scope: "user".into(),
            load: "loaded".into(),
            active: "active".into(),
            sub: "running".into(),
            description: "Demo web server".into(),
        },
        ServiceInfo {
            name: "syncthing.service".into(),
            scope: "user".into(),
            load: "loaded".into(),
            active: "inactive".into(),
            sub: "dead".into(),
            description: "Syncthing".into(),
        },
    ];
    s.service_selected = Some(("demo-web.service".into(), "user".into()));
    s.service_detail = Some(mock::demo_service_detail());
    s.service_detail_loading = false;
    s.service_detail_error = None;
    s.service_busy = false;
    s.service_logs_loading = false;
    s.service_logs_error = None;
    s.service_logs_target = None;
    s.term_sessions = vec![TerminalSessionInfo {
        id: "6f0a3c2e-1111-4222-8333-944455556666".into(),
        title: "Терминал 6f0a3c2e".into(),
        cwd: "/home/admin".into(),
        cols: 120,
        rows: 32,
        created_at: now - 600_000,
        attached: true,
        exited: false,
        exit_code: None,
    }];
    s.term_active = Some("6f0a3c2e-1111-4222-8333-944455556666".into());
    s.term_connected = true;
    s.term_status = "Подключено".into();
    s.term_text = mock::demo_terminal_output().to_string();
    s.term_profiles = mock::demo_ssh_profiles();
    s.term_profiles_loaded = true;
    s.term_profiles_error = None;
    s.term_profile_form_open = false;
    s.term_profile_busy = false;
    s.term_profile_form_error = None;
    s.term_tty_mode = false;
    s.term_focus_pending = false;
    if let Some(snap) = &s.snapshot {
        s.resources = Some(ResourcesResponse {
            snapshot: snap.clone(),
            top_cpu: s.processes.iter().take(5).cloned().collect(),
            top_mem: {
                let mut mem = s.processes.clone();
                mem.sort_by_key(|p| std::cmp::Reverse(p.rss_bytes));
                mem.into_iter().take(5).collect()
            },
        });
    }
    s
}

// ---- Snapshot scenes ----

pub fn scene_onboarding(s: &mut AppState) {
    s.mock = true;
    s.theme_mode = ThemeMode::Light;
    s.stage = LoginStage::Connect;
    s.login_error = None;
}

pub fn scene_login(s: &mut AppState) {
    s.mock = true;
    s.theme_mode = ThemeMode::Light;
    s.stage = LoginStage::Totp;
    s.password = TextEdit::new("trihelm-e2e-passphrase");
    s.code = TextEdit::new("123456");
}

pub fn scene_overview(s: &mut AppState) {
    *s = mock_state(Screen::Overview, false);
}

pub fn scene_overview_dark(s: &mut AppState) {
    *s = mock_state(Screen::Overview, true);
}

pub fn scene_monitor(s: &mut AppState) {
    *s = mock_state(Screen::Monitor, true);
    s.selected_proc = Some((2481, 1_000));
}

pub fn scene_terminal(s: &mut AppState) {
    *s = mock_state(Screen::Terminal, true);
    s.theme_mode = ThemeMode::Dark;
}

pub fn scene_terminal_profiles(s: &mut AppState) {
    *s = mock_state(Screen::Terminal, true);
    s.theme_mode = ThemeMode::Dark;
    s.term_profile_form_open = true;
    s.term_profile_add_open = false;
    s.term_new_name = TextEdit::new("Резервный сервер");
    s.term_new_host = TextEdit::new("192.0.2.120");
    s.term_new_port = TextEdit::new("2222");
    s.term_new_user = TextEdit::new("deploy");
}

pub fn scene_terminal_tty(s: &mut AppState) {
    *s = mock_state(Screen::Terminal, true);
    s.theme_mode = ThemeMode::Dark;
    s.term_tty_mode = true;
}

pub fn scene_security(s: &mut AppState) {
    *s = mock_state(Screen::Security, false);
}

pub fn scene_settings(s: &mut AppState) {
    *s = mock_state(Screen::Settings, false);
    s.plugins_loaded = true;
    s.plugins = Some(PluginListResponse {
        plugins: vec![PluginInfo {
            id: "hello".into(),
            name: "Hello plugin".into(),
            version: "0.1.0".into(),
            description: "Пример внешнего плагина: эхо и синхронизация".into(),
            methods: vec![
                PluginMethod {
                    name: "greet".into(),
                    description: "Вернуть приветствие".into(),
                    read_only: true,
                },
                PluginMethod {
                    name: "sync".into(),
                    description: "Выполнить действие".into(),
                    read_only: false,
                },
            ],
        }],
        warnings: Vec::new(),
    });
    s.proxy_loaded = true;
    s.proxy_status = Some(ProxyStatusResponse {
        running: true,
        enabled: true,
        https_bind: "0.0.0.0:443".into(),
        http_bind: "0.0.0.0:80".into(),
        https_addr: Some("0.0.0.0:443".into()),
        http_addr: Some("0.0.0.0:80".into()),
        acme_email_configured: true,
        acme_directory_url: "https://acme-v02.api.letsencrypt.org/directory".into(),
        last_error: None,
        routes: vec![ProxyRoute {
            domain: "app.example.com".into(),
            upstream: "http://127.0.0.1:8080".into(),
            tls_mode: "acme".into(),
            certificate: true,
            updated_at_ms: mock::DEMO_NOW_MS - 600_000,
        }],
    });
    s.active_profile_id = "default".into();
    s.server_profiles = vec![
        ServerProfile {
            id: "default".into(),
            name: "Домашний сервер".into(),
            base_url: "https://192.0.2.10:9443".into(),
            pin: "4f".repeat(32),
        },
        ServerProfile {
            id: "srv_vps".into(),
            name: "VPS Франкфурт".into(),
            base_url: "https://vps.example.com:9443".into(),
            pin: "9a".repeat(32),
        },
    ];
    s.server_update = Some(UpdateStatusResponse {
        current_version: "0.1.0".into(),
        repo: "trihelm-app/trihelm".into(),
        feed_enabled: true,
        latest_version: Some("0.2.0".into()),
        server_update_available: true,
        client_package_ready: true,
        notes: "Обновление Trihelm 0.2.0".into(),
        checked_at_ms: Some(mock::DEMO_NOW_MS - 60_000),
        last_error: None,
        busy: false,
    });
    s.update_ready = Some(("0.2.0".into(), "/tmp/trihelm-0.2.0.exe".into()));
    s.update_status =
        Some("Доступно обновление 0.2.0 для сервера и клиента: загружено и проверено".into());
    s.api_tokens_loaded = true;
    s.api_tokens = vec![
        ApiTokenInfo {
            id: "tok_deploy".into(),
            name: "deploy-bot".into(),
            prefix: "trihelm_pat_ab12cd34".into(),
            scopes: vec!["docker".into(), "fleet".into(), "project:blog".into()],
            elevated: false,
            created_at: mock::DEMO_NOW_MS - 86_400_000,
            expires_at: None,
            last_used_at: Some(mock::DEMO_NOW_MS - 300_000),
            revoked_at: None,
        },
        ApiTokenInfo {
            id: "tok_ci".into(),
            name: "ci-read".into(),
            prefix: "trihelm_pat_ef56gh78".into(),
            scopes: vec!["read".into()],
            elevated: false,
            created_at: mock::DEMO_NOW_MS - 172_800_000,
            expires_at: None,
            last_used_at: Some(mock::DEMO_NOW_MS - 600_000),
            revoked_at: None,
        },
    ];
    s.token_scopes = TextEdit::new("docker,fleet");
    s.token_projects = TextEdit::new("blog");
    s.backups_loaded = true;
    s.backups = Some(BackupListResponse {
        backups: vec![BackupInfo {
            id: "bak_1797784920000_ab12cd".into(),
            created_at_ms: mock::DEMO_NOW_MS - 3_600_000,
            size_bytes: 2_457_600,
            sha256: "9f2c1a4b7e8d0c3b5a697887766554433221100ffeeddccbbaa9988776655443".into(),
            app_version: "0.1.0".into(),
            entries: vec![
                BackupEntryInfo {
                    path: "trihelm.db".into(),
                    size_bytes: 2_400_000,
                    sha256: "aa".repeat(32),
                },
                BackupEntryInfo {
                    path: "master.key".into(),
                    size_bytes: 32,
                    sha256: "bb".repeat(32),
                },
                BackupEntryInfo {
                    path: "tls/cert.pem".into(),
                    size_bytes: 800,
                    sha256: "cc".repeat(32),
                },
            ],
        }],
        pending_restore: None,
    });
    s.tunnel_loaded = true;
    s.tunnel_status = Some(TunnelStatusResponse {
        enabled: true,
        phase: "connected".into(),
        url: Some("https://a91f2c4e7b3d9a10.k2m9x4pq7r3s.opentunnel.xyz".into()),
        target: Some("127.0.0.1:8787".into()),
        last_error: None,
        connected_at: Some(mock::DEMO_NOW_MS - 120_000),
        connections: 0,
    });
}

pub fn scene_docker(s: &mut AppState) {
    *s = mock_state(Screen::Docker, false);
    s.docker_logs = Some((
        "demo-web".into(),
        "2026-12-20T15:48:02Z INFO demo-web server listening on 127.0.0.1:4096\n2026-12-20T15:48:03Z INFO session restored: dev-win11\n2026-12-20T16:02:11Z INFO terminal session 6f0a3c2e attached\n".into(),
    ));
    s.docker_compose_output = Some(mock::demo_compose_output());
}

pub fn scene_network(s: &mut AppState) {
    *s = mock_state(Screen::Network, false);
}

pub fn scene_network_interfaces(s: &mut AppState) {
    *s = mock_state(Screen::Network, false);
    s.net_tab = NetworkTab::Interfaces;
}

pub fn scene_network_ports(s: &mut AppState) {
    *s = mock_state(Screen::Network, false);
    s.net_tab = NetworkTab::Ports;
}

pub fn scene_network_firewall(s: &mut AppState) {
    *s = mock_state(Screen::Network, false);
    s.net_tab = NetworkTab::Firewall;
    if let Some(status) = &mut s.fw_status {
        status.revision = 8;
        status.pending = Some(mock::demo_firewall_pending());
    }
    s.fw_draft = s
        .fw_status
        .as_ref()
        .map(|status| status.rules.clone())
        .unwrap_or_default();
    s.fw_preview = Some(mock::demo_firewall_preview());
    s.fw_action = FirewallAction::Restrict;
    s.fw_proto = "tcp".into();
    s.fw_port = TextEdit::new("5432");
    s.fw_sources = TextEdit::new("192.0.2.0/24");
}

pub fn scene_files(s: &mut AppState) {
    *s = mock_state(Screen::Files, false);
    s.fs_preview = Some(FsReadResponse {
        path: "/home/admin/notes.md".into(),
        size: 2840,
        content: "# Заметки\n\n- обновить trihelm-agent после релиза\n- проверить бэкап /var/lib/trihelm\n- перенести relay на отдельный юнит\n".into(),
        binary: false,
        truncated: false,
    });
}

pub fn scene_files_upload(s: &mut AppState) {
    *s = mock_state(Screen::Files, false);
    s.fs_upload_open = true;
    s.fs_upload_local = TextEdit::new("/home/admin/report.pdf");
    s.fs_upload_name = TextEdit::new("report.pdf");
    s.fs_upload_overwrite = true;
}

pub fn scene_files_disks(s: &mut AppState) {
    *s = mock_state(Screen::Files, false);
    s.files_tab = FilesTab::Disks;
}

pub fn scene_files_trash(s: &mut AppState) {
    *s = mock_state(Screen::Files, false);
    s.files_tab = FilesTab::Trash;
}

pub fn scene_files_search(s: &mut AppState) {
    *s = mock_state(Screen::Files, false);
    s.fs_search_query = TextEdit::new("отчёт");
    s.fs_search = Some(mock::demo_search());
}

pub fn scene_services(s: &mut AppState) {
    *s = mock_state(Screen::Services, false);
    s.services_logs = Some((
        "demo-web.service".into(),
        "дек 20 15:48:02 server demo-web[1346]: listening on 127.0.0.1:4096\nдек 20 16:02:11 server demo-web[1346]: terminal session attached\n".into(),
    ));
}

pub fn scene_resources(s: &mut AppState) {
    *s = mock_state(Screen::Resources, false);
}

pub fn scene_servers(s: &mut AppState) {
    *s = mock_state(Screen::Servers, false);
    s.fleet_selected = Some("node_a1b2c3d4".into());
    s.fleet_probe = Some(FleetProbeSummary {
        node_id: "node_a1b2c3d4".into(),
        hostname: "vps-frankfurt".into(),
        version: "0.1.0".into(),
        uptime_s: 9 * 86_400 + 3 * 3600,
        cpu_pct: 17.4,
        mem_used: 2_400_000_000,
        mem_total: 8_000_000_000,
    });
    let points: Vec<FleetHealthPoint> = (0..48u64)
        .map(|i| {
            let ts_ms = mock::DEMO_NOW_MS - (47 - i) * 1_800_000;
            let phase = i as f32 * 0.35;
            let cpu = 18.0 + (phase.sin() * 9.0) + ((phase * 2.7).cos() * 3.0);
            let mem_fraction = 0.31 + (phase * 0.5).sin() * 0.03;
            FleetHealthPoint {
                ts_ms,
                online: true,
                cpu_pct: Some(cpu.max(2.0)),
                mem_used: Some((8_000_000_000.0 * mem_fraction) as u64),
                mem_total: Some(8_000_000_000),
                uptime_s: Some(9 * 86_400 + 3 * 3600 - (47 - i) * 1_800),
            }
        })
        .collect();
    s.fleet_history_hours = 24;
    s.fleet_history_busy = false;
    s.fleet_history = Some(FleetNodeHistoryResponse {
        node_id: "node_a1b2c3d4".into(),
        hours: 24,
        points,
        uptime_pct: Some(99.6),
    });
}

pub fn scene_host_users(s: &mut AppState) {
    *s = mock_state(Screen::HostUsers, false);
    s.host_users_loaded = true;
    s.host_users_loading = false;
    s.host_users = Some(HostUsersListResponse {
        available: true,
        users: vec![
            HostUser {
                username: "root".into(),
                uid: 0,
                gid: 0,
                primary_group: "root".into(),
                gecos: "root".into(),
                home: "/root".into(),
                shell: "/bin/bash".into(),
                locked: true,
                system: true,
                protected: true,
                groups: Vec::new(),
            },
            HostUser {
                username: "admin".into(),
                uid: 1001,
                gid: 1001,
                primary_group: "admin".into(),
                gecos: "Admin".into(),
                home: "/home/admin".into(),
                shell: "/bin/bash".into(),
                locked: false,
                system: false,
                protected: true,
                groups: vec!["sudo".into()],
            },
            HostUser {
                username: "alice".into(),
                uid: 1501,
                gid: 1501,
                primary_group: "alice".into(),
                gecos: "Alice".into(),
                home: "/home/alice".into(),
                shell: "/bin/bash".into(),
                locked: false,
                system: false,
                protected: false,
                groups: vec!["devs".into()],
            },
            HostUser {
                username: "bob".into(),
                uid: 1502,
                gid: 1502,
                primary_group: "bob".into(),
                gecos: "Bob".into(),
                home: "/home/bob".into(),
                shell: "/usr/sbin/nologin".into(),
                locked: true,
                system: false,
                protected: false,
                groups: vec!["devs".into()],
            },
        ],
        groups: vec![
            HostGroup {
                name: "root".into(),
                gid: 0,
                members: Vec::new(),
                system: true,
            },
            HostGroup {
                name: "sudo".into(),
                gid: 27,
                members: vec!["admin".into()],
                system: true,
            },
            HostGroup {
                name: "devs".into(),
                gid: 1503,
                members: vec!["alice".into(), "bob".into()],
                system: false,
            },
        ],
        shells: vec![
            "/bin/bash".into(),
            "/bin/sh".into(),
            "/usr/sbin/nologin".into(),
        ],
        error: None,
    });
}

pub fn scene_packages(s: &mut AppState) {
    *s = mock_state(Screen::Packages, false);
}

pub fn scene_policies(s: &mut AppState) {
    *s = mock_state(Screen::Policies, false);
    s.policies_loaded = true;
    s.policies = vec![
        Policy {
            id: "pol_1797784200000_aa11bb".into(),
            name: "Nginx запущен".into(),
            kind: "service_active".into(),
            target: "nginx.service".into(),
            scope: Some("system".into()),
            enabled: true,
            created_at_ms: mock::DEMO_NOW_MS - 2_400_000,
            updated_at_ms: mock::DEMO_NOW_MS - 2_400_000,
        },
        Policy {
            id: "pol_1797784260000_cc22dd".into(),
            name: "Docker в автозапуске".into(),
            kind: "service_enabled".into(),
            target: "docker.service".into(),
            scope: Some("system".into()),
            enabled: true,
            created_at_ms: mock::DEMO_NOW_MS - 2_300_000,
            updated_at_ms: mock::DEMO_NOW_MS - 2_300_000,
        },
        Policy {
            id: "pol_1797784320000_ee33ff".into(),
            name: "Контейнер relay".into(),
            kind: "docker_container_running".into(),
            target: "relay".into(),
            scope: None,
            enabled: true,
            created_at_ms: mock::DEMO_NOW_MS - 2_200_000,
            updated_at_ms: mock::DEMO_NOW_MS - 2_200_000,
        },
        Policy {
            id: "pol_1797784380000_gg44hh".into(),
            name: "Пакет unattended-upgrades".into(),
            kind: "package_installed".into(),
            target: "unattended-upgrades".into(),
            scope: None,
            enabled: true,
            created_at_ms: mock::DEMO_NOW_MS - 2_100_000,
            updated_at_ms: mock::DEMO_NOW_MS - 2_100_000,
        },
        Policy {
            id: "pol_1797784440000_ii55jj".into(),
            name: "Учётная запись deploy".into(),
            kind: "user_exists".into(),
            target: "deploy".into(),
            scope: None,
            enabled: false,
            created_at_ms: mock::DEMO_NOW_MS - 2_000_000,
            updated_at_ms: mock::DEMO_NOW_MS - 2_000_000,
        },
    ];
    s.policy_report = Some(PolicyReport {
        checked_at_ms: mock::DEMO_NOW_MS - 30_000,
        total: 5,
        ok: 3,
        drift: 1,
        errors: 0,
        skipped: 1,
        checks: vec![
            PolicyCheck {
                policy_id: "pol_1797784200000_aa11bb".into(),
                name: "Nginx запущен".into(),
                kind: "service_active".into(),
                target: "nginx.service".into(),
                state: "ok".into(),
                message: "Служба активна".into(),
                observed: Some("active".into()),
            },
            PolicyCheck {
                policy_id: "pol_1797784260000_cc22dd".into(),
                name: "Docker в автозапуске".into(),
                kind: "service_enabled".into(),
                target: "docker.service".into(),
                state: "ok".into(),
                message: "Служба включена в автозапуск".into(),
                observed: Some("enabled".into()),
            },
            PolicyCheck {
                policy_id: "pol_1797784320000_ee33ff".into(),
                name: "Контейнер relay".into(),
                kind: "docker_container_running".into(),
                target: "relay".into(),
                state: "drift".into(),
                message: "Контейнер не запущен".into(),
                observed: Some("false".into()),
            },
            PolicyCheck {
                policy_id: "pol_1797784380000_gg44hh".into(),
                name: "Пакет unattended-upgrades".into(),
                kind: "package_installed".into(),
                target: "unattended-upgrades".into(),
                state: "ok".into(),
                message: "Пакет установлен".into(),
                observed: Some("install ok installed".into()),
            },
            PolicyCheck {
                policy_id: "pol_1797784440000_ii55jj".into(),
                name: "Учётная запись deploy".into(),
                kind: "user_exists".into(),
                target: "deploy".into(),
                state: "disabled".into(),
                message: "Политика отключена".into(),
                observed: None,
            },
        ],
    });
}

pub fn scene_logs(s: &mut AppState) {
    *s = mock_state(Screen::Logs, false);
    s.journal_unit = TextEdit::new("nginx.service");
    s.journal_priority = TextEdit::new("info");
}

pub fn scene_remote(s: &mut AppState) {
    *s = mock_state(Screen::Overview, false);
    s.active_node = Some("node_a1b2c3d4".into());
    if let Some(snap) = s.snapshot.as_mut() {
        snap.hostname = "vps-frankfurt".into();
    }
    if let Some(last) = s.history.last_mut() {
        last.hostname = "vps-frankfurt".into();
    }
}

pub fn scene_confirm(s: &mut AppState) {
    *s = mock_state(Screen::Monitor, true);
    s.selected_proc = Some((2481, 1_000));
    s.confirm = Some(ConfirmDialog {
        title: "Завершить процесс rustc?".into(),
        message:
            "Процесс 2481 (rustc) получит сигнал SIGTERM. Несохранённая сборка может быть прервана."
                .into(),
        confirm_label: "Завершить".into(),
        action: PendingAction::Signal {
            pid: 2481,
            start_time: 1_000,
            signal: "SIGTERM".into(),
        },
        danger: true,
    });
}

pub fn scene_stepup(s: &mut AppState) {
    *s = mock_state(Screen::Monitor, true);
    s.step_up = Some(StepUpDialog {
        action: PendingAction::Signal {
            pid: 2481,
            start_time: 1_000,
            signal: "SIGKILL".into(),
        },
        message: "Для сигнала SIGKILL процессу 2481 подтвердите личность кодом из приложения."
            .into(),
    });
    s.step_up_code = TextEdit::new("123456");
}

pub fn scene_palette(s: &mut AppState) {
    *s = mock_state(Screen::Overview, false);
    s.open_palette();
}

pub fn scene_collapsed(s: &mut AppState) {
    *s = mock_state(Screen::Overview, false);
    s.sidebar_collapsed = true;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scenes_populate_expected_data() {
        let mut s = AppState::new();
        scene_monitor(&mut s);
        assert_eq!(s.screen, Screen::Monitor);
        assert!(s.mock);
        assert_eq!(s.snapshot.as_ref().unwrap().cpu.cores_pct.len(), 24);
        assert_eq!(s.processes.len(), 8);
        assert_eq!(s.alerts.len(), 1);
        assert_eq!(s.history.len(), 120);
        scene_terminal(&mut s);
        assert!(s.term_text.contains("systemctl --user restart demo-web"));
    }

    #[test]
    fn palette_uses_monitor_dark_in_monitor_screen() {
        let mut s = AppState::new();
        scene_monitor(&mut s);
        let p = s.palette(false);
        assert!(p.monitor && p.dark);
        s.screen = Screen::Overview;
        s.theme_mode = ThemeMode::Light;
        assert!(!s.palette(true).dark);
        s.theme_mode = ThemeMode::System;
        assert!(s.palette(true).dark);
    }

    #[test]
    fn terminal_output_events_update_text_and_ignore_old_generation() {
        let mut s = AppState::new();
        s.term_gen = 2;
        s.apply_event(NetEvent::TerminalOutput {
            generation: 1,
            data: b"old".to_vec(),
        });
        assert!(s.term_text.is_empty());
        s.apply_event(NetEvent::TerminalOutput {
            generation: 2,
            data: b"\x1b[32mhello\x1b[0m\r\n".to_vec(),
        });
        assert_eq!(s.term_text, "hello\n");
        s.apply_event(NetEvent::TerminalExit {
            generation: 2,
            code: 0,
        });
        assert_eq!(s.term_exit, Some(0));
        assert!(s.term_status.contains("код 0"));
    }

    #[test]
    fn alert_upsert_and_resolve() {
        let mut s = AppState::new();
        let ev = mock::demo_alerts().remove(0);
        s.apply_event(NetEvent::Alert(ev.clone()));
        assert_eq!(s.alerts.len(), 1);
        let mut resolved = ev;
        resolved.active = false;
        s.apply_event(NetEvent::Alert(resolved));
        assert!(s.alerts.is_empty());
    }

    #[test]
    fn step_up_event_clears_confirm_and_opens_dialog() {
        let mut s = AppState::new();
        s.confirm = Some(ConfirmDialog {
            title: "t".into(),
            message: "m".into(),
            confirm_label: "c".into(),
            action: PendingAction::PairStart,
            danger: false,
        });
        s.apply_event(NetEvent::StepUpRequired(PendingAction::Signal {
            pid: 5,
            start_time: 9,
            signal: "SIGKILL".into(),
        }));
        assert!(s.confirm.is_none());
        let d = s.step_up.as_ref().unwrap();
        assert!(d.message.contains("SIGKILL"));
    }

    #[test]
    fn logged_out_resets_transient_state_and_ignores_late_events() {
        let mut s = AppState::new();
        s.term_gen = 5;
        s.term_text = "secret output".into();
        s.term_connected = true;
        s.totp_reenroll = Some(("otpauth://x".into(), "SECRET".into()));
        s.confirm = Some(ConfirmDialog {
            title: "t".into(),
            message: "m".into(),
            confirm_label: "c".into(),
            action: PendingAction::PairStart,
            danger: false,
        });
        s.step_up = Some(StepUpDialog {
            action: PendingAction::PairStart,
            message: "m".into(),
        });
        s.update_ready = Some(("0.2.0".into(), "/tmp/x".into()));
        s.update_status = Some("ready".into());
        s.apply_event(NetEvent::LoggedOut { revoked: true });
        assert_eq!(s.term_gen, 6);
        assert!(s.term_text.is_empty());
        assert!(!s.term_connected);
        assert!(s.totp_reenroll.is_none());
        assert!(s.confirm.is_none());
        assert!(s.step_up.is_none());
        assert!(s.update_ready.is_none());
        assert!(s.update_status.is_none());
        // Late output from the old generation must be ignored.
        s.apply_event(NetEvent::TerminalOutput {
            generation: 5,
            data: b"late".to_vec(),
        });
        assert!(s.term_text.is_empty());
    }

    #[test]
    fn update_cleared_removes_staged_update() {
        let mut s = AppState::new();
        s.apply_event(NetEvent::UpdateReady {
            version: "0.2.0".into(),
            path: "/tmp/u.bin".into(),
        });
        assert!(s.update_ready.is_some());
        s.apply_event(NetEvent::UpdateCleared);
        assert!(s.update_ready.is_none());
    }

    #[test]
    fn on_key_switches_screens_and_closes_dialogs() {
        let mut s = mock_state(Screen::Overview, false);
        let ev = KeyEvent {
            key: Key::Command('2'),
            mods: rune::Mods {
                cmd: true,
                ctrl: true,
                ..rune::Mods::default()
            },
        };
        let mut tx = Tx::default();
        assert!(on_key(&mut s, &ev, &mut tx));
        assert_eq!(s.screen, Screen::Monitor);
        s.confirm = Some(ConfirmDialog {
            title: "t".into(),
            message: "m".into(),
            confirm_label: "ok".into(),
            action: PendingAction::Logout,
            danger: true,
        });
        let esc = KeyEvent {
            key: Key::Escape,
            mods: rune::Mods::default(),
        };
        assert!(on_key(&mut s, &esc, &mut tx));
        assert!(s.confirm.is_none());
        let mut anon = AppState::new();
        assert!(!on_key(&mut anon, &ev, &mut tx));
    }

    #[test]
    fn password_fields_clear_only_after_success_event() {
        let mut s = AppState::new();
        s.sec_current_pw = TextEdit::new("old password");
        s.sec_new_pw = TextEdit::new("new password");
        s.apply_event(NetEvent::PasswordChanged);
        assert!(s.sec_current_pw.text.is_empty());
        assert!(s.sec_new_pw.text.is_empty());
    }

    #[test]
    fn ops_events_mark_screens_loaded() {
        let mut s = AppState::new();
        assert!(!s.docker_loaded && !s.net_loaded && !s.fs_loaded);
        s.apply_event(NetEvent::DockerContainers(ContainersResponse {
            containers: Vec::new(),
            available: true,
            error: None,
        }));
        assert!(s.docker_loaded && s.docker_available);
        s.apply_event(NetEvent::FsListed(FsListResponse {
            path: "/home/admin".into(),
            parent: None,
            roots: vec!["/home/admin".into()],
            entries: Vec::new(),
        }));
        assert!(s.fs_loaded && s.fs_entries.is_empty());
    }

    #[test]
    fn login_failed_sets_error_and_clears_busy() {
        let mut s = AppState::new();
        s.busy = true;
        s.apply_event(NetEvent::LoginFailed("Неверный пароль".into()));
        assert!(!s.busy);
        assert_eq!(s.login_error.as_deref(), Some("Неверный пароль"));
    }

    fn pin_hex() -> String {
        "0123456789abcdef".repeat(4)
    }

    #[test]
    fn connect_next_validates_fields_and_sends_check_server() {
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let mut s = AppState::new();
        s.cmd_tx = Some(tx);
        s.base_url = TextEdit::new("192.0.2.10:9443");
        s.pin = TextEdit::new("not-a-pin");
        connect_next(&mut s);
        assert!(!s.busy);
        assert!(s.login_error.as_deref().unwrap().contains("64"));
        assert!(rx.try_recv().is_err());

        s.pin = TextEdit::new(pin_hex().to_uppercase());
        connect_next(&mut s);
        assert!(s.busy);
        assert!(s.login_error.is_none());
        assert_eq!(s.pin.text, pin_hex());
        match rx.try_recv().unwrap() {
            NetCmd::CheckServer { base_url, pin } => {
                assert_eq!(base_url, "https://192.0.2.10:9443");
                assert_eq!(pin, pin_hex());
            }
            other => panic!("unexpected command: {other:?}"),
        }
        s.apply_event(NetEvent::ServerChecked {
            base_url: "https://192.0.2.10:9443".into(),
            pin: pin_hex(),
        });
        assert!(!s.busy);
        assert_eq!(s.stage, LoginStage::Password);
    }

    #[test]
    fn password_step_verifies_before_totp_and_keeps_errors_in_place() {
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let mut s = AppState::new();
        s.cmd_tx = Some(tx);
        s.stage = LoginStage::Password;
        s.base_url = TextEdit::new("https://192.0.2.10:9443");
        s.pin = TextEdit::new(pin_hex());
        s.password = TextEdit::new("");
        password_next(&mut s);
        assert_eq!(s.login_error.as_deref(), Some("Введите пароль"));
        assert!(!s.busy);

        s.password = TextEdit::new("wrong-password");
        password_next(&mut s);
        assert!(s.busy);
        assert!(matches!(rx.try_recv().unwrap(), NetCmd::BeginLogin { .. }));
        s.apply_event(NetEvent::LoginFailed("неверный логин или пароль".into()));
        assert!(!s.busy);
        assert_eq!(s.stage, LoginStage::Password);
        assert_eq!(s.login_error.as_deref(), Some("Неверный логин или пароль"));

        s.busy = true;
        s.apply_event(NetEvent::LoginPasswordVerified {
            base_url: "https://192.0.2.10:9443".into(),
            pin: pin_hex(),
        });
        assert_eq!(s.stage, LoginStage::Totp);
        assert!(!s.busy);
        assert!(s.password.text.is_empty());
        assert!(s.login_error.is_none());

        submit_login(&mut s);
        assert_eq!(s.login_error.as_deref(), Some("Введите код из приложения"));
        s.code = TextEdit::new("123456");
        submit_login(&mut s);
        assert!(s.busy);
        assert!(matches!(
            rx.try_recv().unwrap(),
            NetCmd::CompleteLogin { .. }
        ));
        s.apply_event(NetEvent::LoginFailed(
            "Сессия входа истекла: введите пароль заново".into(),
        ));
        assert_eq!(s.stage, LoginStage::Password);
        assert!(!s.busy);
    }

    #[test]
    fn password_change_validation_is_inline_and_busy_tracks_result() {
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let mut s = AppState::new();
        s.cmd_tx = Some(tx);
        s.sec_current_pw = TextEdit::new("old-password-123");
        s.sec_new_pw = TextEdit::new("short");
        submit_password_change(&mut s);
        assert!(!s.sec_pw_busy);
        assert!(s.sec_error.as_deref().unwrap().contains("12"));
        assert!(rx.try_recv().is_err());

        s.sec_new_pw = TextEdit::new("brand-new-password");
        submit_password_change(&mut s);
        assert!(s.sec_pw_busy);
        assert!(matches!(
            rx.try_recv().unwrap(),
            NetCmd::ChangePassword { .. }
        ));
        submit_password_change(&mut s);
        assert!(rx.try_recv().is_err());
        s.apply_event(NetEvent::ChangePasswordFailed(
            "неверный логин или пароль".into(),
        ));
        assert!(!s.sec_pw_busy);
        assert_eq!(
            s.sec_error.as_deref(),
            Some("Текущий пароль указан неверно")
        );
        s.sec_pw_busy = true;
        s.apply_event(NetEvent::PasswordChanged);
        assert!(!s.sec_pw_busy);
        assert!(s.sec_error.is_none());
        assert!(s.sec_current_pw.text.is_empty() && s.sec_new_pw.text.is_empty());
    }

    #[test]
    fn manual_logout_does_not_show_revocation_toast() {
        let mut s = AppState::new();
        s.apply_event(NetEvent::LoggedOut { revoked: false });
        assert!(s.toast.is_none());
        s.apply_event(NetEvent::LoggedOut { revoked: true });
        assert!(
            s.toast
                .as_ref()
                .is_some_and(|t| t.text.contains("отозвано"))
        );
    }

    #[test]
    fn step_up_dialog_cannot_be_cancelled_while_busy() {
        let mut s = AppState::new();
        s.step_up = Some(StepUpDialog {
            action: PendingAction::PairStart,
            message: "m".into(),
        });
        s.step_up_busy = true;
        let esc = KeyEvent {
            key: Key::Escape,
            mods: rune::Mods::default(),
        };
        let mut tx = Tx::default();
        assert!(!on_key(&mut s, &esc, &mut tx));
        assert!(s.step_up.is_some());
        s.step_up_busy = false;
        assert!(on_key(&mut s, &esc, &mut tx));
        assert!(s.step_up.is_none());
    }

    #[test]
    fn password_prompt_detection_uses_only_the_tail_line() {
        assert!(is_password_prompt("[sudo] password for admin: "));
        assert!(is_password_prompt(
            "some output\r\n[sudo] password for admin:"
        ));
        assert!(is_password_prompt("Password:"));
        assert!(is_password_prompt("[sudo] пароль для admin: "));
        assert!(is_password_prompt("Enter passphrase for key '/x':"));
        assert!(!is_password_prompt(
            "[sudo] password for admin: \r\nadmin@host:~$ "
        ));
        assert!(!is_password_prompt(
            "echo password: hello\r\nok\r\nadmin@host:~$ "
        ));
        assert!(!is_password_prompt("admin@host:~$ "));
        assert!(!is_password_prompt("password: value\nmore"));
    }

    #[test]
    fn old_prompt_does_not_reenable_secure_input_after_send() {
        let mut s = AppState::new();
        s.term_gen = 0;
        s.apply_event(NetEvent::TerminalOutput {
            generation: 0,
            data: b"[sudo] password for admin: ".to_vec(),
        });
        assert!(s.term_secure);
        // The UI resets secure mode after sending the password.
        s.term_secure = false;
        s.term_input = TextEdit::new("");
        s.apply_event(NetEvent::TerminalOutput {
            generation: 0,
            data: b"OK-done\r\nadmin@host:~$ ".to_vec(),
        });
        assert!(!s.term_secure);
    }

    #[test]
    fn update_flow_tracks_single_status_and_apply_failure() {
        let mut s = AppState::new();
        s.apply_event(NetEvent::UpdateCheckStarted);
        assert!(s.update_checking);
        assert!(s.update_status.as_deref().unwrap().contains("Проверяем"));
        s.apply_event(NetEvent::UpdateReady {
            version: "0.2.0".into(),
            path: "/tmp/u.bin".into(),
        });
        s.apply_event(NetEvent::UpdateStatus(
            "Доступно обновление 0.2.0: загружено и проверено".into(),
        ));
        assert!(!s.update_checking);
        assert_eq!(s.update_ready.as_ref().unwrap().0, "0.2.0");
        assert!(s.update_status.as_deref().unwrap().contains("Доступно"));
        s.apply_event(NetEvent::UpdateApplying);
        assert!(s.update_applying && s.update_apply);
        s.apply_event(NetEvent::UpdateApplyFailed("boom".into()));
        assert!(!s.update_applying && !s.update_apply);
        assert!(s.update_status.as_deref().unwrap().contains("boom"));
        assert!(s.toast.is_some());
    }

    fn temp_config_dir(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("panel-config-test-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    fn key_event(key: Key) -> KeyEvent {
        KeyEvent {
            key,
            mods: rune::Mods::default(),
        }
    }

    fn ctrl_event(c: char) -> KeyEvent {
        KeyEvent {
            key: Key::Command(c),
            mods: rune::Mods {
                cmd: true,
                ctrl: true,
                ..rune::Mods::default()
            },
        }
    }

    #[test]
    fn palette_toggles_filters_navigates_and_executes() {
        let dir = temp_config_dir("palette");
        let mut s = mock_state(Screen::Overview, false);
        s.config_dir = dir.clone();
        let mut tx = Tx::default();
        assert!(!s.palette_open);

        assert!(on_key(&mut s, &ctrl_event('k'), &mut tx));
        assert!(s.palette_open);
        let total_commands = s.visible_commands().len();
        assert_eq!(
            s.visible_commands()
                .iter()
                .filter(|c| c.category == "Раздел")
                .count(),
            15
        );
        let categories: std::collections::BTreeSet<&str> =
            s.visible_commands().iter().map(|c| c.category).collect();
        for expected in ["Раздел", "Действие", "Контейнер", "Служба", "Файл", "Порт"]
        {
            assert!(categories.contains(expected), "missing category {expected}");
        }
        assert!(total_commands > 15, "loaded entities feed the palette");

        // Ctrl+K toggles the palette closed.
        assert!(on_key(&mut s, &ctrl_event('k'), &mut tx));
        assert!(!s.palette_open);

        s.open_palette();
        s.palette_query = TextEdit::new("настр");
        let filtered = s.visible_commands();
        assert_eq!(filtered.len(), 1);
        assert_eq!(
            filtered[0].action,
            CommandAction::Navigate(Screen::Settings)
        );
        s.palette_index = 0;
        assert!(on_key(&mut s, &key_event(Key::Enter), &mut tx));
        assert!(!s.palette_open);
        assert_eq!(s.screen, Screen::Settings);
        assert!(s.palette_query.text.is_empty());

        // Reopen resets query and selection; arrow keys wrap in the filtered list.
        s.open_palette();
        assert!(s.palette_query.text.is_empty());
        assert_eq!(s.palette_index, 0);
        let total = s.visible_commands().len();
        assert_eq!(total, total_commands);
        assert!(on_key(&mut s, &key_event(Key::Down), &mut tx));
        assert_eq!(s.palette_index, 1);
        assert!(on_key(&mut s, &key_event(Key::Up), &mut tx));
        assert_eq!(s.palette_index, 0);
        assert!(on_key(&mut s, &key_event(Key::Up), &mut tx));
        assert_eq!(s.palette_index, total - 1);

        // Filter down to the theme command and execute it.
        s.palette_query = TextEdit::new("тем");
        let filtered = s.visible_commands();
        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered[0].action, CommandAction::CycleTheme);
        let before = s.theme_mode;
        s.palette_index = 0;
        s.palette_execute();
        assert!(!s.palette_open);
        assert_ne!(s.theme_mode, before);

        // Refresh command is available and closes the palette.
        s.open_palette();
        s.palette_query = TextEdit::new("обнов");
        let filtered = s.visible_commands();
        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered[0].action, CommandAction::RefreshScreen);
        s.palette_index = 0;
        s.palette_execute();
        assert!(!s.palette_open);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn capability_flags_hide_unavailable_sections_and_firewall() {
        let dir = temp_config_dir("caps");
        let mut s = mock_state(Screen::Overview, false);
        s.config_dir = dir.clone();
        {
            let caps = &mut s.info.as_mut().unwrap().capabilities;
            caps.services = false;
            caps.firewall = false;
        }
        assert!(!s.screen_available(Screen::Services));
        assert!(s.screen_available(Screen::Overview));
        assert!(s.screen_available(Screen::Settings));
        assert!(!s.firewall_available());

        // Direct navigation and Ctrl+5 must not open a hidden section.
        s.open_screen(Screen::Services);
        assert_eq!(s.screen, Screen::Overview);
        let mut tx = Tx::default();
        assert!(!on_key(&mut s, &ctrl_event('5'), &mut tx));
        assert_eq!(s.screen, Screen::Overview);

        // Palette commands omit unavailable sections.
        let titles: Vec<String> = s.commands().into_iter().map(|c| c.title).collect();
        assert!(!titles.iter().any(|t| t == "Службы"));
        assert!(titles.iter().any(|t| t == "Настройки"));
        let filtered = s.visible_commands();
        assert_eq!(
            filtered.iter().filter(|c| c.category == "Раздел").count(),
            11,
            "Services section is hidden"
        );
        assert_eq!(
            filtered.iter().filter(|c| c.category == "Служба").count(),
            0,
            "service entries disappear with the hidden screen"
        );

        // Network request skips firewall status when the deployment hides firewall.
        let (tx_ch, mut rx) = tokio::sync::mpsc::unbounded_channel();
        s.cmd_tx = Some(tx_ch);
        s.net_topology = Some(TopologyResponse::default());
        s.net_routes = Some(NetRoutesResponse::default());
        s.net_ports_inventory = Some(PortInventoryResponse::default());
        s.net_loaded = false;
        s.open_screen(Screen::Network);
        let cmds = drain_commands(&mut rx);
        assert!(cmds.iter().any(|c| matches!(c, NetCmd::NetRefresh)));
        assert!(!cmds.iter().any(|c| matches!(c, NetCmd::FirewallStatus)));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn palette_filter_is_case_insensitive_and_handles_no_matches() {
        let mut s = mock_state(Screen::Overview, false);
        s.open_palette();
        s.palette_query = TextEdit::new("  МОНИТОР ");
        let filtered = s.visible_commands();
        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered[0].action, CommandAction::Navigate(Screen::Monitor));

        s.palette_query = TextEdit::new("нет такой команды");
        assert!(s.visible_commands().is_empty());
        s.palette_index = 3;
        let mut tx = Tx::default();
        // Enter on an empty result list does nothing and keeps the palette open.
        assert!(on_key(&mut s, &key_event(Key::Enter), &mut tx));
        assert!(s.palette_open);
        assert_eq!(s.screen, Screen::Overview);
    }

    #[test]
    fn palette_closes_when_dialog_opens_and_escape_order_is_palette_confirm_stepup() {
        let mut s = mock_state(Screen::Overview, false);
        let mut tx = Tx::default();
        s.open_palette();
        s.palette_query = TextEdit::new("монитор");
        s.apply_event(NetEvent::StepUpRequired(PendingAction::PairStart));
        assert!(!s.palette_open);
        assert!(s.palette_query.text.is_empty());
        assert!(s.step_up.is_some());
        s.step_up = None;

        // Even if dialogs open while the palette flag is set, Esc clears palette first.
        s.open_palette();
        s.confirm = Some(ConfirmDialog {
            title: "t".into(),
            message: "m".into(),
            confirm_label: "ok".into(),
            action: PendingAction::Logout,
            danger: false,
        });
        s.step_up = Some(StepUpDialog {
            action: PendingAction::PairStart,
            message: "m".into(),
        });
        assert!(on_key(&mut s, &key_event(Key::Escape), &mut tx));
        assert!(!s.palette_open);
        assert!(s.confirm.is_some() && s.step_up.is_some());
        assert!(on_key(&mut s, &key_event(Key::Escape), &mut tx));
        assert!(s.confirm.is_none());
        assert!(s.step_up.is_some());
        assert!(on_key(&mut s, &key_event(Key::Escape), &mut tx));
        assert!(s.step_up.is_none());
    }

    #[test]
    fn palette_does_not_open_without_session_or_over_dialogs() {
        let mut s = AppState::new();
        let mut tx = Tx::default();
        assert!(!on_key(&mut s, &ctrl_event('k'), &mut tx));
        assert!(!s.palette_open);

        let mut s = mock_state(Screen::Overview, false);
        s.step_up = Some(StepUpDialog {
            action: PendingAction::PairStart,
            message: "m".into(),
        });
        assert!(!on_key(&mut s, &ctrl_event('k'), &mut tx));
        assert!(!s.palette_open);
        // Section shortcuts also stay blocked behind dialogs.
        assert!(!on_key(&mut s, &ctrl_event('2'), &mut tx));
        assert_eq!(s.screen, Screen::Overview);
    }

    #[test]
    fn sidebar_toggle_persists_in_config() {
        let dir = temp_config_dir("sidebar");
        let mut s = mock_state(Screen::Overview, false);
        s.config_dir = dir.clone();
        assert!(!s.sidebar_collapsed);
        s.toggle_sidebar();
        assert!(s.sidebar_collapsed);
        let saved = load_config_from(&dir);
        assert!(saved.sidebar_collapsed);
        let reloaded = AppState::new_in(dir.clone());
        assert!(reloaded.sidebar_collapsed);

        s.toggle_sidebar();
        assert!(!s.sidebar_collapsed);
        assert!(!load_config_from(&dir).sidebar_collapsed);
        assert!(!AppState::new_in(dir.clone()).sidebar_collapsed);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn old_config_without_sidebar_field_defaults_to_expanded() {
        let cfg: ClientConfig = serde_json::from_str(r#"{"base_url":"192.0.2.10:9443"}"#).unwrap();
        assert!(!cfg.sidebar_collapsed);
        let json = serde_json::to_string(&cfg).unwrap();
        assert!(json.contains("\"sidebar_collapsed\":false"));
    }

    fn drain_commands(rx: &mut tokio::sync::mpsc::UnboundedReceiver<NetCmd>) -> Vec<NetCmd> {
        let mut out = Vec::new();
        while let Ok(cmd) = rx.try_recv() {
            out.push(cmd);
        }
        out
    }

    #[test]
    fn mock_snapshot_includes_phase1_data() {
        let s = mock_state(Screen::Services, false);
        let detail = s.service_detail.as_ref().expect("service detail mock");
        assert_eq!(detail.name, "demo-web.service");
        assert!(!s.service_detail_loading);
        assert!(s.service_detail_error.is_none());
        assert_eq!(s.docker_projects.len(), 3);
        assert!(s.docker_projects_loaded);
        assert!(s.docker_projects_error.is_none());
        assert_eq!(
            s.docker_detail.as_ref().map(|d| d.name.as_str()),
            Some("demo-web")
        );
        assert!(s.docker_stats.is_some());
        assert_eq!(s.fs_trash.len(), 3);
        assert!(s.fs_trash_loaded);
        assert!(s.disks_loaded && s.disks.is_some());
        assert_eq!(s.files_tab, FilesTab::Files);
        assert_eq!(FilesTab::Disks.label(), "Диски");
        assert_eq!(FilesTab::Trash.label(), "Корзина");
        assert_eq!(s.net_tab, NetworkTab::Topology);
        assert_eq!(NetworkTab::Interfaces.label(), "Интерфейсы");
        assert_eq!(NetworkTab::Ports.label(), "Порты");
        assert_eq!(NetworkTab::Connections.label(), "Соединения");
        assert_eq!(NetworkTab::Firewall.label(), "Защита");
        assert!(s.fw_status_loaded);
        assert_eq!(s.fw_status.as_ref().unwrap().rules.len(), s.fw_draft.len());
        assert_eq!(s.fw_draft.len(), 3);
        assert!(s.fw_preview.is_none());
        assert!(!s.net_topology.as_ref().unwrap().nodes.is_empty());
        assert!(!s.net_topology.as_ref().unwrap().edges.is_empty());
        assert_eq!(
            s.net_routes.as_ref().unwrap().default_gateway.as_deref(),
            Some("192.0.2.1")
        );
        assert_eq!(s.net_ports_inventory.as_ref().unwrap().ports.len(), 4);
        assert_eq!(mock::demo_search().entries.len(), 2);

        let mut f = AppState::new();
        scene_files_trash(&mut f);
        assert_eq!(f.files_tab, FilesTab::Trash);
        scene_files_disks(&mut f);
        assert_eq!(f.files_tab, FilesTab::Disks);
        scene_files_search(&mut f);
        assert_eq!(f.fs_search.as_ref().unwrap().entries.len(), 2);
        assert_eq!(f.fs_search_query.text, "отчёт");
        scene_network_ports(&mut f);
        assert_eq!(f.net_tab, NetworkTab::Ports);
        scene_network_interfaces(&mut f);
        assert_eq!(f.net_tab, NetworkTab::Interfaces);
        scene_docker(&mut f);
        assert!(f.docker_compose_output.is_some());
    }

    #[test]
    fn phase1_service_docker_events_update_state() {
        let mut s = AppState::new();
        let target = ("demo-web.service".to_string(), "user".to_string());
        s.service_selected = Some(target.clone());
        s.service_detail_loading = true;
        s.apply_event(NetEvent::ServiceDetail(mock::demo_service_detail()));
        assert_eq!(
            s.service_detail.as_ref().map(|d| d.name.as_str()),
            Some("demo-web.service")
        );
        assert!(!s.service_detail_loading);
        assert!(s.service_detail_error.is_none());

        s.service_detail_loading = true;
        s.apply_event(NetEvent::ServiceDetailFailed {
            name: target.0.clone(),
            scope: target.1.clone(),
            message: "systemctl недоступен".into(),
        });
        assert!(s.service_detail.is_none());
        assert!(!s.service_detail_loading);
        assert_eq!(
            s.service_detail_error.as_deref(),
            Some("systemctl недоступен")
        );

        s.service_logs_target = Some(target.clone());
        s.service_logs_loading = true;
        s.apply_event(NetEvent::ServiceLogs {
            name: target.0.clone(),
            scope: target.1.clone(),
            logs: "line".into(),
        });
        assert!(!s.service_logs_loading);
        assert!(s.service_logs_error.is_none());
        assert_eq!(
            s.services_logs.as_ref().map(|(n, _)| n.as_str()),
            Some("demo-web.service")
        );
        s.service_logs_loading = true;
        s.apply_event(NetEvent::ServiceLogsFailed {
            name: target.0.clone(),
            scope: target.1.clone(),
            message: "journal недоступен".into(),
        });
        assert!(!s.service_logs_loading);
        assert_eq!(s.service_logs_error.as_deref(), Some("journal недоступен"));

        s.docker_detail_loading = true;
        s.apply_event(NetEvent::DockerDetail(mock::demo_docker_detail()));
        assert_eq!(s.docker_detail.as_ref().unwrap().name, "demo-web");
        assert!(!s.docker_detail_loading);
        assert!(s.docker_detail_error.is_none());
        s.apply_event(NetEvent::DockerDetailFailed("inspect failed".into()));
        assert!(s.docker_detail.is_none());
        assert_eq!(s.docker_detail_error.as_deref(), Some("inspect failed"));

        s.docker_stats_loading = true;
        s.apply_event(NetEvent::DockerStats(mock::demo_docker_stats()));
        assert!(s.docker_stats.is_some());
        assert!(!s.docker_stats_loading);
        assert!(s.docker_stats_error.is_none());
        s.apply_event(NetEvent::DockerStatsFailed("stats failed".into()));
        assert!(s.docker_stats.is_none());
        assert_eq!(s.docker_stats_error.as_deref(), Some("stats failed"));

        s.apply_event(NetEvent::DockerProjects(ComposeListResponse {
            projects: mock::demo_compose_projects(),
            error: Some("warning".into()),
        }));
        assert_eq!(s.docker_projects.len(), 3);
        assert!(s.docker_projects_loaded);
        assert_eq!(s.docker_projects_error.as_deref(), Some("warning"));

        s.docker_compose_busy = true;
        s.apply_event(NetEvent::DockerComposeOutput {
            ok: true,
            message: "Compose-проект «panel»: готово".into(),
            output: "Started".into(),
        });
        assert!(!s.docker_compose_busy);
        assert_eq!(
            s.docker_compose_output.as_ref(),
            Some(&(
                "Compose-проект «panel»: готово".to_string(),
                "Started".to_string()
            ))
        );
        assert_eq!(s.toast.as_ref().unwrap().kind, ToastKind::Success);
        s.docker_compose_busy = true;
        s.apply_event(NetEvent::DockerComposeOutput {
            ok: false,
            message: "compose failed".into(),
            output: String::new(),
        });
        assert!(!s.docker_compose_busy);
        assert_eq!(s.toast.as_ref().unwrap().kind, ToastKind::Error);
    }

    #[test]
    fn phase1_files_and_network_events_update_state() {
        let mut s = AppState::new();
        s.fs_search_pending = Some(("/home/admin".into(), "отчёт".into()));
        s.fs_search_loading = true;
        s.apply_event(NetEvent::FsSearchResults {
            root: "/home/admin".into(),
            query: "отчёт".into(),
            response: mock::demo_search(),
        });
        assert_eq!(s.fs_search.as_ref().unwrap().entries.len(), 2);
        assert!(!s.fs_search_loading);
        assert!(s.fs_search_error.is_none());
        s.fs_search_pending = Some(("/home/admin".into(), "отчёт".into()));
        s.fs_search_loading = true;
        s.apply_event(NetEvent::FsSearchFailed {
            root: "/home/admin".into(),
            query: "отчёт".into(),
            message: "поиск недоступен".into(),
        });
        assert!(s.fs_search.is_none());
        assert!(!s.fs_search_loading);
        assert_eq!(s.fs_search_error.as_deref(), Some("поиск недоступен"));

        s.apply_event(NetEvent::FsTrashListed(TrashListResponse {
            entries: mock::demo_trash(),
        }));
        assert_eq!(s.fs_trash.len(), 3);
        assert!(s.fs_trash_loaded);
        assert!(s.fs_trash_error.is_none());

        s.apply_event(NetEvent::DisksListed(mock::demo_disks()));
        assert!(s.disks_loaded && s.disks.is_some());
        assert!(s.disks_error.is_none());

        s.apply_event(NetEvent::NetTopology(mock::demo_topology()));
        s.apply_event(NetEvent::NetRoutes(mock::demo_routes()));
        s.apply_event(NetEvent::NetPortsInventory(mock::demo_port_inventory()));
        assert!(s.net_topology.is_some());
        assert!(s.net_routes.is_some());
        assert_eq!(s.net_ports_inventory.as_ref().unwrap().ports.len(), 4);

        s.apply_event(NetEvent::OpsError {
            target: "net-topology".into(),
            message: "docker недоступен".into(),
        });
        assert_eq!(s.net_topology_error.as_deref(), Some("docker недоступен"));
        s.apply_event(NetEvent::OpsError {
            target: "net-routes".into(),
            message: "route error".into(),
        });
        assert_eq!(s.net_routes_error.as_deref(), Some("route error"));
        s.apply_event(NetEvent::OpsError {
            target: "net-ports".into(),
            message: "ports error".into(),
        });
        assert_eq!(s.net_ports_error.as_deref(), Some("ports error"));
        s.apply_event(NetEvent::OpsError {
            target: "trash".into(),
            message: "trash error".into(),
        });
        assert!(s.fs_trash_loaded);
        assert_eq!(s.fs_trash_error.as_deref(), Some("trash error"));
        s.apply_event(NetEvent::OpsError {
            target: "disks".into(),
            message: "disks error".into(),
        });
        assert!(s.disks_loaded);
        assert_eq!(s.disks_error.as_deref(), Some("disks error"));
        s.apply_event(NetEvent::OpsError {
            target: "docker-compose".into(),
            message: "compose error".into(),
        });
        assert!(s.docker_projects_loaded);
        assert_eq!(s.docker_projects_error.as_deref(), Some("compose error"));
    }

    #[test]
    fn open_screen_lazy_loads_phase1_data_and_refresh_forces() {
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let mut s = AppState::new();
        s.cmd_tx = Some(tx);

        s.open_screen(Screen::Docker);
        let cmds = drain_commands(&mut rx);
        assert_eq!(cmds.len(), 3);
        assert!(cmds.iter().any(|c| matches!(c, NetCmd::DockerList)));
        assert!(cmds.iter().any(|c| matches!(c, NetCmd::ComposeList)));
        assert!(
            cmds.iter()
                .any(|c| matches!(c, NetCmd::StackCatalogRefresh))
        );
        s.docker_projects_loaded = true;
        s.open_screen(Screen::Docker);
        let cmds = drain_commands(&mut rx);
        assert_eq!(cmds.len(), 2);
        assert!(cmds.iter().any(|c| matches!(c, NetCmd::DockerList)));
        assert!(
            cmds.iter()
                .any(|c| matches!(c, NetCmd::StackCatalogRefresh))
        );
        s.refresh_current();
        let cmds = drain_commands(&mut rx);
        assert_eq!(cmds.len(), 3);
        assert!(cmds.iter().any(|c| matches!(c, NetCmd::ComposeList)));

        s.open_screen(Screen::Network);
        let cmds = drain_commands(&mut rx);
        assert_eq!(cmds.len(), 5);
        for want in ["net", "topo", "routes", "ports", "fw"] {
            assert!(cmds.iter().any(|c| matches!(
                (want, c),
                ("net", NetCmd::NetRefresh)
                    | ("topo", NetCmd::NetTopology)
                    | ("routes", NetCmd::NetRoutes)
                    | ("ports", NetCmd::NetPortsInventory)
                    | ("fw", NetCmd::FirewallStatus)
            )));
        }
        s.net_topology = Some(TopologyResponse::default());
        s.net_routes = Some(NetRoutesResponse::default());
        s.net_ports_inventory = Some(PortInventoryResponse::default());
        s.fw_status = Some(mock::demo_firewall_status());
        s.open_screen(Screen::Network);
        let cmds = drain_commands(&mut rx);
        assert_eq!(cmds.len(), 2);
        assert!(cmds.iter().any(|c| matches!(c, NetCmd::NetRefresh)));
        assert!(cmds.iter().any(|c| matches!(c, NetCmd::FirewallStatus)));
        s.refresh_current();
        let cmds = drain_commands(&mut rx);
        assert_eq!(cmds.len(), 5);
        assert!(cmds.iter().any(|c| matches!(c, NetCmd::FirewallStatus)));

        s.open_screen(Screen::Files);
        let cmds = drain_commands(&mut rx);
        assert_eq!(cmds.len(), 3);
        assert!(cmds.iter().any(|c| matches!(c, NetCmd::FsList { .. })));
        assert!(cmds.iter().any(|c| matches!(c, NetCmd::TrashList)));
        assert!(cmds.iter().any(|c| matches!(c, NetCmd::DisksList)));
        s.fs_trash_loaded = true;
        s.disks_loaded = true;
        s.open_screen(Screen::Files);
        let cmds = drain_commands(&mut rx);
        assert_eq!(cmds.len(), 1);
        assert!(matches!(cmds[0], NetCmd::FsList { .. }));
        s.refresh_current();
        assert_eq!(drain_commands(&mut rx).len(), 3);

        s.open_screen(Screen::Services);
        let cmds = drain_commands(&mut rx);
        assert_eq!(cmds.len(), 1);
        assert!(matches!(cmds[0], NetCmd::ServicesList { .. }));
        s.service_detail = Some(mock::demo_service_detail());
        s.refresh_current();
        let cmds = drain_commands(&mut rx);
        assert!(
            cmds.iter()
                .any(|c| matches!(c, NetCmd::ServicesList { .. }))
        );
        assert!(
            cmds.iter()
                .any(|c| matches!(c, NetCmd::ServicesShow { .. }))
        );
        assert!(s.service_detail_loading);
    }

    #[test]
    fn fs_op_result_refreshes_listing_and_trash() {
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let mut s = AppState::new();
        s.cmd_tx = Some(tx);
        s.fs_path = "/home/admin".into();
        s.fs_hidden = true;
        s.fs_busy = true;
        s.apply_event(NetEvent::FsOpResult {
            ok: true,
            message: "Папка создана: reports".into(),
            refresh_trash: true,
        });
        assert!(!s.fs_busy);
        assert_eq!(s.toast.as_ref().unwrap().kind, ToastKind::Success);
        let cmds = drain_commands(&mut rx);
        assert_eq!(cmds.len(), 2);
        assert!(cmds.iter().any(|c| matches!(
            c,
            NetCmd::FsList { path, hidden: true } if path == "/home/admin"
        )));
        assert!(cmds.iter().any(|c| matches!(c, NetCmd::TrashList)));

        // File transfer events clear the transfer busy flag, toast and refresh on upload.
        s.fs_transfer_busy = true;
        s.apply_event(NetEvent::FsDownloaded {
            path: "/home/admin/report.pdf".into(),
            local_path: "/home/admin/Downloads/report.pdf".into(),
            bytes: 42,
        });
        assert!(!s.fs_transfer_busy);
        assert_eq!(s.toast.as_ref().unwrap().kind, ToastKind::Success);
        assert!(s.toast.as_ref().unwrap().text.contains("Downloads"));

        s.fs_transfer_busy = true;
        s.apply_event(NetEvent::FsDownloadFailed {
            path: "/home/admin/missing".into(),
            message: "not found".into(),
        });
        assert!(!s.fs_transfer_busy);
        assert_eq!(s.toast.as_ref().unwrap().kind, ToastKind::Error);

        s.fs_transfer_busy = true;
        s.apply_event(NetEvent::FsUploaded {
            remote_path: "/home/admin/uploaded.txt".into(),
            entry: FileEntry {
                name: "uploaded.txt".into(),
                path: "/home/admin/uploaded.txt".into(),
                kind: "file".into(),
                size: 7,
                mtime_ms: 1,
            },
        });
        assert!(!s.fs_transfer_busy);
        assert_eq!(s.toast.as_ref().unwrap().kind, ToastKind::Success);
        let cmds = drain_commands(&mut rx);
        assert!(cmds.iter().any(|c| matches!(
            c,
            NetCmd::FsList { path, .. } if path == "/home/admin"
        )));

        s.fs_transfer_busy = true;
        s.apply_event(NetEvent::FsUploadFailed {
            remote_path: "/home/admin/x".into(),
            message: "denied".into(),
        });
        assert!(!s.fs_transfer_busy);
        assert_eq!(s.toast.as_ref().unwrap().kind, ToastKind::Error);

        s.fs_busy = true;
        s.apply_event(NetEvent::FsOpResult {
            ok: false,
            message: "Имя уже занято".into(),
            refresh_trash: false,
        });
        assert!(!s.fs_busy);
        assert_eq!(s.toast.as_ref().unwrap().kind, ToastKind::Error);
        let cmds = drain_commands(&mut rx);
        assert_eq!(cmds.len(), 1);
        assert!(matches!(cmds[0], NetCmd::FsList { .. }));
    }

    #[test]
    fn logged_out_resets_phase1_state() {
        let mut s = mock_state(Screen::Overview, false);
        s.fs_search_query = TextEdit::new("отчёт");
        s.fs_busy = true;
        s.docker_compose_busy = true;
        s.docker_logs_loading = true;
        s.service_detail_loading = true;
        s.docker_filter = TextEdit::new("relay");
        s.docker_selected_id = Some("c1".into());
        s.docker_tab = DockerTab::Logs;
        s.docker_logs_tail = 500;
        s.docker_logs_timestamps = true;
        s.docker_logs_since = TextEdit::new("100");
        s.docker_logs_since_error = Some("bad".into());
        s.docker_logs_filter = TextEdit::new("error");
        s.service_selected = Some(("demo-web.service".into(), "user".into()));
        s.service_logs_target = Some(("demo-web.service".into(), "user".into()));
        s.service_logs_lines = 300;
        s.service_logs_priority = Some("err".into());
        s.service_logs_since = Some("1 hour ago".into());
        s.files_op_kind = Some(FilesOpKind::Move);
        s.files_op_target = "/home/admin/a".into();
        s.files_op_entry_name = "a".into();
        s.files_op_input = TextEdit::new("/home/admin/b");
        s.files_op_conflict = ConflictPolicy::Overwrite;
        s.files_op_error = Some("err".into());
        s.apply_event(NetEvent::LoggedOut { revoked: false });
        assert!(s.service_detail.is_none());
        assert!(!s.service_detail_loading);
        assert!(s.service_detail_error.is_none());
        assert!(s.docker_projects.is_empty() && !s.docker_projects_loaded);
        assert!(s.docker_detail.is_none() && !s.docker_detail_loading);
        assert!(s.docker_stats.is_none());
        assert!(s.docker_compose_output.is_none() && !s.docker_compose_busy);
        assert!(!s.docker_logs_loading);
        assert!(s.docker_selected_id.is_none());
        assert_eq!(s.docker_tab, DockerTab::Overview);
        assert!(s.docker_filter.text.is_empty());
        assert_eq!(s.docker_logs_tail, 200);
        assert!(!s.docker_logs_timestamps);
        assert!(s.docker_logs_since.text.is_empty());
        assert!(s.docker_logs_since_error.is_none());
        assert!(s.docker_logs_filter.text.is_empty());
        assert!(s.service_selected.is_none());
        assert!(s.service_logs_target.is_none());
        assert_eq!(s.service_logs_lines, 120);
        assert!(s.service_logs_priority.is_none());
        assert!(s.service_logs_since.is_none());
        assert_eq!(s.files_op_kind, None);
        assert!(s.files_op_input.text.is_empty());
        assert_eq!(s.files_op_conflict, ConflictPolicy::KeepBoth);
        assert!(s.files_op_error.is_none());
        assert!(!s.fs_trash_loaded && s.fs_trash.is_empty());
        assert!(s.fs_search.is_none() && s.fs_search_query.text.is_empty());
        assert!(!s.fs_busy);
        assert!(s.disks.is_none() && !s.disks_loaded);
        assert_eq!(s.files_tab, FilesTab::Files);
        assert!(s.net_topology.is_none());
        assert!(s.net_routes.is_none());
        assert!(s.net_ports_inventory.is_none());
        assert_eq!(s.net_tab, NetworkTab::Topology);
    }

    #[test]
    fn cancel_step_up_releases_busy_guards() {
        let mut s = AppState::new();
        s.step_up = Some(StepUpDialog {
            action: PendingAction::ComposeAction {
                project: "panel".into(),
                action: "restart".into(),
            },
            message: "m".into(),
        });
        s.docker_compose_busy = true;
        s.cancel_step_up();
        assert!(!s.docker_compose_busy);
        assert!(s.step_up.is_none());

        s.step_up = Some(StepUpDialog {
            action: PendingAction::TrashEmpty,
            message: "m".into(),
        });
        s.fs_busy = true;
        s.cancel_step_up();
        assert!(!s.fs_busy);
        assert!(s.step_up.is_none());

        for action in [
            PendingAction::FirewallApply { rules: Vec::new() },
            PendingAction::FirewallConfirm {
                tx_id: "tx-1".into(),
            },
        ] {
            s.step_up = Some(StepUpDialog {
                action,
                message: "m".into(),
            });
            s.fw_busy = true;
            s.cancel_step_up();
            assert!(!s.fw_busy);
            assert!(s.step_up.is_none());
        }
    }

    #[test]
    fn step_up_dialog_message_mentions_compose_action() {
        let mut s = AppState::new();
        s.apply_event(NetEvent::StepUpRequired(PendingAction::ComposeAction {
            project: "panel".into(),
            action: "down".into(),
        }));
        let dialog = s.step_up.as_ref().unwrap();
        assert!(dialog.message.contains("panel"));
        assert!(dialog.message.contains("down"));
    }

    #[test]
    fn firewall_scene_and_events_sync_draft_and_clear_busy() {
        let mut s = AppState::new();
        scene_network_firewall(&mut s);
        assert_eq!(s.screen, Screen::Network);
        assert_eq!(s.net_tab, NetworkTab::Firewall);
        let status = s.fw_status.as_ref().unwrap();
        assert_eq!(status.revision, 8);
        assert!(status.pending.is_some());
        assert_eq!(s.fw_draft, status.rules);
        assert!(s.fw_preview.is_some());
        assert_eq!(s.fw_action, FirewallAction::Restrict);
        assert_eq!(s.fw_port.text, "5432");

        // Preview event clears busy and inline error.
        s.fw_busy = true;
        s.fw_form_error = Some("old".into());
        s.apply_event(NetEvent::FirewallPreview(mock::demo_firewall_preview()));
        assert!(!s.fw_busy);
        assert!(s.fw_form_error.is_none());
        assert!(s.fw_preview.is_some());

        // Status event resets draft to server rules and drops stale preview.
        let mut next = mock::demo_firewall_status();
        next.revision = 9;
        next.rules.pop();
        next.last_error = Some("откат выполнен".into());
        s.apply_event(NetEvent::FirewallStatus(next.clone()));
        assert_eq!(s.fw_draft, next.rules);
        assert_eq!(s.fw_status, Some(next));
        assert!(s.fw_preview.is_none());
        assert!(s.fw_status_error.is_none());

        // Applied / confirmed / cancelled release busy, clear preview and toast.
        for event in [
            NetEvent::FirewallApplied {
                tx_id: "tx-1".into(),
                expires_at_ms: 1_800_000_060_000,
            },
            NetEvent::FirewallConfirmed,
            NetEvent::FirewallCancelled,
        ] {
            s.fw_busy = true;
            s.fw_preview = Some(mock::demo_firewall_preview());
            s.apply_event(event);
            assert!(!s.fw_busy);
            assert!(s.fw_preview.is_none());
            assert!(s.toast.is_some());
        }

        // RPC action error lands inline and as a toast.
        s.fw_busy = true;
        s.apply_event(NetEvent::FirewallError("нет связи".into()));
        assert!(!s.fw_busy);
        assert_eq!(s.fw_form_error.as_deref(), Some("нет связи"));
        assert_eq!(s.toast.as_ref().unwrap().kind, ToastKind::Error);

        // Status load failure keeps the tab loaded with an inline retry banner.
        s.apply_event(NetEvent::OpsError {
            target: "net-firewall".into(),
            message: "агент недоступен".into(),
        });
        assert!(s.fw_status_loaded);
        assert_eq!(s.fw_status_error.as_deref(), Some("агент недоступен"));
    }

    #[test]
    fn logged_out_resets_firewall_state() {
        let mut s = mock_state(Screen::Network, false);
        s.fw_busy = true;
        s.fw_form_error = Some("err".into());
        s.fw_preview = Some(mock::demo_firewall_preview());
        s.fw_status_error = Some("status".into());
        s.fw_action = FirewallAction::Restrict;
        s.fw_proto = "udp".into();
        s.fw_port = TextEdit::new("5432");
        s.fw_sources = TextEdit::new("10.0.0.0/8");
        s.apply_event(NetEvent::LoggedOut { revoked: false });
        assert!(s.fw_status.is_none());
        assert!(!s.fw_status_loaded);
        assert!(s.fw_status_error.is_none());
        assert!(s.fw_preview.is_none());
        assert!(s.fw_draft.is_empty());
        assert!(!s.fw_busy);
        assert!(s.fw_form_error.is_none());
        assert_eq!(s.fw_action, FirewallAction::Block);
        assert_eq!(s.fw_proto, "tcp");
        assert!(s.fw_port.text.is_empty());
        assert!(s.fw_sources.text.is_empty());
    }

    #[test]
    fn mock_state_and_scenes_include_ssh_profiles_and_terminal_modes() {
        let s = mock_state(Screen::Terminal, true);
        assert_eq!(s.term_profiles.len(), 2);
        assert!(s.term_profiles_loaded);
        assert!(s.term_profiles_error.is_none());
        assert!(!s.term_profile_form_open);
        assert!(!s.term_tty_mode);
        assert_eq!(s.term_new_port.text, "22");

        let mut t = AppState::new();
        scene_terminal_profiles(&mut t);
        assert!(t.term_profile_form_open);
        assert_eq!(t.term_new_name.text, "Резервный сервер");
        assert!(t.term_profiles_loaded);
        scene_terminal_tty(&mut t);
        assert!(t.term_tty_mode);
        assert!(!t.term_profile_form_open);
    }

    #[test]
    fn open_terminal_screen_requests_sessions_and_profiles() {
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let mut s = AppState::new();
        s.cmd_tx = Some(tx);
        s.open_screen(Screen::Terminal);
        let cmds = drain_commands(&mut rx);
        assert_eq!(cmds.len(), 2);
        assert!(cmds.iter().any(|c| matches!(c, NetCmd::TerminalList)));
        assert!(
            cmds.iter()
                .any(|c| matches!(c, NetCmd::TerminalProfilesList))
        );
        s.refresh_current();
        let cmds = drain_commands(&mut rx);
        assert_eq!(cmds.len(), 2);
        assert!(cmds.iter().any(|c| matches!(c, NetCmd::TerminalList)));
        assert!(
            cmds.iter()
                .any(|c| matches!(c, NetCmd::TerminalProfilesList))
        );
    }

    #[test]
    fn profiles_events_update_state_and_clear_busy() {
        let mut s = AppState::new();
        s.term_profiles_error = Some("old".into());
        s.apply_event(NetEvent::TerminalProfiles(mock::demo_ssh_profiles()));
        assert_eq!(s.term_profiles.len(), 2);
        assert!(s.term_profiles_loaded);
        assert!(s.term_profiles_error.is_none());
        assert!(!s.term_profile_busy);

        s.apply_event(NetEvent::OpsError {
            target: "term-profiles".into(),
            message: "агент недоступен".into(),
        });
        assert!(s.term_profiles_loaded);
        assert_eq!(s.term_profiles_error.as_deref(), Some("агент недоступен"));

        s.term_profile_busy = true;
        let profile = mock::demo_ssh_profiles().remove(0);
        s.term_new_name = TextEdit::new("x");
        s.apply_event(NetEvent::TerminalProfileCreated(profile));
        assert!(!s.term_profile_busy);
        assert!(s.term_new_name.text.is_empty());
        assert_eq!(s.term_new_port.text, "22");
        assert!(s.term_profiles_error.is_none());

        s.term_profile_busy = true;
        s.apply_event(NetEvent::TerminalProfileCreateFailed("порт занят".into()));
        assert!(!s.term_profile_busy);
        assert_eq!(s.term_profile_form_error.as_deref(), Some("порт занят"));
        let toast = s.toast.as_ref().unwrap();
        assert_eq!(toast.kind, ToastKind::Error);
        assert!(toast.text.contains("сохранить"));

        s.term_profile_busy = true;
        s.apply_event(NetEvent::TerminalProfileDeleteFailed("нет связи".into()));
        assert!(!s.term_profile_busy);
        let toast = s.toast.as_ref().unwrap();
        assert_eq!(toast.kind, ToastKind::Error);
        assert!(toast.text.contains("удалить"));
    }

    #[test]
    fn profile_form_validation_reports_field_errors() {
        let ok = profile_form_request(
            " Дом ",
            " server ",
            " 2222 ",
            " admin ",
            " /home/admin/.ssh/id_ed25519 ",
        )
        .unwrap();
        assert_eq!(
            (
                ok.name.as_str(),
                ok.host.as_str(),
                ok.port,
                ok.user.as_str()
            ),
            ("Дом", "server", 2222, "admin")
        );
        assert_eq!(ok.key_path.as_deref(), Some("/home/admin/.ssh/id_ed25519"));
        let no_key = profile_form_request("Дом", "192.0.2.10", "22", "admin", " ").unwrap();
        assert!(no_key.key_path.is_none());
        assert_eq!(
            profile_form_request("Дом", "::1", "22", "admin", "")
                .unwrap()
                .host,
            "::1"
        );

        assert!(
            profile_form_request("", "server", "22", "admin", "")
                .unwrap_err()
                .contains("имя")
        );
        assert!(
            profile_form_request(&"я".repeat(65), "server", "22", "admin", "")
                .unwrap_err()
                .contains("64")
        );
        assert!(
            profile_form_request("Дом", "", "22", "admin", "")
                .unwrap_err()
                .contains("хост")
        );
        assert!(
            profile_form_request("Дом", "bad host", "22", "admin", "")
                .unwrap_err()
                .contains("Хост")
        );
        assert!(
            profile_form_request("Дом", "999.1.1.1", "22", "admin", "")
                .unwrap_err()
                .contains("Хост")
        );
        assert!(
            profile_form_request("Дом", "-bad.example", "22", "admin", "")
                .unwrap_err()
                .contains("Хост")
        );
        assert!(profile_form_request("Дом", "server", "", "admin", "").is_err());
        assert!(
            profile_form_request("Дом", "server", "0", "admin", "")
                .unwrap_err()
                .contains("65535")
        );
        assert!(profile_form_request("Дом", "server", "70000", "admin", "").is_err());
        assert!(
            profile_form_request("Дом", "server", "22", "", "")
                .unwrap_err()
                .contains("пользовател")
        );
        assert!(profile_form_request("Дом", "server", "22", "-root", "").is_err());
        assert!(profile_form_request("Дом", "server", "22", "админ", "").is_err());
        assert!(
            profile_form_request("Дом", "server", "22", "admin", "relative/key")
                .unwrap_err()
                .contains("абсолютным")
        );
        assert!(
            profile_form_request("Дом", "server", "22", "admin", "/home/a;rm")
                .unwrap_err()
                .contains("недопустимые")
        );
    }

    #[test]
    fn submit_profile_form_sends_create_and_busy_blocks_duplicates() {
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let mut s = AppState::new();
        s.cmd_tx = Some(tx);
        s.term_new_name = TextEdit::new("Дом");
        s.term_new_host = TextEdit::new("server");
        s.term_new_port = TextEdit::new("22");
        s.term_new_user = TextEdit::new("admin");
        submit_term_profile(&mut s);
        assert!(s.term_profile_busy);
        assert!(s.term_profile_form_error.is_none());
        match rx.try_recv().unwrap() {
            NetCmd::TerminalProfileCreate {
                name,
                host,
                port,
                user,
                key_path,
            } => {
                assert_eq!(
                    (name.as_str(), host.as_str(), port, user.as_str()),
                    ("Дом", "server", 22, "admin")
                );
                assert!(key_path.is_none());
            }
            other => panic!("unexpected command: {other:?}"),
        }
        submit_term_profile(&mut s);
        assert!(rx.try_recv().is_err());

        s.term_profile_busy = false;
        s.term_new_host = TextEdit::new("");
        submit_term_profile(&mut s);
        assert!(!s.term_profile_busy);
        assert!(
            s.term_profile_form_error
                .as_deref()
                .is_some_and(|m| m.contains("хост"))
        );
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn profile_add_form_is_separate_from_saved_profiles_list() {
        let mut s = AppState::new();
        s.term_profiles = mock::demo_ssh_profiles();
        s.term_profiles_loaded = true;
        open_term_profiles(&mut s);
        assert!(s.term_profile_form_open);
        assert!(!s.term_profile_add_open);

        open_term_profile_add(&mut s);
        assert!(s.term_profile_add_open);
        s.term_profile_form_error = Some("ошибка".into());
        close_term_profile_add(&mut s);
        assert!(!s.term_profile_add_open);
        assert!(s.term_profile_form_open);
        assert!(s.term_profile_form_error.is_none());

        open_term_profile_add(&mut s);
        let profile = mock::demo_ssh_profiles().remove(0);
        s.apply_event(NetEvent::TerminalProfileCreated(profile));
        assert!(!s.term_profile_add_open);
        assert!(s.term_profile_form_open);
        assert_eq!(s.term_new_port.text, "22");

        s.term_profile_add_open = true;
        close_term_profiles(&mut s);
        assert!(!s.term_profile_form_open);
        assert!(!s.term_profile_add_open);
    }

    #[test]
    fn profile_manager_open_delete_connect_and_tty_toggle() {
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let mut s = AppState::new();
        s.cmd_tx = Some(tx);
        open_term_profiles(&mut s);
        assert!(s.term_profile_form_open);
        assert!(matches!(
            rx.try_recv().unwrap(),
            NetCmd::TerminalProfilesList
        ));
        close_term_profiles(&mut s);
        assert!(!s.term_profile_form_open);

        delete_term_profile(&mut s, "p1".into());
        assert!(s.term_profile_busy);
        match rx.try_recv().unwrap() {
            NetCmd::TerminalProfileDelete { id } => assert_eq!(id, "p1"),
            other => panic!("unexpected command: {other:?}"),
        }
        delete_term_profile(&mut s, "p2".into());
        assert!(rx.try_recv().is_err());
        s.term_profile_busy = false;

        open_term_profiles(&mut s);
        let _ = rx.try_recv();
        connect_term_profile(&mut s, "p2".into());
        assert!(!s.term_profile_form_open);
        match rx.try_recv().unwrap() {
            NetCmd::TerminalCreate {
                cols,
                rows,
                ssh_profile,
            } => {
                assert_eq!((cols, rows), (120, 32));
                assert_eq!(ssh_profile.as_deref(), Some("p2"));
            }
            other => panic!("unexpected command: {other:?}"),
        }

        assert!(!s.term_tty_mode);
        toggle_term_tty(&mut s);
        assert!(s.term_tty_mode && s.term_focus_pending);
        toggle_term_tty(&mut s);
        assert!(!s.term_tty_mode && s.term_focus_pending);
    }

    #[test]
    fn leaving_terminal_screen_closes_profile_manager_and_logout_resets_tty() {
        let mut s = mock_state(Screen::Terminal, true);
        s.term_profile_form_open = true;
        s.term_profile_form_error = Some("x".into());
        s.open_screen(Screen::Overview);
        assert!(!s.term_profile_form_open);
        assert!(s.term_profile_form_error.is_none());

        let mut s = mock_state(Screen::Terminal, true);
        s.term_tty_mode = true;
        s.term_profile_form_open = true;
        s.term_new_name = TextEdit::new("x");
        s.apply_event(NetEvent::LoggedOut { revoked: false });
        assert!(!s.term_tty_mode);
        assert!(!s.term_profile_form_open);
        assert!(s.term_profiles.is_empty());
        assert!(!s.term_profiles_loaded);
        assert!(s.term_new_name.text.is_empty());
        assert_eq!(s.term_new_port.text, "22");
    }

    #[test]
    fn escape_closes_profile_manager() {
        let mut s = mock_state(Screen::Terminal, true);
        s.term_profile_form_open = true;
        let mut tx = Tx::default();
        assert!(on_key(&mut s, &key_event(Key::Escape), &mut tx));
        assert!(!s.term_profile_form_open);
    }
    #[test]
    fn terminal_input_uses_fast_channel_and_falls_back_to_cmd_tx() {
        let (cmd_tx, mut cmd_rx) = tokio::sync::mpsc::unbounded_channel();
        let (term_tx, mut term_rx) = tokio::sync::mpsc::unbounded_channel();
        let mut s = AppState::new();
        s.cmd_tx = Some(cmd_tx);
        s.term_input_tx = Some(term_tx);
        s.send(NetCmd::TerminalInput(b"ls\r".to_vec()));
        assert!(cmd_rx.try_recv().is_err());
        assert_eq!(term_rx.try_recv().unwrap(), b"ls\r".to_vec());

        let (cmd_tx, mut cmd_rx) = tokio::sync::mpsc::unbounded_channel();
        let mut fallback = AppState::new();
        fallback.cmd_tx = Some(cmd_tx);
        fallback.send(NetCmd::TerminalInput(vec![3]));
        match cmd_rx.try_recv().unwrap() {
            NetCmd::TerminalInput(data) => assert_eq!(data, vec![3]),
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn docker_containers_event_refreshes_selected_inspector() {
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let mut s = AppState::new();
        s.cmd_tx = Some(tx);
        s.screen = Screen::Docker;
        s.docker_selected_id = Some("c1".into());
        s.docker_tab = DockerTab::Overview;
        s.apply_event(NetEvent::DockerContainers(ContainersResponse {
            containers: Vec::new(),
            available: true,
            error: None,
        }));
        let cmds = drain_commands(&mut rx);
        assert!(
            cmds.iter()
                .any(|c| matches!(c, NetCmd::DockerGet { id } if id == "c1"))
        );
        assert!(!cmds.iter().any(|c| matches!(c, NetCmd::DockerStats { .. })));

        s.docker_tab = DockerTab::Stats;
        s.apply_event(NetEvent::DockerContainers(ContainersResponse {
            containers: Vec::new(),
            available: true,
            error: None,
        }));
        let cmds = drain_commands(&mut rx);
        assert!(
            cmds.iter()
                .any(|c| matches!(c, NetCmd::DockerGet { id } if id == "c1"))
        );
        assert!(
            cmds.iter()
                .any(|c| matches!(c, NetCmd::DockerStats { id } if id == "c1"))
        );
    }

    #[test]
    fn services_errors_are_scoped_and_clear_old_list() {
        let mut s = AppState::new();
        s.services_scope = "user".into();
        s.services = vec![ServiceInfo {
            name: "demo-web.service".into(),
            scope: "user".into(),
            load: "loaded".into(),
            active: "active".into(),
            sub: "running".into(),
            description: "Demo web".into(),
        }];
        s.services_loaded = true;
        s.apply_event(NetEvent::OpsError {
            target: "services:system".into(),
            message: "system error".into(),
        });
        assert_eq!(s.services.len(), 1);
        assert!(s.services_error.is_none());

        s.apply_event(NetEvent::OpsError {
            target: "services:user".into(),
            message: "user error".into(),
        });
        assert!(s.services.is_empty());
        assert!(s.services_loaded);
        assert_eq!(s.services_error.as_deref(), Some("user error"));

        s.services_loaded = true;
        s.apply_event(NetEvent::ServicesListed(ServicesResponse {
            scope: "user".into(),
            services: Vec::new(),
            error: Some("server error".into()),
        }));
        assert!(s.services.is_empty());
        assert_eq!(s.services_error.as_deref(), Some("server error"));
    }

    #[test]
    fn service_logs_and_detail_ignore_stale_targets() {
        let mut s = AppState::new();
        s.service_logs_target = Some(("nginx.service".into(), "user".into()));
        s.service_logs_loading = true;
        s.apply_event(NetEvent::ServiceLogs {
            name: "nginx.service".into(),
            scope: "system".into(),
            logs: "wrong scope".into(),
        });
        assert!(s.services_logs.is_none());
        assert!(s.service_logs_loading);
        s.apply_event(NetEvent::ServiceLogsFailed {
            name: "other.service".into(),
            scope: "user".into(),
            message: "wrong name".into(),
        });
        assert!(s.service_logs_error.is_none());
        assert!(s.service_logs_loading);
        s.apply_event(NetEvent::ServiceLogs {
            name: "nginx.service".into(),
            scope: "user".into(),
            logs: "ok".into(),
        });
        assert_eq!(s.services_logs.as_ref().unwrap().1, "ok");
        assert!(!s.service_logs_loading);

        // Closing the log panel clears the target; a late failure is ignored.
        s.service_logs_target = None;
        s.service_logs_loading = false;
        s.apply_event(NetEvent::ServiceLogsFailed {
            name: "nginx.service".into(),
            scope: "user".into(),
            message: "late".into(),
        });
        assert!(s.service_logs_error.is_none());

        let a = ("nginx.service".to_string(), "user".to_string());
        let b = ("other.service".to_string(), "user".to_string());
        s.service_selected = Some(a.clone());
        s.service_detail_loading = true;
        let mut other_detail = mock::demo_service_detail();
        other_detail.name = b.0.clone();
        s.apply_event(NetEvent::ServiceDetail(other_detail));
        assert!(s.service_detail.is_none());
        assert!(s.service_detail_loading);
        s.apply_event(NetEvent::ServiceDetailFailed {
            name: b.0.clone(),
            scope: b.1.clone(),
            message: "stale".into(),
        });
        assert!(s.service_detail_error.is_none());
        assert!(s.service_detail_loading);
        let mut matching = mock::demo_service_detail();
        matching.name = a.0.clone();
        s.apply_event(NetEvent::ServiceDetail(matching));
        assert_eq!(s.service_detail.as_ref().unwrap().name, "nginx.service");
    }

    #[test]
    fn service_busy_clears_on_step_up_failure_cancel_and_finished() {
        let mut s = AppState::new();
        s.service_selected = Some(("demo-web.service".into(), "user".into()));
        s.step_up = Some(StepUpDialog {
            action: PendingAction::ServiceAction {
                name: "demo-web.service".into(),
                scope: "user".into(),
                action: "restart".into(),
            },
            message: "m".into(),
        });
        s.service_busy = true;
        s.apply_event(NetEvent::StepUpFailed("код неверен".into()));
        assert!(!s.service_busy);
        s.service_busy = true;
        s.cancel_step_up();
        assert!(!s.service_busy);
        s.service_busy = true;
        s.apply_event(NetEvent::ServiceActionFinished {
            name: "demo-web.service".into(),
            scope: "user".into(),
        });
        assert!(!s.service_busy);

        s.service_busy = true;
        s.apply_event(NetEvent::StepUpRequired(PendingAction::ServiceAction {
            name: "demo-web.service".into(),
            scope: "user".into(),
            action: "restart".into(),
        }));
        assert!(!s.service_busy);
    }

    #[test]
    fn files_search_stale_responses_and_directory_navigation() {
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let mut s = AppState::new();
        assert!(s.fs_path.is_empty() && s.fs_roots.is_empty());
        s.cmd_tx = Some(tx);
        // Search requires a loaded directory.
        s.request_fs_search("", "x");
        assert!(s.fs_search_error.is_some());
        assert!(rx.try_recv().is_err());

        s.fs_path = "/home/admin".into();
        s.fs_roots = vec!["/home/admin".into()];
        s.request_fs_search("/home/admin", "a");
        assert!(s.fs_search_loading);
        let root = "/home/admin".to_string();
        let query = "a".to_string();
        assert!(matches!(rx.try_recv().unwrap(), NetCmd::FsSearch { .. }));

        // A stale response for another query is ignored.
        s.fs_search_pending = Some((root.clone(), "b".into()));
        s.apply_event(NetEvent::FsSearchResults {
            root: root.clone(),
            query,
            response: mock::demo_search(),
        });
        assert!(s.fs_search.is_none());
        assert!(s.fs_search_loading);

        // Matching response applies and clears loading without touching fs_busy.
        s.fs_busy = true;
        s.fs_search_pending = Some((root.clone(), "b".into()));
        s.apply_event(NetEvent::FsSearchResults {
            root: root.clone(),
            query: "b".into(),
            response: mock::demo_search(),
        });
        assert!(s.fs_search.is_some());
        assert!(!s.fs_search_loading);
        assert!(s.fs_busy, "search must not clear mutation busy");

        // Directory change clears search state/query/results and saves roots.
        s.fs_search_query = TextEdit::new("b");
        s.fs_search_error = Some("old".into());
        s.apply_event(NetEvent::FsListed(FsListResponse {
            path: "/home/admin/apps/demo".into(),
            parent: Some(root.clone()),
            roots: vec![root.clone()],
            entries: Vec::new(),
        }));
        assert!(s.fs_search.is_none());
        assert!(s.fs_search_query.text.is_empty());
        assert!(s.fs_search_error.is_none());
        assert!(s.fs_search_pending.is_none());
        assert!(!s.fs_search_loading);
        assert_eq!(s.fs_roots, vec![root.clone()]);
        assert_eq!(s.fs_parent.as_deref(), Some(root.as_str()));
        // A late search result after navigation is ignored.
        s.fs_search_pending = None;
        s.apply_event(NetEvent::FsSearchResults {
            root: root.clone(),
            query: "b".into(),
            response: mock::demo_search(),
        });
        assert!(s.fs_search.is_none());

        // Logout resets path and roots.
        s.apply_event(NetEvent::LoggedOut { revoked: false });
        assert!(s.fs_path.is_empty());
        assert!(s.fs_roots.is_empty());
    }

    #[test]
    fn files_loading_flags_are_independent_of_mutation_busy() {
        let mut s = AppState::new();
        s.fs_busy = true;
        s.fs_search_pending = Some(("/home/admin".into(), "q".into()));
        s.fs_search_loading = true;
        s.apply_event(NetEvent::FsSearchFailed {
            root: "/home/admin".into(),
            query: "q".into(),
            message: "search error".into(),
        });
        assert!(!s.fs_search_loading);
        assert_eq!(s.fs_search_error.as_deref(), Some("search error"));
        assert!(s.fs_busy);

        s.fs_trash_loading = true;
        s.apply_event(NetEvent::FsTrashListed(TrashListResponse {
            entries: vec![],
        }));
        assert!(!s.fs_trash_loading);
        assert!(s.fs_busy);

        s.disks_loading = true;
        s.apply_event(NetEvent::DisksListed(mock::demo_disks()));
        assert!(!s.disks_loading);
        assert!(s.fs_busy);

        s.fs_trash_loading = true;
        s.apply_event(NetEvent::OpsError {
            target: "trash".into(),
            message: "trash error".into(),
        });
        assert!(!s.fs_trash_loading);
        assert!(s.fs_busy);
        s.disks_loading = true;
        s.apply_event(NetEvent::OpsError {
            target: "disks".into(),
            message: "disks error".into(),
        });
        assert!(!s.disks_loading);
        assert!(s.fs_busy);
        s.apply_event(NetEvent::FsOpResult {
            ok: false,
            message: "op failed".into(),
            refresh_trash: false,
        });
        assert!(!s.fs_busy);
    }

    #[test]
    fn firewall_poll_refreshes_expired_pending_once_per_transaction() {
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let mut s = AppState::new();
        s.cmd_tx = Some(tx);
        let mut status = mock::demo_firewall_status();
        status.pending = Some(PendingInfo {
            tx_id: "tx-expired".into(),
            expires_at_ms: 1_000_000,
        });
        s.fw_status = Some(status);
        let mut tx_ui = Tx::default();
        assert!(!poll(&mut s, 999.0, &mut tx_ui));
        assert!(rx.try_recv().is_err());
        assert!(poll(&mut s, 1000.0, &mut tx_ui));
        assert!(matches!(rx.try_recv().unwrap(), NetCmd::FirewallStatus));
        assert!(!poll(&mut s, 1001.0, &mut tx_ui));
        assert!(rx.try_recv().is_err());
        // New pending transaction gets its own refresh.
        let mut status = mock::demo_firewall_status();
        status.pending = Some(PendingInfo {
            tx_id: "tx-next".into(),
            expires_at_ms: 1_000_000,
        });
        s.fw_status = Some(status);
        assert!(poll(&mut s, 1002.0, &mut tx_ui));
        assert!(matches!(rx.try_recv().unwrap(), NetCmd::FirewallStatus));
    }

    #[test]
    fn devices_audit_and_history_failures_finish_loading() {
        let mut s = AppState::new();
        s.devices_loaded = false;
        s.apply_event(NetEvent::DevicesFailed("devices down".into()));
        assert!(s.devices_loaded);
        assert_eq!(s.devices_error.as_deref(), Some("devices down"));
        s.apply_event(NetEvent::Devices(vec![]));
        assert!(s.devices_error.is_none());

        s.audit_loaded = false;
        s.apply_event(NetEvent::AuditFailed("audit down".into()));
        assert!(s.audit_loaded);
        assert_eq!(s.audit_error.as_deref(), Some("audit down"));
        s.apply_event(NetEvent::Audit(vec![]));
        assert!(s.audit_error.is_none());

        s.history_range = "1h".into();
        s.apply_event(NetEvent::HistoryFailed {
            range: "24h".into(),
            message: "ignored".into(),
        });
        assert!(s.remote_history_error.is_none());
        s.apply_event(NetEvent::HistoryFailed {
            range: "1h".into(),
            message: "history down".into(),
        });
        assert_eq!(s.remote_history_error.as_deref(), Some("history down"));
        s.apply_event(NetEvent::History(HistoryResponse {
            range: "1h".into(),
            step: "1m".into(),
            series: Vec::new(),
        }));
        assert!(s.remote_history_error.is_none());
        assert!(s.remote_history.is_some());
    }

    #[test]
    fn legacy_config_dir_migrates_to_trihelm() {
        let base = std::env::temp_dir().join(format!(
            "trihelm-config-migrate-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&base);
        let legacy = base.join("old");
        let new = base.join("new");
        std::fs::create_dir_all(&legacy).unwrap();
        std::fs::write(legacy.join("config.json"), "{}").unwrap();
        let migrated = migrate_legacy_dir(new.clone(), legacy.clone());
        assert_eq!(migrated, new);
        assert!(new.join("config.json").exists());
        assert!(!legacy.exists());
        let _ = std::fs::remove_dir_all(&base);
    }

    fn chrono_like_utc(ms: u64) -> String {
        let secs = ms / 1000;
        let days = secs / 86_400;
        let rem = secs % 86_400;
        // Civil-from-days (Howard Hinnant), epoch 1970-01-01.
        let z = days as i64 + 719_468;
        let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
        let doe = (z - era * 146_097) as u64;
        let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
        let y = yoe as i64 + era * 400;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let d = doy - (153 * mp + 2) / 5 + 1;
        let m = if mp < 10 { mp + 3 } else { mp - 9 };
        let y = if m <= 2 { y + 1 } else { y };
        format!(
            "{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02} UTC",
            rem / 3600,
            (rem % 3600) / 60,
            rem % 60
        )
    }

    #[test]
    fn palette_includes_entity_metadata_and_quick_actions() {
        let dir = temp_config_dir("palette-meta");
        let mut s = mock_state(Screen::Overview, false);
        s.config_dir = dir.clone();
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        s.cmd_tx = Some(tx);

        // Search hits metadata: container image, service description, file path and port.
        s.open_palette();
        s.palette_query = TextEdit::new("ghcr.io/example");
        let found = s.visible_commands();
        assert!(found.iter().any(|c| c.category == "Контейнер"
            && matches!(&c.action, CommandAction::OpenContainer { id } if id == "9f2c1a4b7e")));
        assert!(
            found
                .iter()
                .any(|c| matches!(&c.action, CommandAction::RestartContainer { id, .. } if id == "9f2c1a4b7e"))
        );

        s.palette_query = TextEdit::new("syncthing");
        assert!(s.visible_commands().iter().any(|c| c.category == "Служба"));
        s.palette_query = TextEdit::new("notes.md");
        assert!(s.visible_commands().iter().any(|c| c.category == "Файл"));
        s.palette_query = TextEdit::new("8787");
        let ports: Vec<_> = s
            .visible_commands()
            .into_iter()
            .filter(|c| c.category == "Порт")
            .collect();
        assert_eq!(ports.len(), 1);
        assert!(matches!(
            ports[0].action,
            CommandAction::OpenPort { port: 8787, .. }
        ));
        s.palette_query = TextEdit::new("restart");
        assert!(
            s.visible_commands()
                .iter()
                .any(|c| matches!(c.action, CommandAction::RestartContainer { .. }))
        );

        // Open container: navigates to Docker, selects the container and requests details.
        s.palette_query = TextEdit::new("Контейнер: relay");
        s.palette_index = 0;
        assert!(s.palette_execute());
        assert_eq!(s.screen, Screen::Docker);
        assert_eq!(s.docker_selected_id.as_deref(), Some("3b7d8e1f20"));
        let cmds = drain_commands(&mut rx);
        assert!(
            cmds.iter()
                .any(|c| matches!(c, NetCmd::DockerGet { id } if id == "3b7d8e1f20"))
        );

        // Restart container: opens the standard confirmation dialog instead of acting silently.
        s.open_palette();
        s.palette_query = TextEdit::new("Перезапустить контейнер relay");
        s.palette_index = 0;
        assert!(s.palette_execute());
        let confirm = s.confirm.as_ref().expect("restart confirmation");
        assert!(matches!(
            &confirm.action,
            PendingAction::DockerAction { id, name, action }
                if id == "3b7d8e1f20" && name == "relay" && action == "restart"
        ));
        assert!(!confirm.danger);
        s.confirm = None;

        // Service: navigates and requests the unit details.
        s.open_palette();
        s.palette_query = TextEdit::new("Служба: syncthing");
        s.palette_index = 0;
        assert!(s.palette_execute());
        assert_eq!(s.screen, Screen::Services);
        assert_eq!(
            s.service_selected,
            Some(("syncthing.service".into(), "user".into()))
        );
        let cmds = drain_commands(&mut rx);
        assert!(cmds.iter().any(|c| matches!(
            c,
            NetCmd::ServicesShow { name, scope } if name == "syncthing.service" && scope == "user"
        )));

        // Folder entry: navigates Files into that directory.
        s.open_palette();
        s.palette_query = TextEdit::new("Папка: trihelm");
        s.palette_index = 0;
        assert!(s.palette_execute());
        assert_eq!(s.screen, Screen::Files);
        assert_eq!(s.fs_path, "/home/admin/apps/demo");
        let cmds = drain_commands(&mut rx);
        assert!(cmds.iter().any(|c| matches!(
            c,
            NetCmd::FsList { path, .. } if path == "/home/admin/apps/demo"
        )));

        // Port entry: navigates Network to the Ports tab.
        s.open_palette();
        s.palette_query = TextEdit::new("Порт :9443");
        s.palette_index = 0;
        assert!(s.palette_execute());
        assert_eq!(s.screen, Screen::Network);
        assert_eq!(s.net_tab, NetworkTab::Ports);

        // New terminal action: switches to Terminal and creates a session.
        s.open_palette();
        s.palette_query = TextEdit::new("Новый терминал");
        s.palette_index = 0;
        assert!(s.palette_execute());
        assert_eq!(s.screen, Screen::Terminal);
        let cmds = drain_commands(&mut rx);
        assert!(
            cmds.iter()
                .any(|c| matches!(c, NetCmd::TerminalCreate { .. }))
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn terminal_resize_tracks_console_grid_and_updates_session_badge() {
        let dir = temp_config_dir("term-resize");
        let mut s = mock_state(Screen::Terminal, false);
        s.config_dir = dir.clone();
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        s.cmd_tx = Some(tx);
        let active = s.term_active.clone().unwrap();

        s.resize_terminal(127, 31);
        assert_eq!(s.term_pty_desired, Some((127, 31)));
        assert_eq!(s.term_pty_sent, Some((127, 31)));
        let sess = s.term_sessions.iter().find(|x| x.id == active).unwrap();
        assert_eq!((sess.cols, sess.rows), (127, 31));
        let cmds = drain_commands(&mut rx);
        assert!(matches!(
            cmds.as_slice(),
            [NetCmd::TerminalResize {
                cols: 127,
                rows: 31
            }]
        ));

        // Same grid does not resend.
        s.resize_terminal(127, 31);
        assert!(drain_commands(&mut rx).is_empty());

        // Reconnect resends the desired size even if the layout did not change.
        s.term_pty_sent = None;
        s.flush_terminal_size();
        let cmds = drain_commands(&mut rx);
        assert!(matches!(
            cmds.as_slice(),
            [NetCmd::TerminalResize {
                cols: 127,
                rows: 31
            }]
        ));

        // Clamps absurd sizes.
        s.resize_terminal(1, 1);
        assert_eq!(s.term_pty_desired, Some((20, 4)));
        let cmds = drain_commands(&mut rx);
        assert!(matches!(
            cmds.as_slice(),
            [NetCmd::TerminalResize { cols: 20, rows: 4 }]
        ));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn remote_node_switch_resets_host_state_and_ignores_local_ticks() {
        let mut s = mock_state(Screen::Overview, false);
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        s.cmd_tx = Some(tx);

        s.switch_active_node(Some("node_a1b2c3d4".into()));
        assert_eq!(s.active_node.as_deref(), Some("node_a1b2c3d4"));
        assert_eq!(s.active_node_name().as_deref(), Some("vps-frankfurt"));
        assert!(s.snapshot.is_none());
        assert!(s.history.is_empty());
        assert!(!s.docker_loaded);
        assert!(!s.fs_loaded);
        let cmds = drain_commands(&mut rx);
        assert!(cmds.iter().any(|c| matches!(
            c,
            NetCmd::SetActiveNode { node_id: Some(id) } if id == "node_a1b2c3d4"
        )));
        assert!(cmds.iter().any(|c| matches!(c, NetCmd::RefreshSnapshot)));

        // Local hub push ticks are ignored while remote management is active...
        let local = mock::demo_snapshot(mock::DEMO_NOW_MS - 1000);
        s.apply_event(NetEvent::Tick(local.clone()));
        assert!(s.snapshot.is_none());
        // ...but remote poll snapshots update live state.
        let remote = mock::demo_snapshot(mock::DEMO_NOW_MS);
        s.apply_event(NetEvent::NodeSnapshot(remote.clone()));
        assert_eq!(s.snapshot.as_ref().map(|x| x.ts_ms), Some(remote.ts_ms));

        // Switching back restores local management and sends a fresh local snapshot request.
        s.switch_active_node(None);
        assert!(s.active_node.is_none());
        assert!(s.active_node_name().is_none());
        let cmds = drain_commands(&mut rx);
        assert!(
            cmds.iter()
                .any(|c| matches!(c, NetCmd::SetActiveNode { node_id: None }))
        );
        s.apply_event(NetEvent::Tick(local.clone()));
        assert_eq!(s.snapshot.as_ref().map(|x| x.ts_ms), Some(local.ts_ms));
    }

    #[test]
    fn demo_fixtures_share_one_reference_date() {
        let now_ms = crate::mock::DEMO_NOW_MS;
        let datetime = chrono_like_utc(now_ms);
        assert_eq!(datetime, "2026-12-20 16:42:00 UTC");
        let snap = crate::mock::demo_snapshot(now_ms);
        assert!(snap.ts_ms <= now_ms);
        let term = crate::mock::demo_terminal_output();
        assert!(term.contains("2026-12-20"));
        let history = crate::mock::demo_history(now_ms);
        assert_eq!(history.last().map(|s| s.ts_ms), Some(now_ms));
        let audit = crate::mock::demo_audit();
        assert!(!audit.is_empty());
    }

    #[test]
    fn api_token_form_builds_project_scopes_and_handles_events() {
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let mut s = AppState::new();
        s.cmd_tx = Some(tx);

        s.submit_api_token();
        assert!(
            s.token_form_error
                .as_deref()
                .is_some_and(|m| m.contains("имя"))
        );
        assert!(!s.token_busy);
        assert!(rx.try_recv().is_err());

        s.token_name = TextEdit::new("deploy-blog");
        s.token_scopes = TextEdit::new("read, docker");
        s.token_projects = TextEdit::new("blog, shop");
        s.token_elevated = true;
        s.submit_api_token();
        assert!(s.token_busy);
        match rx.try_recv().unwrap() {
            NetCmd::TokenCreate { request } => {
                assert_eq!(request.name, "deploy-blog");
                assert_eq!(
                    request.scopes,
                    vec![
                        "read".to_string(),
                        "docker".to_string(),
                        "project:blog".to_string(),
                        "project:shop".to_string()
                    ]
                );
                assert!(request.elevated);
            }
            other => panic!("unexpected command: {other:?}"),
        }
        let info = ApiTokenInfo {
            id: "tok_1".into(),
            name: "deploy-blog".into(),
            prefix: "trihelm_pat_abc".into(),
            scopes: vec!["docker".into(), "project:blog".into()],
            elevated: false,
            created_at: 1,
            expires_at: None,
            last_used_at: None,
            revoked_at: None,
        };
        s.apply_event(NetEvent::ApiTokenCreated(ApiTokenCreated {
            token: "trihelm_pat_secret".into(),
            info: info.clone(),
        }));
        assert!(!s.token_busy);
        assert!(
            s.token_created
                .as_ref()
                .is_some_and(|c| c.token == "trihelm_pat_secret")
        );
        assert!(s.token_name.text.is_empty());
        assert!(!s.token_elevated);
        s.dismiss_created_token();
        assert!(s.token_created.is_none());

        s.apply_event(NetEvent::ApiTokens(vec![info]));
        assert!(s.api_tokens_loaded);
        assert_eq!(s.api_tokens.len(), 1);
        s.apply_event(NetEvent::ApiTokensFailed("boom".into()));
        assert_eq!(s.api_tokens_error.as_deref(), Some("boom"));

        s.token_busy = true;
        s.apply_event(NetEvent::ApiTokenFailed("validation".into()));
        assert!(!s.token_busy);
        assert_eq!(s.token_form_error.as_deref(), Some("validation"));

        // Wildcard project selector and default read scope.
        s.token_name = TextEdit::new("wild");
        s.token_scopes = TextEdit::new("");
        s.token_projects = TextEdit::new("*");
        s.submit_api_token();
        match rx.try_recv().unwrap() {
            NetCmd::TokenCreate { request } => {
                assert_eq!(request.scopes, vec!["project:*".to_string()]);
            }
            other => panic!("unexpected command: {other:?}"),
        }
        s.token_busy = false;
        s.token_name = TextEdit::new("default-read");
        s.token_scopes = TextEdit::new("");
        s.token_projects = TextEdit::new("");
        s.submit_api_token();
        match rx.try_recv().unwrap() {
            NetCmd::TokenCreate { request } => {
                assert_eq!(request.scopes, vec!["read".to_string()]);
            }
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn token_pending_action_replays_after_step_up() {
        let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();
        let mut s = AppState::new();
        s.cmd_tx = Some(tx);
        s.apply_event(NetEvent::StepUpRequired(PendingAction::TokenCreate {
            request: ApiTokenCreateRequest {
                name: "deploy".into(),
                scopes: vec!["docker".into(), "project:blog".into()],
                elevated: false,
                expires_in_days: None,
            },
        }));
        assert!(s.step_up.is_some());
        assert!(!s.token_busy);
    }

    #[test]
    fn tunnel_controls_confirm_and_events() {
        let mut s = AppState::new();
        s.user = Some(UserInfo {
            username: "admin".into(),
            role: "owner".into(),
        });

        s.request_tunnel_enable();
        let confirm = s.confirm.as_ref().expect("enable confirmation");
        assert!(matches!(confirm.action, PendingAction::TunnelEnable));
        assert!(confirm.message.to_lowercase().contains("opentunnel"));
        assert!(!confirm.danger);
        s.confirm = None;

        s.request_tunnel_disable();
        let confirm = s.confirm.as_ref().expect("disable confirmation");
        assert!(matches!(confirm.action, PendingAction::TunnelDisable));
        assert!(confirm.danger);
        s.confirm = None;

        s.apply_event(NetEvent::StepUpRequired(PendingAction::TunnelEnable));
        assert!(s.step_up.is_some());
        assert!(s.step_up.as_ref().unwrap().message.contains("OpenTunnel"));
        assert!(!s.tunnel_busy);

        s.tunnel_busy = true;
        s.apply_event(NetEvent::TunnelStatus(TunnelStatusResponse {
            enabled: true,
            phase: "connecting".into(),
            url: None,
            target: None,
            last_error: None,
            connected_at: None,
            connections: 0,
        }));
        assert!(!s.tunnel_busy);
        assert!(s.tunnel_loaded);
        assert_eq!(s.tunnel_status.as_ref().unwrap().phase, "connecting");

        s.apply_event(NetEvent::TunnelStatus(TunnelStatusResponse {
            enabled: true,
            phase: "connected".into(),
            url: Some("https://abc.example.opentunnel.xyz".into()),
            target: Some("127.0.0.1:8787".into()),
            last_error: None,
            connected_at: Some(42),
            connections: 1,
        }));
        assert_eq!(
            s.tunnel_status.as_ref().unwrap().url.as_deref(),
            Some("https://abc.example.opentunnel.xyz")
        );

        s.tunnel_busy = true;
        s.apply_event(NetEvent::TunnelFailed("network down".into()));
        assert!(!s.tunnel_busy);
        assert_eq!(s.tunnel_error.as_deref(), Some("network down"));
        assert_eq!(s.toast.as_ref().unwrap().kind, ToastKind::Error);
    }

    #[test]
    fn settings_scene_renders_opentunnel_panel() {
        let mut s = AppState::new();
        scene_settings(&mut s);
        assert!(s.tunnel_loaded);
        assert_eq!(s.tunnel_status.as_ref().unwrap().phase, "connected");
        let rt = rune::Runtime::new(
            s,
            crate::view::view,
            (1280.0, 800.0),
            rune::Env::new(true, 1.0),
        );
        let mut rt = rt;
        rt.frame(0.0);
        let keys: Vec<String> = rt.elements().into_iter().filter_map(|el| el.key).collect();
        assert!(keys.iter().any(|k| k == "tunnel-disable"), "{keys:?}");
        assert!(keys.iter().any(|k| k == "tunnel-refresh"));
    }

    #[test]
    fn fleet_history_selection_and_events() {
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let mut s = AppState::new();
        s.cmd_tx = Some(tx);
        s.select_fleet_node("node_a".into());
        assert!(s.fleet_history_busy);
        assert_eq!(s.fleet_selected.as_deref(), Some("node_a"));
        let cmds: Vec<NetCmd> = std::iter::from_fn(|| rx.try_recv().ok()).collect();
        assert!(cmds.iter().any(|c| matches!(
            c,
            NetCmd::FleetNodeHistory { node_id, hours } if node_id == "node_a" && *hours == 24
        )));
        assert!(cmds.iter().any(|c| matches!(
            c,
            NetCmd::FleetNodeProbe { node_id } if node_id == "node_a"
        )));

        let history = FleetNodeHistoryResponse {
            node_id: "node_a".into(),
            hours: 24,
            points: vec![FleetHealthPoint {
                ts_ms: 1000,
                online: true,
                cpu_pct: Some(12.0),
                mem_used: Some(100),
                mem_total: Some(200),
                uptime_s: Some(50),
            }],
            uptime_pct: Some(100.0),
        };
        // Late response for another node is ignored.
        s.apply_event(NetEvent::FleetHistory(FleetNodeHistoryResponse {
            node_id: "node_b".into(),
            ..history.clone()
        }));
        assert!(s.fleet_history.is_none());
        assert!(s.fleet_history_busy);
        s.apply_event(NetEvent::FleetHistory(history));
        assert!(!s.fleet_history_busy);
        assert_eq!(s.fleet_history.as_ref().unwrap().node_id, "node_a");
        assert!(s.fleet_history_error.is_none());

        s.fleet_history_busy = true;
        s.apply_event(NetEvent::FleetHistoryFailed {
            node_id: "node_a".into(),
            message: "offline".into(),
        });
        assert!(!s.fleet_history_busy);
        assert_eq!(s.fleet_history_error.as_deref(), Some("offline"));

        // Selecting local also requests history.
        s.select_fleet_node("local".into());
        assert!(s.fleet_history_busy);
        assert!(!s.fleet_probe_busy);
        assert!(matches!(
            rx.try_recv().unwrap(),
            NetCmd::FleetNodeHistory { node_id, .. } if node_id == "local"
        ));
    }

    #[test]
    fn host_user_actions_and_events() {
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let mut s = AppState::new();
        s.cmd_tx = Some(tx);
        s.host_user_new_name = TextEdit::new("alice");
        s.host_user_new_shell = TextEdit::new("/bin/bash");
        s.host_user_new_groups = TextEdit::new("devs, sudo");
        s.request_host_user_create();
        assert!(s.host_users_busy);
        match rx.try_recv().unwrap() {
            NetCmd::HostUserCreate { request } => {
                assert_eq!(request.username, "alice");
                assert_eq!(request.shell.as_deref(), Some("/bin/bash"));
                assert_eq!(request.groups, vec!["devs", "sudo"]);
            }
            other => panic!("unexpected command: {other:?}"),
        }
        s.apply_event(NetEvent::HostUserActionDone("Пользователь создан".into()));
        assert!(!s.host_users_busy);
        assert!(s.host_user_new_name.text.is_empty());
        assert!(s.host_user_new_groups.text.is_empty());

        // Edit flow loads current shell/groups and sends an update request.
        s.host_users = Some(HostUsersListResponse {
            available: true,
            users: vec![HostUser {
                username: "alice".into(),
                uid: 1501,
                gid: 1501,
                primary_group: "alice".into(),
                gecos: String::new(),
                home: "/home/alice".into(),
                shell: "/bin/bash".into(),
                locked: false,
                system: false,
                protected: false,
                groups: vec!["devs".into()],
            }],
            groups: Vec::new(),
            shells: vec!["/bin/bash".into()],
            error: None,
        });
        s.start_host_user_edit("alice");
        assert_eq!(s.host_user_edit.as_deref(), Some("alice"));
        assert_eq!(s.host_user_edit_shell.text, "/bin/bash");
        assert_eq!(s.host_user_edit_groups.text, "devs");
        s.host_user_edit_shell = TextEdit::new("/bin/sh");
        s.host_user_edit_groups = TextEdit::new("ops");
        s.submit_host_user_edit();
        match rx.try_recv().unwrap() {
            NetCmd::HostUserUpdate { request } => {
                assert_eq!(request.username, "alice");
                assert_eq!(request.shell.as_deref(), Some("/bin/sh"));
                assert_eq!(request.groups, Some(vec!["ops".to_string()]));
                assert!(request.locked.is_none());
            }
            other => panic!("unexpected command: {other:?}"),
        }
        s.host_users_busy = false;

        s.request_host_user_lock("alice", true);
        match rx.try_recv().unwrap() {
            NetCmd::HostUserUpdate { request } => {
                assert_eq!(request.locked, Some(true));
                assert!(request.shell.is_none() && request.groups.is_none());
            }
            other => panic!("unexpected command: {other:?}"),
        }
        s.host_users_busy = false;

        s.request_host_user_delete("alice");
        assert!(matches!(
            s.confirm.as_ref().map(|c| &c.action),
            Some(PendingAction::HostUserDelete { request })
                if request.username == "alice" && !request.remove_home
        ));
        s.confirm = None;

        s.host_group_new_name = TextEdit::new("ops");
        s.request_host_group_create();
        assert!(matches!(
            rx.try_recv().unwrap(),
            NetCmd::HostGroupCreate { name } if name == "ops"
        ));
        s.apply_event(NetEvent::HostUserActionFailed("boom".into()));
        assert!(!s.host_users_busy);
        assert_eq!(s.host_users_form_error.as_deref(), Some("boom"));

        s.apply_event(NetEvent::HostUsers(HostUsersListResponse {
            available: true,
            users: Vec::new(),
            groups: Vec::new(),
            shells: Vec::new(),
            error: None,
        }));
        assert!(s.host_users_loaded);
        assert!(!s.host_users_loading);
        assert!(s.host_users.as_ref().unwrap().available);
    }

    #[test]
    fn host_users_scene_renders_actions() {
        let mut s = AppState::new();
        scene_host_users(&mut s);
        let mut rt = rune::Runtime::new(
            s,
            crate::view::view,
            (1280.0, 800.0),
            rune::Env::new(true, 1.0),
        );
        rt.frame(0.0);
        let keys: Vec<String> = rt.elements().into_iter().filter_map(|el| el.key).collect();
        assert!(keys.iter().any(|k| k == "host-user-create"), "{keys:?}");
        assert!(
            keys.iter().any(|k| k == "host-user-delete-alice"),
            "{keys:?}"
        );
        assert!(keys.iter().any(|k| k == "host-group-create"));
    }

    #[test]
    fn backup_actions_and_events() {
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let mut s = AppState::new();
        s.cmd_tx = Some(tx);

        s.request_backup_create();
        assert!(matches!(
            s.confirm.as_ref().map(|c| &c.action),
            Some(PendingAction::BackupCreate)
        ));
        s.confirm = None;

        s.request_backup_verify("bak_1");
        assert!(s.backups_busy);
        assert!(matches!(
            rx.try_recv().unwrap(),
            NetCmd::BackupVerify { id } if id == "bak_1"
        ));
        s.apply_event(NetEvent::BackupVerifyDone(BackupVerifyResponse {
            ok: true,
            id: "bak_1".into(),
            size_bytes: 10,
            sha256: "aa".into(),
            entries: Vec::new(),
            error: None,
        }));
        assert!(!s.backups_busy);
        assert!(s.backup_notice.as_deref().unwrap().contains("исправен"));

        s.request_backup_restore("bak_1");
        assert!(matches!(
            s.confirm.as_ref().map(|c| &c.action),
            Some(PendingAction::BackupRestore { id }) if id == "bak_1"
        ));
        s.confirm = None;

        s.backups_busy = true;
        s.apply_event(NetEvent::Backups(BackupListResponse {
            backups: Vec::new(),
            pending_restore: Some(PendingRestoreInfo {
                backup_id: "bak_1".into(),
                staged_at_ms: 5,
                entries: vec!["trihelm.db".into(), "master.key".into()],
            }),
        }));
        assert!(s.backups_loaded);
        assert!(!s.backups_loading);
        assert_eq!(
            s.backups
                .as_ref()
                .unwrap()
                .pending_restore
                .as_ref()
                .unwrap()
                .backup_id,
            "bak_1"
        );
        s.apply_event(NetEvent::BackupActionFailed("boom".into()));
        assert!(!s.backups_busy);
        assert_eq!(s.backup_notice.as_deref(), Some("boom"));
    }

    #[test]
    fn legacy_config_migrates_to_default_profile_with_initial_selection() {
        let dir = temp_config_dir("profile-migrate");
        std::fs::create_dir_all(&dir).unwrap();
        let pin = "ab".repeat(32);
        save_config_to(
            &dir,
            &ClientConfig {
                base_url: "192.0.2.10:9443".into(),
                pin: pin.clone(),
                ..Default::default()
            },
        );
        let s = AppState::new_in(dir.clone());
        assert_eq!(s.active_profile_id, "default");
        assert_eq!(s.server_profiles.len(), 1);
        assert_eq!(s.server_profiles[0].id, "default");
        assert_eq!(s.server_profiles[0].name, "192.0.2.10:9443");
        assert_eq!(s.server_profiles[0].pin, pin);
        assert_eq!(s.base_url.text, "192.0.2.10:9443");
        assert_eq!(s.pin.text, pin);
        let snapshot = s.config_snapshot();
        assert_eq!(snapshot.profiles, s.server_profiles);
        assert_eq!(snapshot.active_profile, "default");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn add_switch_and_delete_server_profiles() {
        let dir = temp_config_dir("profile-actions");
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let mut s = AppState::new_in(dir.clone());
        s.cmd_tx = Some(tx);
        let pin = "ab".repeat(32);

        s.toggle_profile_add();
        assert!(s.profile_add_open);
        s.profile_new_name = TextEdit::new("Работа");
        s.profile_new_url = TextEdit::new("192.0.2.50:9443");
        s.profile_new_pin = TextEdit::new("bad");
        s.add_profile_and_switch();
        assert!(s.profile_new_error.as_deref().unwrap().contains("64"));
        assert!(s.server_profiles.is_empty());

        s.profile_new_pin = TextEdit::new(pin.clone());
        s.add_profile_and_switch();
        assert_eq!(s.server_profiles.len(), 1);
        let added = s.server_profiles[0].clone();
        assert_eq!(added.name, "Работа");
        assert_eq!(added.base_url, "https://192.0.2.50:9443");
        assert_eq!(s.active_profile_id, added.id);
        assert_eq!(s.base_url.text, "https://192.0.2.50:9443");
        assert!(s.busy && s.restoring);
        assert!(!s.profile_add_open);
        assert!(matches!(
            rx.try_recv().unwrap(),
            NetCmd::SwitchProfile { profile, .. } if profile == added.id
        ));
        let saved = load_config_from(&dir);
        assert_eq!(saved.active_profile, added.id);
        assert_eq!(saved.profiles, s.server_profiles);

        // No stored session yet: the worker reports RestoreResult(ok=false) and the client
        // stays on the Connect stage with the new profile's address prefilled.
        s.apply_event(NetEvent::RestoreResult {
            ok: false,
            error: None,
        });
        assert!(!s.busy && !s.restoring);
        assert_eq!(s.stage, LoginStage::Connect);
        assert_eq!(s.base_url.text, "https://192.0.2.50:9443");

        // Duplicate URL+pin is rejected with the existing profile name.
        s.toggle_profile_add();
        s.profile_new_name = TextEdit::new("Дубль");
        s.profile_new_url = TextEdit::new("https://192.0.2.50:9443");
        s.profile_new_pin = TextEdit::new(pin.clone());
        s.add_profile_and_switch();
        assert!(
            s.profile_new_error
                .as_deref()
                .unwrap()
                .contains("уже добавлен")
        );
        assert_eq!(s.server_profiles.len(), 1);
        s.cancel_profile_add();
        assert!(!s.profile_add_open);

        // A second saved profile can be switched to and deleted when not active.
        s.server_profiles.push(ServerProfile {
            id: "srv_second".into(),
            name: "Второй".into(),
            base_url: "https://192.0.2.60:9443".into(),
            pin: pin.clone(),
        });
        s.persist_config();
        s.request_delete_server_profile(&added.id);
        assert!(s.confirm.is_none(), "active profile cannot be deleted");
        s.request_delete_server_profile("srv_second");
        assert!(matches!(
            s.confirm.as_ref().map(|c| &c.action),
            Some(PendingAction::ServerProfileDelete { id, .. }) if id == "srv_second"
        ));
        s.confirm = None;

        s.switch_profile("srv_second");
        assert_eq!(s.active_profile_id, "srv_second");
        assert_eq!(s.base_url.text, "https://192.0.2.60:9443");
        assert!(s.busy && s.restoring);
        assert!(matches!(
            rx.try_recv().unwrap(),
            NetCmd::SwitchProfile { profile, .. } if profile == "srv_second"
        ));
        s.apply_event(NetEvent::RestoreResult {
            ok: false,
            error: None,
        });

        // Switching back and deleting the old, now non-active profile clears its token.
        s.switch_profile(&added.id);
        let _ = rx.try_recv();
        s.apply_event(NetEvent::RestoreResult {
            ok: false,
            error: None,
        });
        s.delete_server_profile("srv_second");
        assert!(matches!(
            rx.try_recv().unwrap(),
            NetCmd::ProfileDelete { profile } if profile == "srv_second"
        ));
        assert_eq!(s.server_profiles.len(), 1);
        assert_eq!(s.active_profile_id, added.id);
        let saved = load_config_from(&dir);
        assert_eq!(saved.profiles.len(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn settings_scene_renders_server_profiles_panel() {
        let mut s = AppState::new();
        scene_settings(&mut s);
        assert_eq!(s.server_profiles.len(), 2);
        assert_eq!(s.active_profile_name(), "Домашний сервер");
        let mut rt = rune::Runtime::new(
            s,
            crate::view::view,
            (1280.0, 800.0),
            rune::Env::new(true, 1.0),
        );
        rt.frame(0.0);
        let keys: Vec<String> = rt.elements().into_iter().filter_map(|el| el.key).collect();
        assert!(keys.iter().any(|k| k == "profile-add-toggle"), "{keys:?}");
        assert!(
            keys.iter().any(|k| k == "profile-switch-srv_vps"),
            "{keys:?}"
        );
        assert!(
            keys.iter().any(|k| k == "profile-delete-srv_vps"),
            "{keys:?}"
        );
        assert!(!keys.iter().any(|k| k == "profile-switch-default"));
    }

    #[test]
    fn policy_actions_and_events() {
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let mut s = AppState::new();
        s.cmd_tx = Some(tx);
        let sample = Policy {
            id: "pol_1".into(),
            name: "Nginx".into(),
            kind: "service_active".into(),
            target: "nginx.service".into(),
            scope: Some("system".into()),
            enabled: true,
            created_at_ms: 1,
            updated_at_ms: 1,
        };

        s.request_policies();
        assert!(s.policies_loading);
        assert!(matches!(rx.try_recv().unwrap(), NetCmd::PoliciesRefresh));
        s.apply_event(NetEvent::Policies(PolicyListResponse {
            policies: vec![sample],
        }));
        assert!(s.policies_loaded && !s.policies_loading);
        assert_eq!(s.policies.len(), 1);

        s.toggle_policy_form();
        assert!(s.policy_form_open);
        assert_eq!(s.policy_new_kind, "service_active");
        s.submit_policy();
        assert!(s.policy_new_error.is_some());
        s.policy_new_name = TextEdit::new("App service");
        s.policy_new_target = TextEdit::new("app.service");
        s.policy_new_scope = "user".into();
        s.submit_policy();
        assert!(s.policy_busy && s.policy_creating && !s.policy_form_open);
        match rx.try_recv().unwrap() {
            NetCmd::PolicyCreate { request } => {
                assert_eq!(request.name, "App service");
                assert_eq!(request.kind, "service_active");
                assert_eq!(request.target, "app.service");
                assert_eq!(request.scope.as_deref(), Some("user"));
                assert_eq!(request.enabled, Some(true));
            }
            other => panic!("unexpected {other:?}"),
        }
        s.apply_event(NetEvent::PolicyActionFailed("boom".into()));
        assert!(!s.policy_busy && !s.policy_creating);
        assert!(s.policy_form_open);
        assert_eq!(s.policy_new_error.as_deref(), Some("boom"));
        s.toggle_policy_form();
        assert!(!s.policy_form_open);

        s.toggle_policy_enabled("pol_1", false);
        assert!(s.policy_busy);
        match rx.try_recv().unwrap() {
            NetCmd::PolicyUpdate { request } => {
                assert_eq!(request.id, "pol_1");
                assert_eq!(request.enabled, Some(false));
                assert!(request.name.is_none() && request.kind.is_none());
            }
            other => panic!("unexpected {other:?}"),
        }
        s.apply_event(NetEvent::PolicyActionDone("Политика выключена".into()));
        assert!(!s.policy_busy);

        s.request_policy_delete("pol_1", "Nginx");
        assert!(matches!(
            s.confirm.as_ref().map(|c| &c.action),
            Some(PendingAction::PolicyDelete { id, name }) if id == "pol_1" && name == "Nginx"
        ));
        s.confirm = None;
        s.delete_policy("pol_1");
        assert!(matches!(
            rx.try_recv().unwrap(),
            NetCmd::PolicyDelete { id } if id == "pol_1"
        ));
        s.apply_event(NetEvent::PolicyActionDone("Политика удалена".into()));

        s.request_policy_evaluate(None);
        assert!(s.policies_evaluating);
        assert!(matches!(
            rx.try_recv().unwrap(),
            NetCmd::PolicyEvaluate { id: None }
        ));
        s.apply_event(NetEvent::PolicyEvaluated(PolicyReport {
            checked_at_ms: 5,
            total: 1,
            ok: 0,
            drift: 1,
            errors: 0,
            skipped: 0,
            checks: vec![PolicyCheck {
                policy_id: "pol_1".into(),
                name: "Nginx".into(),
                kind: "service_active".into(),
                target: "nginx.service".into(),
                state: "drift".into(),
                message: "Служба не активна".into(),
                observed: Some("inactive".into()),
            }],
        }));
        assert!(!s.policies_evaluating);
        assert_eq!(s.policy_report.as_ref().unwrap().drift, 1);
        assert_eq!(s.toast.as_ref().unwrap().kind, ToastKind::Error);
        assert!(s.policy_notice.as_deref().unwrap().contains("дрейф: 1"));

        s.request_policy_evaluate(Some("pol_1".into()));
        assert!(matches!(
            rx.try_recv().unwrap(),
            NetCmd::PolicyEvaluate { id: Some(id) } if id == "pol_1"
        ));
        s.apply_event(NetEvent::PolicyEvaluateFailed("offline".into()));
        assert!(!s.policies_evaluating);
        assert_eq!(s.policy_notice.as_deref(), Some("offline"));

        s.apply_event(NetEvent::PoliciesFailed("net".into()));
        assert!(s.policies_error.as_deref() == Some("net"));
        assert!(s.policies_loaded && !s.policies_loading);

        s.request_policy_remediate(Some("pol_1".into()));
        assert!(matches!(
            s.confirm.as_ref().map(|c| &c.action),
            Some(PendingAction::PolicyRemediate { id: Some(id) }) if id == "pol_1"
        ));
        s.confirm = None;
        s.policies_remediating = true;
        s.apply_event(NetEvent::PolicyRemediated(PolicyRemediateResponse {
            remediated_at_ms: 9,
            total: 1,
            remediated: 1,
            skipped: 0,
            unsupported: 0,
            errors: 0,
            results: vec![PolicyRemediation {
                policy_id: "pol_1".into(),
                name: "Nginx".into(),
                kind: "service_active".into(),
                target: "nginx.service".into(),
                action: "systemctl start nginx.service".into(),
                state: "remediated".into(),
                message: "Дрейф устранён".into(),
                observed: Some("active".into()),
            }],
        }));
        assert!(!s.policies_remediating);
        assert_eq!(s.policy_remediation.as_ref().unwrap().remediated, 1);
        assert_eq!(s.toast.as_ref().unwrap().kind, ToastKind::Success);
        s.policies_remediating = true;
        s.apply_event(NetEvent::PolicyRemediateFailed("helper down".into()));
        assert!(!s.policies_remediating);
        assert_eq!(s.policy_notice.as_deref(), Some("helper down"));
        assert_eq!(s.toast.as_ref().unwrap().kind, ToastKind::Error);
    }

    #[test]
    fn policies_scene_renders_actions_and_drift() {
        let mut s = AppState::new();
        scene_policies(&mut s);
        assert_eq!(s.screen, Screen::Policies);
        let mut rt = rune::Runtime::new(
            s,
            crate::view::view,
            (1280.0, 800.0),
            rune::Env::new(true, 1.0),
        );
        rt.frame(0.0);
        let keys: Vec<String> = rt.elements().into_iter().filter_map(|el| el.key).collect();
        for expected in [
            "policy-add-toggle",
            "policy-evaluate-all",
            "policy-remediate-all",
            "policy-evaluate-pol_1797784200000_aa11bb",
            "policy-remediate-pol_1797784320000_ee33ff",
            "policy-toggle-pol_1797784200000_aa11bb",
            "policy-delete-pol_1797784200000_aa11bb",
        ] {
            assert!(
                keys.iter().any(|k| k == expected),
                "missing {expected}: {keys:?}"
            );
        }
    }

    #[test]
    fn storage_form_actions_and_events() {
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let mut s = AppState::new();
        s.cmd_tx = Some(tx);

        s.open_storage_form(StorageForm::RaidCreate);
        assert_eq!(s.storage_form, Some(StorageForm::RaidCreate));
        s.submit_storage_form();
        assert!(s.storage_form_error.is_some());
        s.storage_raid_name = TextEdit::new("data");
        s.storage_raid_level = "raid1".into();
        s.storage_raid_devices = TextEdit::new("/dev/sda1, /dev/sdb1");
        s.submit_storage_form();
        assert!(matches!(
            s.confirm.as_ref().map(|c| &c.action),
            Some(PendingAction::StorageRaidCreate { name, level, devices })
                if name == "data" && level == "raid1" && devices == &vec!["/dev/sda1".to_string(), "/dev/sdb1".to_string()]
        ));
        s.confirm = None;

        s.open_storage_form(StorageForm::LuksFormat);
        s.storage_device = TextEdit::new("/dev/sda1");
        s.storage_passphrase = TextEdit::new("short");
        s.submit_storage_form();
        assert!(s.storage_form_error.as_deref().unwrap().contains("12"));
        s.storage_passphrase = TextEdit::new("trihelm-e2e-passphrase");
        s.submit_storage_form();
        let action = s.confirm.as_ref().unwrap().action.clone();
        assert!(matches!(
            &action,
            PendingAction::StorageLuksFormat { device, passphrase }
                if device == "/dev/sda1" && passphrase.expose() == "trihelm-e2e-passphrase"
        ));
        assert!(!format!("{action:?}").contains("trihelm-e2e-passphrase"));
        s.confirm = None;

        s.open_storage_form(StorageForm::LuksOpen);
        s.storage_device = TextEdit::new("/dev/sda1");
        s.storage_mapper = TextEdit::new("data");
        s.storage_passphrase = TextEdit::new("trihelm-e2e-passphrase");
        s.submit_storage_form();
        assert!(matches!(
            s.confirm.as_ref().map(|c| &c.action),
            Some(PendingAction::StorageLuksOpen { device, mapper, passphrase })
                if device == "/dev/sda1" && mapper == "data" && passphrase.expose() == "trihelm-e2e-passphrase"
        ));
        s.confirm = None;

        s.request_storage_raid_stop("data");
        assert!(matches!(
            s.confirm.as_ref().map(|c| &c.action),
            Some(PendingAction::StorageRaidStop { name }) if name == "data"
        ));
        s.confirm = None;
        s.request_storage_luks_close("data");
        assert!(matches!(
            s.confirm.as_ref().map(|c| &c.action),
            Some(PendingAction::StorageLuksClose { mapper }) if mapper == "data"
        ));
        s.confirm = None;

        s.storage_busy = true;
        s.apply_event(NetEvent::StorageActionFailed("boom".into()));
        assert!(!s.storage_busy);
        assert_eq!(s.storage_form_error.as_deref(), Some("boom"));
        s.storage_busy = true;
        s.apply_event(NetEvent::StorageActionDone("RAID создан".into()));
        assert!(!s.storage_busy);
        assert!(s.storage_form.is_none());
        assert_eq!(s.storage_notice.as_deref(), Some("RAID создан"));
        assert!(s.storage_passphrase.text.is_empty());
        assert_eq!(s.toast.as_ref().unwrap().kind, ToastKind::Success);

        let _ = rx.try_recv();
        s.apply_event(NetEvent::LoggedOut { revoked: false });
        assert!(s.storage_form.is_none());
        assert!(s.storage_notice.is_none());
    }

    #[test]
    fn files_disks_scene_shows_storage_actions() {
        let mut s = AppState::new();
        scene_files_disks(&mut s);
        let mut rt = rune::Runtime::new(
            s,
            crate::view::view,
            (1280.0, 800.0),
            rune::Env::new(true, 1.0),
        );
        rt.frame(0.0);
        let keys: Vec<String> = rt.elements().into_iter().filter_map(|el| el.key).collect();
        for expected in [
            "storage-open-raid-create",
            "storage-open-luks-format",
            "storage-open-luks-open",
            "storage-raid-stop-md0",
            "storage-luks-close-cryptdata",
        ] {
            assert!(
                keys.iter().any(|k| k == expected),
                "missing {expected}: {keys:?}"
            );
        }
    }

    #[test]
    fn plugin_actions_and_events() {
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let mut s = AppState::new();
        s.cmd_tx = Some(tx);

        s.request_plugins();
        assert!(s.plugins_loading);
        assert!(matches!(rx.try_recv().unwrap(), NetCmd::PluginsRefresh));
        let list = PluginListResponse {
            plugins: vec![PluginInfo {
                id: "demo".into(),
                name: "Demo".into(),
                version: "1".into(),
                description: "Test".into(),
                methods: vec![PluginMethod {
                    name: "hello".into(),
                    description: "Hi".into(),
                    read_only: true,
                }],
            }],
            warnings: vec!["broken: bad".into()],
        };
        s.apply_event(NetEvent::Plugins(list));
        assert!(s.plugins_loaded && !s.plugins_loading);
        assert_eq!(s.plugins.as_ref().unwrap().plugins.len(), 1);

        s.select_plugin_method("demo", "hello");
        assert_eq!(
            s.plugin_selected,
            Some(("demo".to_string(), "hello".to_string()))
        );
        s.plugin_params = TextEdit::new("{bad");
        s.call_plugin_method();
        assert!(s.plugin_call_error.as_deref().unwrap().contains("JSON"));
        assert!(!s.plugin_busy);
        s.plugin_params = TextEdit::new(r#"{"name":"world"}"#);
        s.call_plugin_method();
        assert!(s.plugin_busy);
        assert!(matches!(
            rx.try_recv().unwrap(),
            NetCmd::PluginCall { plugin, method, params }
                if plugin == "demo" && method == "hello" && params == r#"{"name":"world"}"#
        ));
        s.apply_event(NetEvent::PluginCalled(PluginCallResponse {
            plugin: "demo".into(),
            method: "hello".into(),
            result: serde_json::json!({"ok": true}),
        }));
        assert!(!s.plugin_busy);
        assert!(s.plugin_result.as_deref().unwrap().contains("\"ok\": true"));
        s.plugin_busy = true;
        s.apply_event(NetEvent::PluginCallFailed("boom".into()));
        assert!(!s.plugin_busy);
        assert_eq!(s.plugin_call_error.as_deref(), Some("boom"));
        s.cancel_plugin_call();
        assert!(s.plugin_selected.is_none());
        s.apply_event(NetEvent::PluginsFailed("net".into()));
        assert_eq!(s.plugins_error.as_deref(), Some("net"));
    }

    #[test]
    fn settings_scene_renders_plugins_panel() {
        let mut s = AppState::new();
        scene_settings(&mut s);
        let mut rt = rune::Runtime::new(
            s,
            crate::view::view,
            (1280.0, 800.0),
            rune::Env::new(true, 1.0),
        );
        rt.frame(0.0);
        let keys: Vec<String> = rt.elements().into_iter().filter_map(|el| el.key).collect();
        for expected in [
            "plugins-refresh",
            "plugin-method-hello-greet",
            "plugin-method-hello-sync",
        ] {
            assert!(
                keys.iter().any(|k| k == expected),
                "missing {expected}: {keys:?}"
            );
        }
    }

    #[test]
    fn proxy_actions_and_events() {
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let mut s = AppState::new();
        s.cmd_tx = Some(tx);
        s.request_proxy_status();
        assert!(s.proxy_loading);
        assert!(matches!(rx.try_recv().unwrap(), NetCmd::ProxyRefresh));
        let status = ProxyStatusResponse {
            running: true,
            enabled: true,
            https_bind: "127.0.0.1:8443".into(),
            http_bind: "127.0.0.1:8080".into(),
            https_addr: Some("127.0.0.1:8443".into()),
            http_addr: Some("127.0.0.1:8080".into()),
            acme_email_configured: true,
            acme_directory_url: "https://acme.example/directory".into(),
            last_error: None,
            routes: vec![ProxyRoute {
                domain: "app.example.com".into(),
                upstream: "http://127.0.0.1:3000".into(),
                tls_mode: "acme".into(),
                certificate: false,
                updated_at_ms: 1,
            }],
        };
        s.apply_event(NetEvent::ProxyStatus(status));
        assert!(s.proxy_loaded && !s.proxy_loading);
        assert_eq!(s.proxy_status.as_ref().unwrap().routes.len(), 1);

        s.request_proxy_enable();
        assert!(matches!(
            s.confirm.as_ref().map(|c| &c.action),
            Some(PendingAction::ProxyEnable)
        ));
        s.confirm = None;
        s.proxy_domain = TextEdit::new("App.Example.com");
        s.proxy_upstream = TextEdit::new("http://127.0.0.1:8080");
        s.proxy_tls_mode = "self_signed".into();
        s.submit_proxy_route();
        assert!(matches!(
            s.confirm.as_ref().map(|c| &c.action),
            Some(PendingAction::ProxyRouteSet { domain, upstream, tls_mode })
                if domain == "app.example.com" && upstream == "http://127.0.0.1:8080" && tls_mode == "self_signed"
        ));
        s.confirm = None;
        s.request_proxy_issue("app.example.com");
        assert!(matches!(
            s.confirm.as_ref().map(|c| &c.action),
            Some(PendingAction::ProxyIssue { domain }) if domain == "app.example.com"
        ));
        s.confirm = None;
        s.request_proxy_route_delete("app.example.com");
        assert!(matches!(
            s.confirm.as_ref().map(|c| &c.action),
            Some(PendingAction::ProxyRouteDelete { domain }) if domain == "app.example.com"
        ));
        s.confirm = None;
        s.proxy_busy = true;
        s.apply_event(NetEvent::ProxyActionDone("Маршрут сохранён".into()));
        assert!(!s.proxy_busy);
        assert!(s.proxy_notice.as_deref().unwrap().contains("сохранён"));
        s.proxy_busy = true;
        s.apply_event(NetEvent::ProxyFailed("bind failed".into()));
        assert!(!s.proxy_busy);
        assert_eq!(s.proxy_error.as_deref(), Some("bind failed"));
    }

    #[test]
    fn settings_scene_renders_proxy_panel() {
        let mut s = AppState::new();
        scene_settings(&mut s);
        let mut rt = rune::Runtime::new(
            s,
            crate::view::view,
            (1280.0, 800.0),
            rune::Env::new(true, 1.0),
        );
        rt.frame(0.0);
        let keys: Vec<String> = rt.elements().into_iter().filter_map(|el| el.key).collect();
        for expected in [
            "proxy-refresh",
            "proxy-domain",
            "proxy-upstream",
            "proxy-route-set",
            "proxy-toggle",
            "proxy-issue-app.example.com",
            "proxy-delete-app.example.com",
        ] {
            assert!(
                keys.iter().any(|k| k == expected),
                "missing {expected}: {keys:?}"
            );
        }
    }

    #[test]
    fn server_update_status_and_reconnect_events() {
        let mut s = AppState::new();
        let status = UpdateStatusResponse {
            current_version: "0.1.0".into(),
            repo: "trihelm-app/trihelm".into(),
            feed_enabled: true,
            latest_version: Some("0.2.0".into()),
            server_update_available: true,
            client_package_ready: true,
            notes: "notes".into(),
            checked_at_ms: Some(1),
            last_error: None,
            busy: false,
        };
        s.apply_event(NetEvent::ServerUpdateStatus(status.clone()));
        assert_eq!(
            s.server_update
                .as_ref()
                .and_then(|st| st.latest_version.as_deref()),
            Some("0.2.0")
        );
        s.apply_event(NetEvent::ServerUpdateApplying("Сервер обновляется…".into()));
        assert!(s.update_applying && !s.update_apply);
        s.apply_event(NetEvent::Connection(ConnectionState::Reconnecting {
            attempt: 1,
        }));
        assert!(s.update_applying);
        s.apply_event(NetEvent::Connection(ConnectionState::Connected));
        assert!(!s.update_applying);
        assert!(s.update_status.as_deref().unwrap().contains("обновлён"));
        s.apply_event(NetEvent::LoggedOut { revoked: true });
        assert!(s.server_update.is_none());
    }

    #[test]
    fn settings_scene_renders_combined_update_button() {
        let mut s = AppState::new();
        scene_settings(&mut s);
        let mut rt = rune::Runtime::new(
            s,
            crate::view::view,
            (1280.0, 800.0),
            rune::Env::new(true, 1.0),
        );
        rt.frame(0.0);
        let keys: Vec<String> = rt.elements().into_iter().filter_map(|el| el.key).collect();
        assert!(keys.iter().any(|k| k == "apply-update"), "{keys:?}");
        assert!(keys.iter().any(|k| k == "check-update"), "{keys:?}");
    }
}
