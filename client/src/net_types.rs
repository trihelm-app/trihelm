//! Shared wire/UI command and event types used by the native and web transports.

use serde_json::{Value, json};
use tokio::sync::mpsc::UnboundedSender;
use trihelm_protocol::*;

#[cfg(not(target_arch = "wasm32"))]
pub use trihelm_client_core::rpc::ConnectionState;

#[cfg(target_arch = "wasm32")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConnectionState {
    Connecting,
    Connected,
    Reconnecting { attempt: u32 },
    Closed,
}

#[allow(dead_code)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PendingAction {
    Signal {
        pid: u32,
        start_time: u64,
        signal: String,
    },
    PairStart,
    RegenerateRecovery,
    Logout,
    RevokeDevice {
        id: String,
        name: String,
    },
    TerminalKill {
        session_id: String,
    },
    TerminalProfileDelete {
        id: String,
        name: String,
    },
    FsDelete {
        path: String,
        refresh_path: String,
        name: String,
        hidden: bool,
    },
    FsMkdir {
        path: String,
        name: String,
    },
    FsRename {
        path: String,
        new_name: String,
    },
    FsMove {
        paths: Vec<String>,
        dest_dir: String,
        on_conflict: ConflictPolicy,
    },
    FsCopy {
        paths: Vec<String>,
        dest_dir: String,
        on_conflict: ConflictPolicy,
    },
    FsUpload {
        local_path: String,
        remote_path: String,
        overwrite: bool,
    },
    TokenCreate {
        request: ApiTokenCreateRequest,
    },
    TunnelEnable,
    TunnelDisable,
    HostUserCreate {
        request: HostUserCreateRequest,
    },
    HostUserUpdate {
        request: HostUserUpdateRequest,
    },
    HostUserDelete {
        request: HostUserDeleteRequest,
    },
    HostGroupCreate {
        name: String,
    },
    HostGroupDelete {
        name: String,
    },
    BackupCreate,
    BackupRestore {
        id: String,
    },
    ServerProfileDelete {
        id: String,
        name: String,
    },
    PolicyDelete {
        id: String,
        name: String,
    },
    PolicyRemediate {
        id: Option<String>,
    },
    PluginCall {
        plugin: String,
        method: String,
        params: String,
    },
    ProxyEnable,
    ProxyDisable,
    ProxyRouteSet {
        domain: String,
        upstream: String,
        tls_mode: String,
    },
    ProxyRouteDelete {
        domain: String,
    },
    ProxyIssue {
        domain: String,
    },
    StorageRaidCreate {
        name: String,
        level: String,
        devices: Vec<String>,
    },
    StorageRaidStop {
        name: String,
    },
    StorageLuksFormat {
        device: String,
        passphrase: SecretString,
    },
    StorageLuksOpen {
        device: String,
        mapper: String,
        passphrase: SecretString,
    },
    StorageLuksClose {
        mapper: String,
    },
    TrashRestore {
        id: String,
        name: String,
    },
    TrashDelete {
        id: String,
        name: String,
    },
    DockerAction {
        id: String,
        name: String,
        action: String,
    },
    ServiceAction {
        name: String,
        scope: String,
        action: String,
    },
    ComposeAction {
        project: String,
        action: String,
    },
    TrashEmpty,
    ApplyUpdate {
        path: String,
        version: String,
    },
    ApplyReleaseUpdate {
        client: Option<(String, String)>,
        server: Option<String>,
    },
    FirewallApply {
        rules: Vec<FirewallRule>,
    },
    FirewallConfirm {
        tx_id: String,
    },
    FleetJoinToken,
    UserRoleUpdate {
        id: i64,
        role: String,
    },
    UserDelete {
        id: i64,
        username: String,
    },
    StackDeploy {
        request: StackDeployRequest,
    },
    PackagesUpgrade,
}

/// Compact remote-node health summary shown in the Servers screen.
#[derive(Debug, Clone, PartialEq)]
pub struct FleetProbeSummary {
    pub node_id: String,
    pub hostname: String,
    pub version: String,
    pub uptime_s: u64,
    pub cpu_pct: f32,
    pub mem_used: u64,
    pub mem_total: u64,
}

impl PendingAction {
    /// Prompt shown in the step-up dialog for this pending action.
    pub fn step_up_message(&self) -> String {
        match self {
            PendingAction::Signal { pid, signal, .. } => format!(
                "Для сигнала {signal} процессу {pid} подтвердите личность кодом из приложения."
            ),
            PendingAction::PairStart => {
                "Для создания кода сопряжения подтвердите личность кодом из приложения.".into()
            }
            PendingAction::RegenerateRecovery => {
                "Для перегенерации резервных кодов подтвердите личность кодом из приложения.".into()
            }
            PendingAction::Logout => {
                "Для выхода из панели подтвердите личность кодом из приложения.".into()
            }
            PendingAction::RevokeDevice { name, .. } => {
                format!("Для отзыва устройства «{name}» подтвердите личность кодом из приложения.")
            }
            PendingAction::TerminalProfileDelete { name, .. } => {
                format!("Удалить профиль SSH «{name}»")
            }
            PendingAction::TerminalKill { .. } => {
                "Для закрытия сессии терминала подтвердите личность кодом из приложения.".into()
            }
            PendingAction::FsDelete { name, .. } => {
                format!("Для удаления файла «{name}» подтвердите личность кодом из приложения.")
            }
            PendingAction::FsMkdir { name, .. } => {
                format!("Для создания папки «{name}» подтвердите личность кодом из приложения.")
            }
            PendingAction::FsRename { new_name, .. } => format!(
                "Для переименования в «{new_name}» подтвердите личность кодом из приложения."
            ),
            PendingAction::FsMove { .. } => {
                "Для перемещения файлов подтвердите личность кодом из приложения.".into()
            }
            PendingAction::FsCopy { .. } => {
                "Для копирования файлов подтвердите личность кодом из приложения.".into()
            }
            PendingAction::FsUpload { remote_path, .. } => format!(
                "Для загрузки файла с заменой «{remote_path}» подтвердите личность кодом из приложения."
            ),
            PendingAction::TokenCreate { request } => format!(
                "Для создания API-токена «{}» подтвердите личность кодом из приложения.",
                request.name
            ),
            PendingAction::TunnelEnable => {
                "Для включения удалённого доступа через OpenTunnel подтвердите личность кодом из приложения."
                    .into()
            }
            PendingAction::TunnelDisable => {
                "Для отключения удалённого доступа через OpenTunnel подтвердите личность кодом из приложения."
                    .into()
            }
            PendingAction::HostUserCreate { request } => format!(
                "Для создания пользователя ОС «{}» подтвердите личность кодом из приложения.",
                request.username
            ),
            PendingAction::HostUserUpdate { request } => format!(
                "Для изменения пользователя ОС «{}» подтвердите личность кодом из приложения.",
                request.username
            ),
            PendingAction::HostUserDelete { request } => format!(
                "Для удаления пользователя ОС «{}» подтвердите личность кодом из приложения.",
                request.username
            ),
            PendingAction::HostGroupCreate { name } => format!(
                "Для создания группы ОС «{name}» подтвердите личность кодом из приложения."
            ),
            PendingAction::HostGroupDelete { name } => format!(
                "Для удаления группы ОС «{name}» подтвердите личность кодом из приложения."
            ),
            PendingAction::BackupCreate => {
                "Для создания резервной копии состояния (с master.key и БД) подтвердите личность кодом из приложения."
                    .into()
            }
            PendingAction::BackupRestore { id } => format!(
                "Для подготовки восстановления из копии «{id}» подтвердите личность кодом из приложения."
            ),
            PendingAction::ServerProfileDelete { name, .. } => format!(
                "Удалить локальный профиль сервера «{name}»? Сохранённый вход на этом устройстве будет удалён."
            ),
            PendingAction::PolicyDelete { name, .. } => {
                format!("Удалить политику состояния «{name}»? Сервер не изменится.")
            }
            PendingAction::PolicyRemediate { id } => match id {
                Some(id) => format!(
                    "Для устранения дрейфа политики {id} (systemctl/apt-get/useradd/docker) подтвердите личность кодом из приложения."
                ),
                None => "Для устранения дрейфа политик (systemctl/apt-get/useradd/docker) подтвердите личность кодом из приложения.".into(),
            },
            PendingAction::PluginCall { plugin, method, .. } => format!(
                "Для вызова мутирующего метода {plugin}.{method} подтвердите личность кодом из приложения."
            ),
            PendingAction::ProxyEnable => {
                "Для включения встроенного reverse proxy/TLS подтвердите личность кодом из приложения.".into()
            }
            PendingAction::ProxyDisable => {
                "Для выключения встроенного reverse proxy подтвердите личность кодом из приложения.".into()
            }
            PendingAction::ProxyRouteSet { domain, .. } => format!(
                "Для изменения маршрута reverse proxy «{domain}» подтвердите личность кодом из приложения."
            ),
            PendingAction::ProxyRouteDelete { domain } => format!(
                "Для удаления маршрута и сертификата «{domain}» подтвердите личность кодом из приложения."
            ),
            PendingAction::ProxyIssue { domain } => format!(
                "Для выпуска ACME-сертификата для «{domain}» подтвердите личность кодом из приложения."
            ),
            PendingAction::StorageRaidCreate { name, .. } => format!(
                "Для создания RAID-массива /dev/md/{name} (данные на устройствах будут перезаписаны) подтвердите личность кодом из приложения."
            ),
            PendingAction::StorageRaidStop { name } => format!(
                "Для остановки RAID-массива /dev/md/{name} подтвердите личность кодом из приложения."
            ),
            PendingAction::StorageLuksFormat { device, .. } => format!(
                "Для форматирования {device} в LUKS2 (данные будут перезаписаны) подтвердите личность кодом из приложения."
            ),
            PendingAction::StorageLuksOpen { mapper, .. } => format!(
                "Для открытия LUKS-тома /dev/mapper/{mapper} подтвердите личность кодом из приложения."
            ),
            PendingAction::StorageLuksClose { mapper } => format!(
                "Для закрытия LUKS-тома /dev/mapper/{mapper} подтвердите личность кодом из приложения."
            ),
            PendingAction::TrashRestore { name, .. } => format!(
                "Для восстановления «{name}» из корзины подтвердите личность кодом из приложения."
            ),
            PendingAction::TrashDelete { name, .. } => format!(
                "Для удаления «{name}» из корзины подтвердите личность кодом из приложения."
            ),
            PendingAction::DockerAction { name, .. } => format!(
                "Для действия с контейнером «{name}» подтвердите личность кодом из приложения."
            ),
            PendingAction::ServiceAction { name, .. } => format!(
                "Для действия со службой «{name}» подтвердите личность кодом из приложения."
            ),
            PendingAction::ComposeAction { project, action } => format!(
                "Для действия «{action}» с compose-проектом «{project}» подтвердите личность кодом из приложения."
            ),
            PendingAction::TrashEmpty => {
                "Для очистки корзины подтвердите личность кодом из приложения.".into()
            }
            PendingAction::ApplyUpdate { version, .. } => {
                format!("Для установки обновления {version} подтверждение не требуется.")
            }
            PendingAction::ApplyReleaseUpdate { server, .. } => {
                if let Some(version) = server {
                    format!(
                        "Для обновления сервера до версии {version} подтвердите личность кодом из приложения."
                    )
                } else {
                    "Для установки обновления подтвердите личность кодом из приложения.".into()
                }
            }
            PendingAction::FirewallApply { rules } => format!(
                "Для применения правил защиты портов (правил: {}) подтвердите личность кодом из приложения.",
                rules.len()
            ),
            PendingAction::FirewallConfirm { .. } => {
                "Для подтверждения изменений firewall подтвердите личность кодом из приложения."
                    .into()
            }
            PendingAction::FleetJoinToken => {
                "Для создания join-токена нового сервера подтвердите личность кодом из приложения."
                    .into()
            }
            PendingAction::UserRoleUpdate { role, .. } => {
                format!(
                    "Для смены роли пользователя на «{role}» подтвердите личность кодом из приложения."
                )
            }
            PendingAction::UserDelete { username, .. } => {
                format!(
                    "Для удаления пользователя «{username}» и отзыва его устройств подтвердите личность кодом из приложения."
                )
            }
            PendingAction::StackDeploy { request } => {
                format!(
                    "Для развёртывания compose-стека «{}» подтвердите личность кодом из приложения.",
                    request.project
                )
            }
            PendingAction::PackagesUpgrade => {
                "Для обновления пакетов системы подтвердите личность кодом из приложения.".into()
            }
        }
    }
}

/// Outcome of an RPC that may require step-up confirmation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FailureOutcome {
    /// Server returned 1003 / `step_up_required` and a replay is allowed.
    StepUp(PendingAction),
    /// Report this message to the user without asking for step-up again.
    Error(String),
}

/// RPC error code for a required TOTP step-up (see `trihelm_protocol::ERR_STEP_UP_REQUIRED`).
pub const STEP_UP_REQUIRED_CODE: i32 = trihelm_protocol::ERR_STEP_UP_REQUIRED;

/// True when the server rejected a call because step-up confirmation is required.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToastKind {
    Info,
    Success,
    Error,
}

#[derive(Debug)]
pub enum NetCmd {
    Restore {
        base_url: String,
        pin: String,
        profile: String,
    },
    SwitchProfile {
        profile: String,
        base_url: String,
        pin: String,
    },
    ProfileDelete {
        profile: String,
    },
    BeginLogin {
        base_url: String,
        pin: String,
        password: String,
        profile: String,
    },
    CompleteLogin {
        method: MfaMethod,
        code: String,
        device_name: String,
    },
    CheckServer {
        base_url: String,
        pin: String,
    },
    Logout,
    RefreshSnapshot,
    RefreshProcesses {
        sort: String,
        limit: u32,
        filter: String,
    },
    History {
        range: String,
    },
    RefreshAlerts,
    RefreshDevices,
    RefreshAudit,
    Signal {
        pid: u32,
        start_time: u64,
        signal: String,
    },
    StepUpAnd {
        action: PendingAction,
        code: String,
        method: MfaMethod,
    },
    PairStart,
    RevokeDevice {
        id: String,
    },
    ChangePassword {
        current: String,
        new_password: String,
    },
    RegenerateRecovery,
    ReenrollTotp {
        code: String,
        method: MfaMethod,
    },
    PairComplete {
        base_url: String,
        pin: String,
        code: String,
        device_name: String,
        profile: String,
    },
    TerminalCreate {
        cols: u16,
        rows: u16,
        ssh_profile: Option<String>,
    },
    TerminalList,
    TerminalConnect {
        session_id: String,
    },
    TerminalInput(Vec<u8>),
    TerminalResize {
        cols: u16,
        rows: u16,
    },
    TerminalKill {
        session_id: String,
    },
    TerminalProfilesList,
    TerminalProfileCreate {
        name: String,
        host: String,
        port: u16,
        user: String,
        key_path: Option<String>,
    },
    TerminalProfileDelete {
        id: String,
    },
    DockerList,
    DockerAction {
        id: String,
        action: String,
    },
    #[allow(dead_code)]
    DockerGet {
        id: String,
    },
    #[allow(dead_code)]
    DockerStats {
        id: String,
    },
    DockerLogs {
        id: String,
        tail: Option<u32>,
        since: Option<u64>,
        timestamps: Option<bool>,
    },
    ComposeList,
    ComposeAction {
        project: String,
        action: String,
    },
    NetRefresh,
    NetTopology,
    NetRoutes,
    NetPortsInventory,
    FirewallStatus,
    FirewallPreview {
        rules: Vec<FirewallRule>,
    },
    FirewallApply {
        rules: Vec<FirewallRule>,
    },
    FirewallConfirm {
        tx_id: String,
    },
    FirewallCancel {
        tx_id: String,
    },
    FsList {
        path: String,
        hidden: bool,
    },
    FsRead {
        path: String,
    },
    FsDelete {
        path: String,
        refresh_path: String,
        hidden: bool,
    },
    FsMkdir {
        path: String,
        name: String,
    },
    FsRename {
        path: String,
        new_name: String,
    },
    FsMove {
        paths: Vec<String>,
        dest_dir: String,
        on_conflict: ConflictPolicy,
    },
    FsCopy {
        paths: Vec<String>,
        dest_dir: String,
        on_conflict: ConflictPolicy,
    },
    FsDownload {
        path: String,
    },
    FsUpload {
        local_path: String,
        remote_path: String,
        overwrite: bool,
    },
    TokensRefresh,
    TokenCreate {
        request: ApiTokenCreateRequest,
    },
    TokenRevoke {
        id: String,
    },
    TunnelStatus,
    TunnelEnable,
    TunnelDisable,
    HostUsersRefresh,
    HostUserCreate {
        request: HostUserCreateRequest,
    },
    HostUserUpdate {
        request: HostUserUpdateRequest,
    },
    HostUserDelete {
        request: HostUserDeleteRequest,
    },
    HostGroupCreate {
        name: String,
    },
    HostGroupDelete {
        name: String,
    },
    BackupsRefresh,
    BackupCreate,
    BackupVerify {
        id: String,
    },
    BackupRestore {
        id: String,
    },
    PoliciesRefresh,
    PolicyCreate {
        request: PolicyCreateRequest,
    },
    PolicyUpdate {
        request: PolicyUpdateRequest,
    },
    PolicyDelete {
        id: String,
    },
    PolicyEvaluate {
        id: Option<String>,
    },
    PolicyRemediate {
        id: Option<String>,
    },
    PluginsRefresh,
    PluginCall {
        plugin: String,
        method: String,
        params: String,
    },
    ProxyRefresh,
    ProxyEnable,
    ProxyDisable,
    ProxyRouteSet {
        domain: String,
        upstream: String,
        tls_mode: String,
    },
    ProxyRouteDelete {
        domain: String,
    },
    ProxyIssue {
        domain: String,
    },
    StorageRaidCreate {
        name: String,
        level: String,
        devices: Vec<String>,
    },
    StorageRaidStop {
        name: String,
    },
    StorageLuksFormat {
        device: String,
        passphrase: SecretString,
    },
    StorageLuksOpen {
        device: String,
        mapper: String,
        passphrase: SecretString,
    },
    StorageLuksClose {
        mapper: String,
    },
    #[allow(dead_code)]
    FsSearch {
        root: String,
        query: String,
    },
    TrashList,
    TrashRestore {
        id: String,
    },
    TrashDelete {
        id: String,
        name: String,
    },
    TrashEmpty,
    DisksList,
    CheckConnection,
    Ping,
    ServicesList {
        scope: String,
    },
    ServicesShow {
        name: String,
        scope: String,
    },
    ServicesLogs {
        name: String,
        scope: String,
        lines: u32,
        since: Option<String>,
        priority: Option<String>,
    },
    ServiceAction {
        name: String,
        scope: String,
        action: String,
    },
    ResourcesRefresh,
    FleetRefresh,
    FleetJoinTokenCreate,
    FleetNodeRevoke {
        node_id: String,
    },
    FleetNodeProbe {
        node_id: String,
    },
    FleetNodeHistory {
        node_id: String,
        hours: u32,
    },
    /// Select the server whose host screens/terminal are managed (`None` = local hub).
    SetActiveNode {
        node_id: Option<String>,
    },
    NotifyRefresh,
    NotifyTest,
    UsersRefresh,
    UserRoleSet {
        id: i64,
        role: String,
    },
    UserDelete {
        id: i64,
    },
    FetchInfo,
    JournalQuery {
        request: JournalQueryRequest,
    },
    PackagesList,
    PackagesUpgrade,
    StackCatalogRefresh,
    StackDeploy {
        request: StackDeployRequest,
    },
    TeamsRefresh,
    TeamCreate {
        name: String,
    },
    TeamDelete {
        id: i64,
    },
    TeamSetMembers {
        team_id: i64,
        user_ids: Vec<i64>,
    },
    TeamSetNodes {
        team_id: i64,
        node_ids: Vec<String>,
    },
    /// Internal 1 Hz poll of the selected remote node's telemetry.
    NodePoll {
        generation: u64,
    },
    CheckUpdate,
    ApplyUpdate {
        path: String,
    },
    ApplyReleaseUpdate {
        client: Option<(String, String)>,
        server: Option<String>,
    },
    /// Internal: the server revoked this device (pushed via `core.revoked`).
    RemoteRevoked {
        generation: u64,
    },
}

#[derive(Debug)]
pub enum NetEvent {
    RestoreResult {
        ok: bool,
        error: Option<String>,
    },
    LoggedIn {
        user: UserInfo,
        device: DeviceInfo,
        info: ServerInfo,
        restored: bool,
    },
    LoginFailed(String),
    LoginPasswordVerified {
        base_url: String,
        pin: String,
    },
    ServerChecked {
        base_url: String,
        pin: String,
    },
    /// `revoked` is true only when the server revoked this device involuntarily.
    LoggedOut {
        revoked: bool,
    },
    Connection(ConnectionState),
    Ping {
        ms: Option<f32>,
    },
    Snapshot(MonitorSnapshot),
    Tick(MonitorSnapshot),
    Alert(AlertEvent),
    Processes(ProcessesResponse),
    History(HistoryResponse),
    Alerts(AlertsResponse),
    Devices(Vec<DeviceInfo>),
    DevicesFailed(String),
    Audit(Vec<Value>),
    AuditFailed(String),
    HistoryFailed {
        range: String,
        message: String,
    },
    RecoveryCodes(Vec<String>),
    PasswordChanged,
    ChangePasswordFailed(String),
    TotpReenrolled {
        otpauth_uri: String,
        secret: String,
    },
    PairCode {
        code: String,
        expires_in: u64,
    },
    StepUpRequired(PendingAction),
    StepUpSucceeded,
    StepUpFailed(String),
    PairCodeCleared,
    Toast {
        text: String,
        kind: ToastKind,
    },
    TerminalCreated(TerminalCreateResponse),
    TerminalList(TerminalListResponse),
    TerminalConnected {
        session_id: String,
        generation: u64,
    },
    TerminalOutput {
        generation: u64,
        data: Vec<u8>,
    },
    TerminalMeta {
        generation: u64,
        stale: bool,
    },
    TerminalExit {
        generation: u64,
        code: i32,
    },
    TerminalClosed {
        generation: u64,
    },
    TerminalConnectFailed {
        session_id: String,
        message: String,
    },
    TerminalRemoved {
        session_id: String,
    },
    TerminalReconnecting {
        generation: u64,
        attempt: u32,
    },
    TerminalProfiles(Vec<SshProfile>),
    TerminalProfileCreated(SshProfile),
    TerminalProfileCreateFailed(String),
    TerminalProfileDeleteFailed(String),
    DockerContainers(ContainersResponse),
    DockerLogs {
        id: String,
        logs: String,
    },
    DockerLogsFailed(String),
    DockerDetail(ContainerDetail),
    DockerDetailFailed(String),
    DockerStats(ContainerStats),
    DockerStatsFailed(String),
    DockerProjects(ComposeListResponse),
    DockerComposeOutput {
        ok: bool,
        message: String,
        output: String,
    },
    NetData {
        interfaces: InterfacesResponse,
        ports: PortsResponse,
        connections: ConnectionsResponse,
    },
    NetTopology(TopologyResponse),
    NetRoutes(NetRoutesResponse),
    NetPortsInventory(PortInventoryResponse),
    FirewallStatus(FirewallStatusResponse),
    FirewallPreview(FirewallPreviewResponse),
    FirewallApplied {
        tx_id: String,
        expires_at_ms: u64,
    },
    FirewallConfirmed,
    FirewallCancelled,
    FirewallError(String),
    FsListed(FsListResponse),
    FsRead(FsReadResponse),
    FsReadFailed(String),
    FsSearchResults {
        root: String,
        query: String,
        response: FsSearchResponse,
    },
    FsSearchFailed {
        root: String,
        query: String,
        message: String,
    },
    FsTrashListed(TrashListResponse),
    FsOpResult {
        ok: bool,
        message: String,
        refresh_trash: bool,
    },
    FsDownloaded {
        path: String,
        local_path: String,
        bytes: u64,
    },
    FsDownloadFailed {
        path: String,
        message: String,
    },
    FsUploaded {
        remote_path: String,
        entry: FileEntry,
    },
    FsUploadFailed {
        remote_path: String,
        message: String,
    },
    ApiTokens(Vec<ApiTokenInfo>),
    ApiTokensFailed(String),
    ApiTokenCreated(ApiTokenCreated),
    ApiTokenFailed(String),
    TunnelStatus(TunnelStatusResponse),
    TunnelFailed(String),
    HostUsers(HostUsersListResponse),
    HostUsersFailed(String),
    HostUserActionDone(String),
    HostUserActionFailed(String),
    Backups(BackupListResponse),
    BackupsFailed(String),
    BackupActionDone(String),
    BackupActionFailed(String),
    BackupVerifyDone(BackupVerifyResponse),
    Policies(PolicyListResponse),
    PoliciesFailed(String),
    PolicyActionDone(String),
    PolicyActionFailed(String),
    PolicyEvaluated(PolicyReport),
    PolicyEvaluateFailed(String),
    PolicyRemediated(PolicyRemediateResponse),
    PolicyRemediateFailed(String),
    Plugins(PluginListResponse),
    PluginsFailed(String),
    PluginCalled(PluginCallResponse),
    PluginCallFailed(String),
    ProxyStatus(ProxyStatusResponse),
    ProxyFailed(String),
    ProxyActionDone(String),
    StorageActionDone(String),
    StorageActionFailed(String),
    DisksListed(DisksResponse),
    ServicesListed(ServicesResponse),
    ServiceDetail(ServiceDetail),
    ServiceDetailFailed {
        name: String,
        scope: String,
        message: String,
    },
    ServiceLogs {
        name: String,
        scope: String,
        logs: String,
    },
    ServiceLogsFailed {
        name: String,
        scope: String,
        message: String,
    },
    ServiceActionFinished {
        name: String,
        scope: String,
    },
    ResourcesData(ResourcesResponse),
    FleetNodes(Vec<FleetNodeInfo>),
    FleetNodesFailed(String),
    FleetJoinToken {
        token: String,
        expires_at: u64,
    },
    FleetActionFailed(String),
    FleetProbe(FleetProbeSummary),
    FleetHistory(FleetNodeHistoryResponse),
    FleetHistoryFailed {
        node_id: String,
        message: String,
    },
    FleetProbeFailed {
        node_id: String,
        message: String,
    },
    /// Telemetry sampled from the selected remote node through the hub (1 Hz).
    NodeSnapshot(MonitorSnapshot),
    NodeAlerts(AlertsResponse),
    NotifyStatus(NotifyStatusResponse),
    NotifyStatusFailed(String),
    NotifyTestDone(NotifyTestResponse),
    NotifyTestFailed(String),
    Users(Vec<UserAccountInfo>),
    UsersFailed(String),
    Teams(Vec<TeamInfo>),
    TeamsFailed(String),
    StackCatalog {
        templates: Vec<StackTemplate>,
        stacks: Vec<StackInfo>,
    },
    StackCatalogFailed(String),
    Journal(JournalQueryResponse),
    JournalFailed(String),
    PackagesListed(PackagesListResponse),
    PackagesListFailed(String),
    PackagesUpgradeDone(PackagesUpgradeResponse),
    ServerInfo(ServerInfo),
    OpsError {
        target: String,
        message: String,
    },
    UpdateCheckStarted,
    UpdateStatus(String),
    UpdateReady {
        version: String,
        path: String,
    },
    UpdateCleared,
    UpdateApplying,
    UpdateApplyFailed(String),
    ServerUpdateStatus(UpdateStatusResponse),
    ServerUpdateApplying(String),
}

/// Params for `services.logs`: empty filters are omitted.
pub fn service_logs_params(
    name: &str,
    scope: &str,
    lines: u32,
    since: Option<String>,
    priority: Option<String>,
) -> Value {
    let mut map = serde_json::Map::new();
    map.insert("name".into(), Value::String(name.to_string()));
    map.insert("scope".into(), Value::String(scope.to_string()));
    map.insert("lines".into(), json!(lines));
    if let Some(since) = since.filter(|s| !s.trim().is_empty()) {
        map.insert("since".into(), Value::String(since.trim().to_string()));
    }
    if let Some(priority) = priority.filter(|p| !p.trim().is_empty()) {
        map.insert(
            "priority".into(),
            Value::String(priority.trim().to_string()),
        );
    }
    Value::Object(map)
}

/// Params for `docker.container.logs`: only provided filters are sent.
pub fn docker_logs_params(
    id: &str,
    tail: Option<u32>,
    since: Option<u64>,
    timestamps: Option<bool>,
) -> Value {
    let mut map = serde_json::Map::new();
    map.insert("id".into(), Value::String(id.to_string()));
    if let Some(tail) = tail {
        map.insert("tail".into(), json!(tail));
    }
    if let Some(since) = since {
        map.insert("since".into(), json!(since));
    }
    if let Some(timestamps) = timestamps {
        map.insert("timestamps".into(), json!(timestamps));
    }
    Value::Object(map)
}

pub fn fs_search_params(root: &str, query: &str) -> Value {
    json!({"root": root, "query": query, "limit": 200})
}

/// Params for `terminal.sessions.create`: `ssh_profile` is omitted for local shells.
pub fn terminal_create_params(cols: u16, rows: u16, ssh_profile: Option<&str>) -> Value {
    let mut map = serde_json::Map::new();
    map.insert("cols".into(), json!(cols));
    map.insert("rows".into(), json!(rows));
    if let Some(id) = ssh_profile.map(str::trim).filter(|s| !s.is_empty()) {
        map.insert("ssh_profile".into(), Value::String(id.to_string()));
    }
    Value::Object(map)
}

/// Params for `terminal.profiles.create`: an empty `key_path` is omitted.
pub fn ssh_profile_create_params(
    name: &str,
    host: &str,
    port: u16,
    user: &str,
    key_path: Option<&str>,
) -> Value {
    let mut map = serde_json::Map::new();
    map.insert("name".into(), Value::String(name.to_string()));
    map.insert("host".into(), Value::String(host.to_string()));
    map.insert("port".into(), json!(port));
    map.insert("user".into(), Value::String(user.to_string()));
    if let Some(path) = key_path.map(str::trim).filter(|s| !s.is_empty()) {
        map.insert("key_path".into(), Value::String(path.to_string()));
    }
    Value::Object(map)
}

/// Turn a batch move/copy response into the toast message shown by the UI.
pub fn fs_batch_summary(resp: &FsBatchResponse, verb: &str) -> (bool, String) {
    if resp.ok {
        return (true, format!("{verb}: {}", resp.results.len()));
    }
    let errors: Vec<String> = resp
        .results
        .iter()
        .filter_map(|r| r.error.clone().map(|e| format!("{}: {e}", r.source)))
        .collect();
    let message = if errors.is_empty() {
        format!("{verb}: не удалось выполнить операцию")
    } else {
        errors.join("; ")
    };
    let message: String = message.chars().take(500).collect();
    (false, message)
}

pub fn trash_empty_message(removed: u64) -> String {
    if removed == 0 {
        "Корзина уже пуста".into()
    } else {
        format!("Корзина очищена, удалено: {removed}")
    }
}

pub fn profile_saved_toast(name: &str) -> String {
    format!("Профиль SSH «{name}» сохранён")
}

/// Channels and receiver returned by [`spawn`].
pub struct NetHandle {
    pub cmd_tx: UnboundedSender<NetCmd>,
    /// Fast path for terminal input; never queued behind long RPCs.
    pub term_input_tx: UnboundedSender<Vec<u8>>,
    pub rx: std::sync::mpsc::Receiver<NetEvent>,
}
