//! Command-line definitions for `trihelmctl`.

use std::time::Duration;

use clap::{Args, Parser, Subcommand, ValueEnum};
use trihelm_client_core::normalize_base_url;
use trihelm_protocol::MfaMethod;

use crate::commands::{self, CommandContext};
use crate::error::CliError;

#[derive(Debug, Parser)]
#[command(
    name = "trihelmctl",
    version,
    about = "Управление Trihelm Agent из командной строки"
)]
pub struct Cli {
    /// Профиль подключения из config.json
    #[arg(long, global = true, default_value = "default", value_parser = parse_profile)]
    pub profile: String,
    /// Печатать машиночитаемый JSON вместо таблиц
    #[arg(long, global = true)]
    pub json: bool,
    /// Таймаут сетевых операций в секундах (для долгих мутаций действуют минимальные
    /// пороги: compose — 180 с, службы/firewall — 65 с)
    #[arg(long, global = true, default_value_t = 20, value_parser = parse_timeout)]
    pub timeout: u64,
    /// Не использовать цвета (вывод и так без цветов)
    #[arg(long, global = true)]
    pub no_color: bool,
    /// Подтвердить опасные операции без интерактивного запроса
    #[arg(long, global = true)]
    pub yes: bool,
    /// Читать код TOTP для step-up из stdin (одна строка)
    #[arg(long, global = true)]
    pub step_up_stdin: bool,
    /// URL сервера для rpc/fleet/token без сохранённого профиля
    #[arg(long, global = true)]
    pub url: Option<String>,
    /// SHA-256 отпечаток сертификата сервера (вместе с --url)
    #[arg(long, global = true)]
    pub pin: Option<String>,
    /// API-токен или access-токен (окружение: TRIHELM_TOKEN); не требует интерактивного входа
    #[arg(long, global = true, env = "TRIHELM_TOKEN", hide_env_values = true)]
    pub token: Option<String>,
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Войти по паролю и TOTP/коду восстановления (секреты читаются из stdin)
    Login(LoginArgs),
    /// Выйти и отозвать текущее устройство
    Logout,
    /// Показать сведения о сервере, модулях и возможностях
    Info,
    /// Проверить TLS, сессию и WebSocket-соединение
    Doctor,
    /// Краткая сводка монитора
    Status,
    /// Снимок монитора или периодический опрос
    Monitor(MonitorArgs),
    /// Список процессов
    Processes(ProcessesArgs),
    /// Службы systemd
    Services {
        #[command(subcommand)]
        command: ServicesCmd,
    },
    /// Контейнеры и compose
    Docker {
        #[command(subcommand)]
        command: DockerCmd,
    },
    /// Файлы, поиск и корзина
    Files {
        #[command(subcommand)]
        command: FilesCmd,
    },
    /// Сеть, порты и топология
    Net {
        #[command(subcommand)]
        command: NetCmd,
    },
    /// Сохранённые SSH-профили
    Ssh {
        #[command(subcommand)]
        command: SshCmd,
    },
    /// Правила firewall и подтверждаемые изменения
    Firewall {
        #[command(subcommand)]
        command: FirewallCmd,
    },
    /// Диски, разделы и монтирования
    Disks,
    /// Журнал аудита
    Audit(AuditArgs),
    /// Вызвать любой RPC-метод через HTTP /api/v1/rpc (agent-friendly, JSON)
    Rpc(RpcArgs),
    /// API-токены для автоматизации, CLI-агентов и MCP
    Token {
        #[command(subcommand)]
        command: TokenCmd,
    },
    /// Мульти-серверный хаб: узлы, join-токены, проксирование RPC
    Fleet {
        #[command(subcommand)]
        command: FleetCmd,
    },
    /// Удалённый доступ через OpenTunnel
    Tunnel {
        #[command(subcommand)]
        command: TunnelCmd,
    },
    /// Локальные пользователи и группы ОС (через trihelm-helper)
    HostUsers {
        #[command(subcommand)]
        command: HostUsersCmd,
    },
    /// Резервные копии состояния Trihelm
    Backup {
        #[command(subcommand)]
        command: BackupCmd,
    },
    /// Декларативные политики состояния (drift detection)
    Policy {
        #[command(subcommand)]
        command: PolicyCmd,
    },
    /// Операции RAID/LUKS через trihelm-helper (step-up; опасно для данных)
    Storage {
        #[command(subcommand)]
        command: StorageCmd,
    },
    /// Внешние исполняемые плагины (JSON-RPC over stdio)
    Plugin {
        #[command(subcommand)]
        command: PluginCmd,
    },
    /// Встроенный TLS reverse proxy и ACME-сертификаты
    Proxy {
        #[command(subcommand)]
        command: ProxyCmd,
    },
}

#[derive(Debug, Subcommand)]
pub enum ProxyCmd {
    /// Статус reverse proxy, привязки и маршруты
    Status,
    /// Включить reverse proxy (step-up)
    Enable,
    /// Выключить reverse proxy (step-up)
    Disable,
    /// Добавить/обновить маршрут domain -> http://upstream
    RouteSet {
        domain: String,
        upstream: String,
        /// acme | self_signed
        #[arg(long, default_value = "acme")]
        tls: String,
    },
    /// Удалить маршрут и файлы сертификата
    RouteDelete { domain: String },
    /// Выпустить сертификат Let's Encrypt (ACME HTTP-01, step-up)
    Issue { domain: String },
}

#[derive(Debug, Subcommand)]
pub enum PluginCmd {
    /// Список установленных плагинов и их методов
    List,
    /// Вызвать метод плагина (JSON params; "-" читает JSON из stdin)
    Call {
        plugin: String,
        method: String,
        #[arg(long, default_value = "{}")]
        params: String,
    },
}

#[derive(Debug, Subcommand)]
pub enum StorageCmd {
    /// Создать RAID-массив /dev/md/<name> (перезаписывает устройства!)
    RaidCreate {
        name: String,
        /// raid0 | raid1 | raid4 | raid5 | raid6 | raid10
        level: String,
        /// Блочные устройства (/dev/...), минимум 2..4 в зависимости от уровня
        #[arg(required = true, num_args = 2..=16)]
        devices: Vec<String>,
    },
    /// Остановить RAID-массив /dev/md/<name>
    RaidStop { name: String },
    /// Отформатировать устройство в LUKS2 (перезаписывает данные!)
    LuksFormat {
        device: String,
        /// Читать парольную фразу из stdin (одна строка)
        #[arg(long)]
        passphrase_stdin: bool,
    },
    /// Открыть LUKS-том как /dev/mapper/<mapper>
    LuksOpen {
        device: String,
        mapper: String,
        /// Читать парольную фразу из stdin (одна строка)
        #[arg(long)]
        passphrase_stdin: bool,
    },
    /// Закрыть активный LUKS-том /dev/mapper/<mapper>
    LuksClose { mapper: String },
}

#[derive(Debug, Subcommand)]
pub enum PolicyCmd {
    /// Список политик
    List,
    /// Создать политику состояния
    Create {
        name: String,
        /// service_active | service_enabled | package_installed | user_exists |
        /// group_exists | docker_container_running | file_exists
        kind: String,
        target: String,
        /// Область system/user для service_* политик
        #[arg(long)]
        scope: Option<String>,
        /// Создать выключенной
        #[arg(long)]
        disabled: bool,
    },
    /// Изменить политику
    Update {
        id: String,
        #[arg(long)]
        name: Option<String>,
        #[arg(long)]
        kind: Option<String>,
        #[arg(long)]
        target: Option<String>,
        #[arg(long)]
        scope: Option<String>,
        /// Включить политику
        #[arg(long, conflicts_with = "disable")]
        enable: bool,
        /// Выключить политику
        #[arg(long)]
        disable: bool,
    },
    /// Удалить политику
    Delete { id: String },
    /// Проверить все политики или одну по id (код 1 при дрейфе или ошибке)
    Evaluate { id: Option<String> },
    /// Устранить дрейф политик безопасными действиями (step-up, нужен --yes)
    Remediate { id: Option<String> },
}

#[derive(Debug, Subcommand)]
pub enum BackupCmd {
    /// Список резервных копий и отложенного восстановления
    List,
    /// Создать резервную копию (нужен step-up)
    Create,
    /// Проверить целостность архива по id
    Verify { id: String },
    /// Скачать архив по id (нужен step-up; чанками)
    Download {
        id: String,
        /// Куда сохранить (по умолчанию <id>.trhbak)
        #[arg(long, short)]
        output: Option<std::path::PathBuf>,
        /// Перезаписать существующий локальный файл
        #[arg(long)]
        overwrite: bool,
    },
    /// Подготовить отложенное восстановление (нужен --yes и step-up; применится после рестарта)
    Restore { id: String },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum HostLockArg {
    Lock,
    Unlock,
}

#[derive(Debug, Subcommand)]
pub enum HostUsersCmd {
    /// Список пользователей, групп и доступных shell
    List,
    /// Создать пользователя (пароль не задаётся, вход по паролю заблокирован)
    Create {
        username: String,
        #[arg(long)]
        shell: Option<String>,
        /// Дополнительные группы через запятую
        #[arg(long)]
        groups: Option<String>,
    },
    /// Изменить shell, блокировку пароля и/или дополнительные группы
    Update {
        username: String,
        #[arg(long)]
        shell: Option<String>,
        /// Заблокировать (lock) или разблокировать (unlock) пароль
        #[arg(long, value_enum)]
        lock: Option<HostLockArg>,
        /// Новый набор дополнительных групп через запятую (пусто — очистить)
        #[arg(long)]
        groups: Option<String>,
    },
    /// Удалить пользователя (требует --yes)
    Delete {
        username: String,
        /// Удалить стандартный домашний каталог /home/<user>
        #[arg(long)]
        remove_home: bool,
    },
    /// Создать группу
    GroupCreate { name: String },
    /// Удалить группу (требует --yes)
    GroupDelete { name: String },
}

#[derive(Debug, Args, Clone)]
pub struct RpcArgs {
    /// Имя RPC-метода, например monitor.snapshot.get
    pub method: String,
    /// JSON-параметры (объект); "-" читает JSON из stdin
    #[arg(long)]
    pub params: Option<String>,
    /// Выполнить метод на удалённом узле через fleet.node.rpc
    #[arg(long)]
    pub node: Option<String>,
}

#[derive(Debug, Subcommand)]
pub enum TokenCmd {
    /// Создать API-токен (секрет показывается один раз; нужен step-up)
    Create {
        /// Имя токена
        name: String,
        /// Области через запятую: read, *, docker, docker.control, fleet, project:<имя>, ...
        #[arg(long, default_value = "read")]
        scopes: String,
        /// Разрешить методы с TOTP step-up (осознанно повышает права токена)
        #[arg(long)]
        elevated: bool,
        /// Срок действия в днях (по умолчанию бессрочный)
        #[arg(long)]
        expires_days: Option<u32>,
    },
    /// Список активных API-токенов
    List,
    /// Отозвать API-токен
    Revoke { id: String },
}

#[derive(Debug, Subcommand)]
pub enum FleetCmd {
    /// Список серверов: локальный хаб и подключённые узлы
    Nodes,
    /// Создать одноразовый join-токен для подключения нового узла
    JoinToken {
        /// Срок жизни в секундах (60..86400)
        #[arg(long)]
        expires_in_s: Option<u64>,
    },
    /// Вызвать RPC-метод на удалённом узле
    Exec {
        node_id: String,
        method: String,
        #[arg(long)]
        params: Option<String>,
    },
    /// Отозвать узел и разорвать его соединение
    Revoke { node_id: String },
    /// История здоровья узла (local или id подключённого узла)
    History {
        node_id: String,
        /// Окно в часах (1..168, по умолчанию 24)
        #[arg(long, default_value_t = 24)]
        hours: u32,
    },
}

#[derive(Debug, Subcommand)]
pub enum TunnelCmd {
    /// Состояние удалённого доступа через OpenTunnel
    Status,
    /// Включить встроенный OpenTunnel (требует step-up)
    Enable,
    /// Отключить OpenTunnel (требует step-up)
    Disable,
}

#[derive(Debug, Args, Clone)]
pub struct LoginArgs {
    #[arg(long, value_parser = parse_url)]
    pub url: String,
    #[arg(long, value_parser = parse_pin)]
    pub pin: String,
    #[arg(long, value_parser = parse_device_name)]
    pub device_name: Option<String>,
    /// Читать пароль и код двумя строками из stdin
    #[arg(long)]
    pub password_stdin: bool,
    #[arg(long, value_enum, default_value = "totp")]
    pub method: MfaArg,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum MfaArg {
    Totp,
    Recovery,
}

impl MfaArg {
    pub fn to_method(self) -> MfaMethod {
        match self {
            MfaArg::Totp => MfaMethod::Totp,
            MfaArg::Recovery => MfaMethod::Recovery,
        }
    }
}

#[derive(Debug, Args, Clone)]
pub struct MonitorArgs {
    /// Опрашивать сервер периодически до Ctrl+C
    #[arg(long)]
    pub watch: bool,
    /// Интервал опроса в секундах
    #[arg(long, default_value_t = 2, value_parser = parse_interval)]
    pub interval: u64,
}

#[derive(Debug, Args, Clone)]
pub struct ProcessesArgs {
    #[arg(long, value_enum, default_value = "cpu")]
    pub sort: SortArg,
    #[arg(long)]
    pub filter: Option<String>,
    #[arg(long, default_value_t = 50, value_parser = parse_limit)]
    pub limit: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum SortArg {
    Cpu,
    Mem,
    Pid,
}

impl SortArg {
    pub fn as_str(self) -> &'static str {
        match self {
            SortArg::Cpu => "cpu",
            SortArg::Mem => "mem",
            SortArg::Pid => "pid",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ScopeValue {
    User,
    System,
}

impl ScopeValue {
    pub fn as_str(self) -> &'static str {
        match self {
            ScopeValue::User => "user",
            ScopeValue::System => "system",
        }
    }
}

#[derive(Debug, Args, Clone)]
pub struct ScopeArg {
    #[arg(long, value_enum, default_value = "user")]
    pub scope: ScopeValue,
}

#[derive(Debug, Subcommand)]
pub enum ServicesCmd {
    /// Список служб
    List(ScopeArg),
    /// Подробности службы
    Show(ServiceShowArgs),
    /// Журнал службы
    Logs(ServiceLogsArgs),
    /// Запустить службу
    Start(ServiceActionArgs),
    /// Остановить службу
    Stop(ServiceActionArgs),
    /// Перезапустить службу
    Restart(ServiceActionArgs),
    /// Включить службу в автозагрузку
    Enable(ServiceActionArgs),
    /// Отключить службу из автозагрузки
    Disable(ServiceActionArgs),
    /// Сбросить состояние failed
    ResetFailed(ServiceActionArgs),
}

#[derive(Debug, Args, Clone)]
pub struct ServiceShowArgs {
    pub name: String,
    #[command(flatten)]
    pub scope: ScopeArg,
}

#[derive(Debug, Args, Clone)]
pub struct ServiceLogsArgs {
    pub name: String,
    #[command(flatten)]
    pub scope: ScopeArg,
    #[arg(long, default_value_t = 120, value_parser = parse_lines)]
    pub lines: u32,
    #[arg(long)]
    pub since: Option<String>,
    #[arg(long)]
    pub priority: Option<String>,
}

#[derive(Debug, Args, Clone)]
pub struct ServiceActionArgs {
    pub name: String,
    #[command(flatten)]
    pub scope: ScopeArg,
}

#[derive(Debug, Subcommand)]
pub enum DockerCmd {
    /// Список контейнеров
    Ps,
    /// Подробности контейнера
    Get { id: String },
    /// Статистика контейнера
    Stats { id: String },
    /// Логи контейнера
    Logs(DockerLogsArgs),
    /// Запустить контейнер
    Start { id: String },
    /// Остановить контейнер
    Stop { id: String },
    /// Перезапустить контейнер
    Restart { id: String },
    /// Проекты Docker Compose
    Compose {
        #[command(subcommand)]
        command: ComposeCmd,
    },
}

#[derive(Debug, Args, Clone)]
pub struct DockerLogsArgs {
    pub id: String,
    #[arg(long, default_value_t = 200, value_parser = parse_tail)]
    pub tail: u32,
    #[arg(long)]
    pub since: Option<u64>,
    #[arg(long)]
    pub timestamps: bool,
}

#[derive(Debug, Subcommand)]
pub enum ComposeCmd {
    /// Список проектов
    #[command(alias = "ls")]
    List,
    /// Поднять проект
    Up { project: String },
    /// Остановить и удалить проект
    Down { project: String },
    /// Перезапустить проект
    Restart { project: String },
    /// Обновить образы проекта
    Pull { project: String },
}

#[derive(Debug, Subcommand)]
pub enum FilesCmd {
    /// Список файлов каталога
    Ls {
        path: String,
        #[arg(long)]
        hidden: bool,
    },
    /// Прочитать текстовый файл
    Read { path: String },
    /// Скачать файл чанками (до 512 МиБ)
    Download {
        path: String,
        /// Куда сохранить локально; "-" — писать сырые байты в stdout
        #[arg(long, short)]
        output: Option<std::path::PathBuf>,
        /// Перезаписать существующий локальный файл
        #[arg(long)]
        overwrite: bool,
    },
    /// Загрузить локальный файл на сервер (чанками до 32 КиБ)
    Upload {
        local: std::path::PathBuf,
        /// Полный путь файла на сервере
        path: String,
        /// Перезаписать существующий файл на сервере (требует step-up)
        #[arg(long)]
        overwrite: bool,
    },
    /// Найти файлы по имени
    Search {
        root: String,
        query: String,
        #[arg(long, value_parser = parse_search_limit)]
        limit: Option<u32>,
    },
    /// Создать каталог
    Mkdir { path: String, name: String },
    /// Переименовать элемент
    Rename { path: String, new_name: String },
    /// Переместить элементы
    Move(FileTransferArgs),
    /// Скопировать элементы
    Copy(FileTransferArgs),
    /// Переместить в корзину
    Rm { path: String },
    /// Корзина
    Trash {
        #[command(subcommand)]
        command: TrashCmd,
    },
}

#[derive(Debug, Args, Clone)]
pub struct FileTransferArgs {
    #[arg(required = true, num_args = 1..)]
    pub paths: Vec<String>,
    #[arg(long)]
    pub dest: String,
    #[arg(long, value_enum, default_value = "fail")]
    pub on_conflict: ConflictArg,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ConflictArg {
    Fail,
    Overwrite,
    #[value(name = "keep-both", alias = "keep_both")]
    KeepBoth,
}

impl ConflictArg {
    pub fn rpc_value(self) -> &'static str {
        match self {
            ConflictArg::Fail => "fail",
            ConflictArg::Overwrite => "overwrite",
            ConflictArg::KeepBoth => "keep_both",
        }
    }
}

#[derive(Debug, Subcommand)]
pub enum TrashCmd {
    /// Содержимое корзины
    List,
    /// Восстановить элемент из корзины
    Restore { id: String },
    /// Удалить элемент из корзины навсегда
    Delete { id: String },
    /// Очистить корзину
    Empty,
}

#[derive(Debug, Subcommand)]
pub enum NetCmd {
    /// Интерфейсы
    Interfaces,
    /// Маршруты и DNS
    Routes,
    /// Слушающие порты
    Ports,
    /// Единый инвентарь портов (хост + Docker)
    Inventory,
    /// Активные соединения
    Connections,
    /// Топология сети
    Topology,
}

#[derive(Debug, Subcommand)]
pub enum SshCmd {
    /// Список сохранённых SSH-профилей
    List,
    /// Добавить SSH-профиль
    Add(SshAddArgs),
    /// Удалить SSH-профиль
    #[command(alias = "remove", alias = "delete")]
    Rm {
        #[arg(value_parser = parse_ssh_profile_id)]
        id: String,
    },
}

#[derive(Debug, Args, Clone)]
pub struct SshAddArgs {
    /// Имя профиля (1..64 печатных символов)
    #[arg(long, value_parser = parse_ssh_name)]
    pub name: String,
    /// Хост: DNS-имя, IPv4 или IPv6
    #[arg(long, value_parser = parse_ssh_host)]
    pub host: String,
    /// Порт SSH (1..65535)
    #[arg(long, value_parser = parse_ssh_port)]
    pub port: u16,
    /// Пользователь SSH
    #[arg(long, value_parser = parse_ssh_user)]
    pub user: String,
    /// Абсолютный путь к приватному ключу на сервере Trihelm
    #[arg(long, value_parser = parse_ssh_key_path)]
    pub key_path: Option<String>,
}

#[derive(Debug, Subcommand)]
pub enum FirewallCmd {
    /// Статус firewall: правила, ревизия, ожидающая транзакция и последняя ошибка
    Status,
    /// Предпросмотр ruleset, предупреждений и проверки защищённых потоков
    Preview(FirewallPreviewArgs),
    /// Применить правила (требует подтверждения TOTP)
    Apply(FirewallApplyArgs),
    /// Подтвердить применённые правила
    Confirm {
        #[arg(value_parser = parse_tx_id)]
        tx_id: String,
    },
    /// Отменить ожидающую транзакцию и откатить правила
    Cancel {
        #[arg(value_parser = parse_tx_id)]
        tx_id: String,
    },
}

#[derive(Debug, Args, Clone)]
pub struct FirewallPreviewArgs {
    /// Файл с JSON-правилами (массив или {"rules": [...]}), "-" для stdin;
    /// по умолчанию — текущие правила из статуса firewall
    #[arg(long)]
    pub rules: Option<String>,
}

#[derive(Debug, Args, Clone)]
pub struct FirewallApplyArgs {
    /// Файл с JSON-правилами (массив или {"rules": [...]}), "-" для stdin
    #[arg(long)]
    pub rules: String,
}

#[derive(Debug, Args, Clone)]
pub struct AuditArgs {
    #[arg(long, default_value_t = 100, value_parser = parse_audit_limit)]
    pub limit: u32,
}

fn parse_profile(value: &str) -> Result<String, String> {
    let profile = value.trim();
    if profile.is_empty() {
        return Err("имя профиля не должно быть пустым".into());
    }
    if profile.len() > 64 {
        return Err("имя профиля слишком длинное".into());
    }
    if !profile
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
    {
        return Err("имя профиля может содержать только буквы, цифры, '.', '_' и '-'".into());
    }
    Ok(profile.to_string())
}

fn parse_timeout(value: &str) -> Result<u64, String> {
    let secs: u64 = value
        .trim()
        .parse()
        .map_err(|_| "таймаут должен быть целым числом секунд".to_string())?;
    if !(1..=86_400).contains(&secs) {
        return Err("таймаут должен быть от 1 до 86400 секунд".into());
    }
    Ok(secs)
}

fn parse_pin(value: &str) -> Result<String, String> {
    let pin = value.trim().to_ascii_lowercase();
    if pin.len() != 64 || !pin.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err("отпечаток (pin) должен состоять из 64 hex-символов".into());
    }
    Ok(pin)
}

fn parse_url(value: &str) -> Result<String, String> {
    normalize_base_url(value)
}

fn parse_device_name(value: &str) -> Result<String, String> {
    let name = value.trim();
    if name.is_empty() {
        return Err("имя устройства не должно быть пустым".into());
    }
    if name.len() > 128 {
        return Err("имя устройства слишком длинное".into());
    }
    if name.chars().any(|c| c.is_control()) {
        return Err("имя устройства не должно содержать управляющие символы".into());
    }
    Ok(name.to_string())
}

fn bounded_u32(value: &str, min: u32, max: u32, label: &str) -> Result<u32, String> {
    let n: u32 = value
        .trim()
        .parse()
        .map_err(|_| format!("{label} должен быть целым числом"))?;
    if !(min..=max).contains(&n) {
        return Err(format!("{label} должен быть от {min} до {max}"));
    }
    Ok(n)
}

fn parse_interval(value: &str) -> Result<u64, String> {
    let n: u64 = value
        .trim()
        .parse()
        .map_err(|_| "интервал должен быть целым числом секунд".to_string())?;
    if !(1..=3_600).contains(&n) {
        return Err("интервал должен быть от 1 до 3600 секунд".into());
    }
    Ok(n)
}

fn parse_limit(value: &str) -> Result<u32, String> {
    bounded_u32(value, 1, 5_000, "лимит")
}

fn parse_lines(value: &str) -> Result<u32, String> {
    bounded_u32(value, 1, 2_000, "число строк")
}

fn parse_tail(value: &str) -> Result<u32, String> {
    bounded_u32(value, 1, 2_000, "tail")
}

fn parse_search_limit(value: &str) -> Result<u32, String> {
    bounded_u32(value, 1, 200, "лимит поиска")
}

fn parse_audit_limit(value: &str) -> Result<u32, String> {
    bounded_u32(value, 1, 1_000, "лимит аудита")
}

fn parse_ssh_name(value: &str) -> Result<String, String> {
    let name = value;
    if name.is_empty()
        || name.chars().count() > 64
        || name.trim().is_empty()
        || name
            .chars()
            .any(|c| c.is_control() || (c.is_whitespace() && c != ' '))
    {
        return Err(
            "имя SSH-профиля: от 1 до 64 печатных символов (без табуляции и переводов строк)"
                .into(),
        );
    }
    Ok(name.to_string())
}

fn parse_ssh_host(value: &str) -> Result<String, String> {
    if value.is_empty()
        || value.len() > 254
        || value.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err("некорректный хост SSH".into());
    }
    if value.parse::<std::net::Ipv6Addr>().is_ok() || value.parse::<std::net::Ipv4Addr>().is_ok() {
        return Ok(value.to_string());
    }
    let trimmed = value.strip_suffix('.').unwrap_or(value);
    if trimmed.is_empty() || trimmed.len() > 253 {
        return Err("некорректный хост SSH".into());
    }
    if trimmed.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
        return Err("некорректный IPv4-адрес хоста".into());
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
            return Err("некорректное DNS-имя хоста".into());
        }
    }
    Ok(value.to_string())
}

fn parse_ssh_port(value: &str) -> Result<u16, String> {
    let port: u16 = value
        .trim()
        .parse()
        .map_err(|_| "порт SSH должен быть целым числом от 1 до 65535".to_string())?;
    if port == 0 {
        return Err("порт SSH должен быть от 1 до 65535".into());
    }
    Ok(port)
}

fn parse_ssh_user(value: &str) -> Result<String, String> {
    if value.is_empty()
        || value.len() > 32
        || value.starts_with('-')
        || !value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err("пользователь SSH: [A-Za-z0-9._-], от 1 до 32 символов".into());
    }
    Ok(value.to_string())
}

fn parse_ssh_key_path(value: &str) -> Result<String, String> {
    if value.is_empty() || value.len() > 4096 {
        return Err("некорректный путь к ключу SSH".into());
    }
    if value.chars().any(|c| {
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
        return Err("путь к ключу SSH содержит недопустимые символы".into());
    }
    if !std::path::Path::new(value).is_absolute() {
        return Err("путь к ключу SSH должен быть абсолютным".into());
    }
    Ok(value.to_string())
}

fn parse_ssh_profile_id(value: &str) -> Result<String, String> {
    if value.is_empty()
        || value.len() > 64
        || !value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err("некорректный идентификатор SSH-профиля".into());
    }
    Ok(value.to_string())
}

fn parse_tx_id(value: &str) -> Result<String, String> {
    if value.is_empty() || value.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err("идентификатор транзакции не должен быть пустым или содержать пробелы".into());
    }
    Ok(value.to_string())
}

pub async fn run(cli: Cli) -> Result<i32, CliError> {
    let config_dir = crate::config::resolve_config_dir()?;
    let ctx = CommandContext::new(
        config_dir,
        cli.profile,
        cli.json,
        Duration::from_secs(cli.timeout),
        cli.no_color,
        cli.yes,
        cli.step_up_stdin,
    )
    .with_auth_overrides(cli.url, cli.pin, cli.token);
    match cli.command {
        Command::Login(args) => commands::auth::login(&ctx, &args).await,
        Command::Logout => commands::auth::logout(&ctx).await,
        Command::Info => commands::auth::info(&ctx).await,
        Command::Doctor => commands::auth::doctor(&ctx).await,
        Command::Status => commands::monitor::status(&ctx).await,
        Command::Monitor(args) => commands::monitor::monitor(&ctx, &args).await,
        Command::Processes(args) => commands::monitor::processes(&ctx, &args).await,
        Command::Services { command } => commands::services::run(&ctx, &command).await,
        Command::Docker { command } => commands::docker::run(&ctx, &command).await,
        Command::Files { command } => commands::files::run(&ctx, &command).await,
        Command::Net { command } => commands::net::run(&ctx, &command).await,
        Command::Ssh { command } => commands::ssh::run(&ctx, &command).await,
        Command::Firewall { command } => commands::firewall::run(&ctx, &command).await,
        Command::Disks => commands::storage::disks(&ctx).await,
        Command::Audit(args) => commands::audit::audit(&ctx, &args).await,
        Command::Rpc(args) => commands::automation::rpc(&ctx, &args).await,
        Command::Token { command } => commands::automation::token(&ctx, &command).await,
        Command::Fleet { command } => commands::automation::fleet(&ctx, &command).await,
        Command::Tunnel { command } => commands::automation::tunnel(&ctx, &command).await,
        Command::HostUsers { command } => commands::host_users::run(&ctx, &command).await,
        Command::Backup { command } => commands::backup::run(&ctx, &command).await,
        Command::Policy { command } => commands::policy::run(&ctx, &command).await,
        Command::Storage { command } => commands::storage_ops::run(&ctx, &command).await,
        Command::Plugin { command } => commands::plugin::run(&ctx, &command).await,
        Command::Proxy { command } => commands::proxy::run(&ctx, &command).await,
    }
}
