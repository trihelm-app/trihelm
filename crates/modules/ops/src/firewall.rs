//! Firewall module: typed port protection rendered into an owned nftables
//! table (`inet trihelm`) and applied only through `trihelm-helper`.
//!
//! Every mutation that changes the live table uses confirm-to-keep: `apply`
//! installs the rendered ruleset, persists a pending transaction with a
//! deadline, and either `confirm` commits it or `cancel`/the watchdog restores
//! the previous ruleset. Trihelm never flushes the global ruleset and never
//! touches foreign tables.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::watch;
use trihelm_core::{
    AuditEvent, CallContext, ConfirmKind, Handler, MethodSpec, Module, ModuleCtx, ModuleRegistry,
};
use trihelm_helper::{HelperClient, HelperError, HelperRequest};
use trihelm_protocol::{
    ERR_CONFLICT, ERR_INTERNAL, ERR_INVALID_STATE, FirewallAction, FirewallApplyRequest,
    FirewallApplyResponse, FirewallCancelRequest, FirewallCancelResponse, FirewallConfirmRequest,
    FirewallConfirmResponse, FirewallPreviewRequest, FirewallPreviewResponse, FirewallRule,
    FirewallStatusResponse, ModuleManifest, PendingInfo, PermissionSpec, RpcError, UiContribution,
    now_ms,
};
use uuid::Uuid;

/// Ports that Trihelm must never let a rule block or restrict.
pub const DEFAULT_PROTECTED_PORTS: &[u16] = &[22, 9443, 8787, 8788];

/// Default confirm-to-keep window in milliseconds.
pub const DEFAULT_ROLLBACK_MS: u64 = 60_000;

/// Ownership marker written into the managed table.
pub const OWNERSHIP_COMMENT: &str = "managed-by:trihelm";

const STATE_FILE: &str = "firewall.json";
const MAX_RULESET_BYTES: usize = 256 * 1024;
const WATCHDOG_TICK_MS: u64 = 50;
const ROLLBACK_RETRY_BASE_MS: u64 = 1_000;
const ROLLBACK_RETRY_MAX_MS: u64 = 5_000;

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

// ---------------------------------------------------------------------------
// Pure validation + renderer
// ---------------------------------------------------------------------------

/// Validation and render result for a rule list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenderedRuleset {
    pub ruleset: String,
    pub warnings: Vec<String>,
    pub protected_ok: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Family {
    V4,
    V6,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedSource {
    family: Family,
    canonical: String,
    prefix: u8,
}

fn parse_cidr(raw: &str) -> Result<ParsedSource, String> {
    if raw.is_empty() || raw.len() > 64 {
        return Err("источник должен быть непустой строкой не длиннее 64 байт".into());
    }
    if raw.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(format!("некорректный источник: {raw}"));
    }
    let (ip_part, prefix_part) = match raw.split_once('/') {
        Some((ip, prefix)) => {
            if prefix.contains('/') {
                return Err(format!("некорректный CIDR: {raw}"));
            }
            (ip, Some(prefix))
        }
        None => (raw, None),
    };
    let ip = ip_part
        .parse::<std::net::IpAddr>()
        .map_err(|_| format!("некорректный IP-адрес: {raw}"))?;
    let max_prefix = match ip {
        std::net::IpAddr::V4(_) => 32u8,
        std::net::IpAddr::V6(_) => 128u8,
    };
    let prefix = match prefix_part {
        Some(p) => {
            if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
                return Err(format!("некорректная длина префикса: {raw}"));
            }
            let parsed = p
                .parse::<u8>()
                .map_err(|_| format!("некорректная длина префикса: {raw}"))?;
            if parsed > max_prefix {
                return Err(format!("префикс /{parsed} вне диапазона для адреса {raw}"));
            }
            parsed
        }
        None => max_prefix,
    };
    let family = match ip {
        std::net::IpAddr::V4(_) => Family::V4,
        std::net::IpAddr::V6(_) => Family::V6,
    };
    let canonical = match prefix_part {
        Some(_) => format!("{}/{}", ip, prefix),
        None => ip.to_string(),
    };
    Ok(ParsedSource {
        family,
        canonical,
        prefix,
    })
}

fn valid_rule_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
}

fn valid_proto(proto: &str) -> bool {
    matches!(proto, "tcp" | "udp")
}

struct ValidatedRule<'a> {
    rule: &'a FirewallRule,
    v4: Vec<String>,
    v6: Vec<String>,
}

fn validate_rules<'a>(
    rules: &'a [FirewallRule],
    protected_ports: &[u16],
) -> Result<Vec<ValidatedRule<'a>>, String> {
    let mut seen_ids = BTreeSet::new();
    let mut seen_ports = BTreeSet::new();
    let mut out = Vec::with_capacity(rules.len());
    for rule in rules {
        if !valid_rule_id(&rule.id) {
            return Err(format!(
                "некорректный id правила {:?}: допустимы [A-Za-z0-9._:-], длина до 64",
                rule.id
            ));
        }
        if !seen_ids.insert(rule.id.as_str()) {
            return Err(format!("повторяющийся id правила: {}", rule.id));
        }
        if !valid_proto(&rule.proto) {
            return Err(format!(
                "правило {}: протокол должен быть tcp или udp",
                rule.id
            ));
        }
        if rule.port == 0 {
            return Err(format!(
                "правило {}: порт должен быть в диапазоне 1..=65535",
                rule.id
            ));
        }
        if protected_ports.contains(&rule.port) {
            return Err(format!(
                "правило {}: порт {} защищён и не может быть заблокирован или ограничен",
                rule.id, rule.port
            ));
        }
        if !seen_ports.insert((rule.proto.as_str(), rule.port)) {
            return Err(format!(
                "повторяющееся правило для {} порта {}",
                rule.proto, rule.port
            ));
        }
        let mut v4 = BTreeSet::new();
        let mut v6 = BTreeSet::new();
        match rule.action {
            FirewallAction::Block => {
                if !rule.sources.is_empty() {
                    return Err(format!("правило {}: block не принимает sources", rule.id));
                }
            }
            FirewallAction::Restrict => {
                if rule.sources.is_empty() {
                    return Err(format!(
                        "правило {}: restrict требует непустой список sources",
                        rule.id
                    ));
                }
                for src in &rule.sources {
                    let parsed =
                        parse_cidr(src).map_err(|e| format!("правило {}: {e}", rule.id))?;
                    match parsed.family {
                        Family::V4 => {
                            v4.insert(parsed.canonical);
                        }
                        Family::V6 => {
                            v6.insert(parsed.canonical);
                        }
                    }
                }
            }
        }
        out.push(ValidatedRule {
            rule,
            v4: v4.into_iter().collect(),
            v6: v6.into_iter().collect(),
        });
    }
    Ok(out)
}

fn warnings_for(rules: &[FirewallRule]) -> Vec<String> {
    let mut warnings = Vec::new();
    if rules.is_empty() {
        warnings
            .push("Правила не заданы: таблица будет в режиме accept-only без блокировок".into());
    }
    for rule in rules {
        for src in &rule.sources {
            if let Ok(parsed) = parse_cidr(src)
                && parsed.prefix == 0
            {
                warnings.push(format!(
                    "Правило {}: источник {} разрешает все адреса семейства",
                    rule.id, src
                ));
            }
        }
        if rule.port < 1024 && rule.port != 0 {
            warnings.push(format!(
                "Правило {} затрагивает привилегированный порт {}",
                rule.id, rule.port
            ));
        }
    }
    warnings
}

/// Validate the typed rules and render a deterministic nftables ruleset for
/// `table inet trihelm`. Only explicit drops and protected accept rules are
/// emitted; policies are always `accept` and the global ruleset is never
/// flushed.
pub fn render_ruleset(
    rules: &[FirewallRule],
    protected_ports: &[u16],
) -> Result<RenderedRuleset, String> {
    let validated = validate_rules(rules, protected_ports)?;
    let warnings = warnings_for(rules);

    let mut protected: Vec<u16> = protected_ports
        .iter()
        .copied()
        .filter(|p| *p != 0)
        .collect();
    protected.sort_unstable();
    protected.dedup();
    let protected_set: Vec<String> = protected.iter().map(|p| p.to_string()).collect();

    // Canonical order independent of client ordering: unique (proto, port),
    // sorted by port then proto.
    let mut ordered: Vec<&ValidatedRule<'_>> = validated.iter().collect();
    ordered.sort_by(|a, b| {
        a.rule
            .port
            .cmp(&b.rule.port)
            .then_with(|| a.rule.proto.cmp(&b.rule.proto))
            .then_with(|| a.rule.id.cmp(&b.rule.id))
    });

    let mut pre_drops = Vec::new();
    let mut input_drops = Vec::new();
    for vr in ordered {
        let rule = vr.rule;
        let mut lines = Vec::new();
        match rule.action {
            FirewallAction::Block => {
                lines.push(format!(
                    "{} dport {} counter drop comment \"trihelm:block:{}\"",
                    rule.proto, rule.port, rule.id
                ));
            }
            FirewallAction::Restrict => {
                let family_line = |family: Family, sources: &[String]| -> String {
                    match family {
                        Family::V4 => {
                            if sources.is_empty() {
                                format!(
                                    "meta nfproto ipv4 {} dport {} counter drop comment \"trihelm:restrict:{}:ipv4\"",
                                    rule.proto, rule.port, rule.id
                                )
                            } else {
                                format!(
                                    "ip saddr != {{ {} }} {} dport {} counter drop comment \"trihelm:restrict:{}:ipv4\"",
                                    sources.join(", "),
                                    rule.proto,
                                    rule.port,
                                    rule.id
                                )
                            }
                        }
                        Family::V6 => {
                            if sources.is_empty() {
                                format!(
                                    "meta nfproto ipv6 {} dport {} counter drop comment \"trihelm:restrict:{}:ipv6\"",
                                    rule.proto, rule.port, rule.id
                                )
                            } else {
                                format!(
                                    "ip6 saddr != {{ {} }} {} dport {} counter drop comment \"trihelm:restrict:{}:ipv6\"",
                                    sources.join(", "),
                                    rule.proto,
                                    rule.port,
                                    rule.id
                                )
                            }
                        }
                    }
                };
                lines.push(family_line(Family::V4, &vr.v4));
                lines.push(family_line(Family::V6, &vr.v6));
            }
        }
        pre_drops.extend(lines.iter().cloned());
        input_drops.extend(lines);
    }

    let mut ruleset = String::new();
    ruleset.push_str("# managed-by:trihelm\n");
    ruleset.push_str("# deterministic ruleset rendered by trihelm-agent; do not edit by hand\n");
    ruleset.push_str("destroy table inet trihelm\n");
    ruleset.push_str("table inet trihelm {\n");
    ruleset.push_str(&format!("  comment \"{OWNERSHIP_COMMENT}\"\n"));
    ruleset.push_str("  chain pre_guard {\n");
    ruleset.push_str("    type filter hook prerouting priority -250; policy accept;\n");
    ruleset.push_str("    iifname \"lo\" accept\n");
    ruleset.push_str("    ct state established,related accept\n");
    for line in &pre_drops {
        ruleset.push_str("    ");
        ruleset.push_str(line);
        ruleset.push('\n');
    }
    ruleset.push_str("  }\n");
    ruleset.push_str("  chain input {\n");
    ruleset.push_str("    type filter hook input priority 0; policy accept;\n");
    ruleset.push_str("    iifname \"lo\" accept\n");
    ruleset.push_str("    ct state established,related accept\n");
    ruleset.push_str(
        "    icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-advert } accept\n",
    );
    ruleset.push_str(&format!(
        "    tcp dport {{ {} }} accept comment \"trihelm:protected\"\n",
        protected_set.join(", ")
    ));
    ruleset.push_str(&format!(
        "    udp dport {{ {} }} accept comment \"trihelm:protected\"\n",
        protected_set.join(", ")
    ));
    for line in &input_drops {
        ruleset.push_str("    ");
        ruleset.push_str(line);
        ruleset.push('\n');
    }
    ruleset.push_str("  }\n");
    ruleset.push_str("}\n");

    if ruleset.len() > MAX_RULESET_BYTES {
        return Err(format!(
            "ruleset превышает {} КиБ",
            MAX_RULESET_BYTES / 1024
        ));
    }
    let protected_ok = rules.iter().all(|r| !protected_ports.contains(&r.port))
        && ruleset.contains(OWNERSHIP_COMMENT)
        && ruleset.contains("table inet trihelm")
        && !ruleset.contains("flush ruleset")
        && !ruleset.contains("policy drop");
    Ok(RenderedRuleset {
        ruleset,
        warnings,
        protected_ok,
    })
}

// ---------------------------------------------------------------------------
// Persistent state
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct PendingTx {
    tx_id: String,
    expires_at_ms: u64,
    previous_ruleset: String,
    #[serde(default)]
    rules: Vec<FirewallRule>,
    #[serde(default)]
    ruleset: String,
    #[serde(default)]
    previous_rules: Vec<FirewallRule>,
    #[serde(default)]
    previous_enabled: bool,
    #[serde(default)]
    previous_revision: u64,
    /// False while the new ruleset has not been durably acknowledged as
    /// applied; such a pending record is rolled back on startup/watchdog.
    #[serde(default)]
    applied: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
struct FirewallState {
    enabled: bool,
    rules: Vec<FirewallRule>,
    revision: u64,
    last_good: Option<String>,
    pending: Option<PendingTx>,
    last_error: Option<String>,
}

fn state_path(data_dir: &Path) -> PathBuf {
    data_dir.join(STATE_FILE)
}

fn load_state(path: &Path) -> FirewallState {
    match std::fs::read(path) {
        Ok(bytes) => match serde_json::from_slice::<FirewallState>(&bytes) {
            Ok(state) => state,
            Err(e) => FirewallState {
                last_error: Some(format!("не удалось разобрать {}: {e}", path.display())),
                ..FirewallState::default()
            },
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => FirewallState::default(),
        Err(e) => FirewallState {
            last_error: Some(format!("не удалось прочитать {}: {e}", path.display())),
            ..FirewallState::default()
        },
    }
}

/// Atomically write state JSON with mode 0600 from creation.
fn write_state_file(path: &Path, state: &FirewallState) -> Result<(), String> {
    use std::io::Write as _;
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent)
        .map_err(|e| format!("не удалось создать {}: {e}", parent.display()))?;
    let tmp = parent.join(format!(
        ".{}.tmp-{}-{}",
        STATE_FILE,
        std::process::id(),
        TMP_SEQ.fetch_add(1, Ordering::SeqCst)
    ));
    let data = serde_json::to_vec_pretty(state).map_err(|e| e.to_string())?;
    let result = (|| -> std::io::Result<()> {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&tmp)?;
        file.write_all(&data)?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&tmp, path)?;
        Ok(())
    })();
    if let Err(e) = result {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("не удалось записать {}: {e}", path.display()));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Module
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default)]
struct RollbackRetry {
    tx_id: String,
    failures: u32,
    next_attempt_at_ms: u64,
    last_error: Option<String>,
}

fn rollback_retry_delay_ms(failures: u32) -> u64 {
    let shift = failures.saturating_sub(1).min(3);
    (ROLLBACK_RETRY_BASE_MS << shift).min(ROLLBACK_RETRY_MAX_MS)
}

#[derive(Clone)]
pub struct FirewallModule {
    helper: Option<HelperClient>,
    data_dir: Option<PathBuf>,
    rollback_window: Duration,
    protected_ports: Vec<u16>,
    state: Arc<Mutex<FirewallState>>,
    ops: Arc<tokio::sync::Mutex<()>>,
    rollback_retry: Arc<Mutex<RollbackRetry>>,
    #[cfg(test)]
    persist_calls: Arc<AtomicU64>,
    #[cfg(test)]
    fail_persist_on_call: Arc<AtomicU64>,
}

impl Default for FirewallModule {
    fn default() -> Self {
        Self::new()
    }
}

enum RollbackOutcome {
    NotDue,
    RolledBack {
        tx_id: String,
    },
    Failed {
        tx_id: String,
        error: String,
        changed: bool,
    },
}

impl FirewallModule {
    /// In-memory module without a helper (unit tests and preview-only use).
    pub fn new() -> Self {
        Self {
            helper: None,
            data_dir: None,
            rollback_window: Duration::from_millis(DEFAULT_ROLLBACK_MS),
            protected_ports: DEFAULT_PROTECTED_PORTS.to_vec(),
            state: Arc::new(Mutex::new(FirewallState::default())),
            ops: Arc::new(tokio::sync::Mutex::new(())),
            rollback_retry: Arc::new(Mutex::new(RollbackRetry::default())),
            #[cfg(test)]
            persist_calls: Arc::new(AtomicU64::new(0)),
            #[cfg(test)]
            fail_persist_on_call: Arc::new(AtomicU64::new(0)),
        }
    }

    pub fn with_helper(mut self, helper: HelperClient) -> Self {
        self.helper = Some(helper);
        self
    }

    /// Load persistent state from `<data_dir>/firewall.json`.
    pub fn with_data_dir(mut self, data_dir: impl Into<PathBuf>) -> Self {
        let dir = data_dir.into();
        let loaded = load_state(&state_path(&dir));
        self.state = Arc::new(Mutex::new(loaded));
        self.data_dir = Some(dir);
        self
    }

    pub fn with_rollback_window(mut self, window: Duration) -> Self {
        self.rollback_window = window;
        self
    }

    pub fn with_protected_ports(mut self, ports: Vec<u16>) -> Self {
        let mut all: Vec<u16> = DEFAULT_PROTECTED_PORTS.to_vec();
        all.extend(ports);
        all.sort_unstable();
        all.dedup();
        self.protected_ports = all;
        self
    }

    pub fn protected_ports(&self) -> &[u16] {
        &self.protected_ports
    }

    fn render(&self, rules: &[FirewallRule]) -> Result<RenderedRuleset, String> {
        render_ruleset(rules, &self.protected_ports)
    }

    fn persist(&self, state: &FirewallState) -> Result<(), RpcError> {
        #[cfg(test)]
        {
            let call = self.persist_calls.fetch_add(1, Ordering::SeqCst) + 1;
            let fail_on = self.fail_persist_on_call.load(Ordering::SeqCst);
            if fail_on != 0 && call == fail_on {
                return Err(RpcError::new(
                    ERR_INTERNAL,
                    "simulated persist failure".to_string(),
                ));
            }
        }
        if let Some(dir) = &self.data_dir {
            write_state_file(&state_path(dir), state).map_err(|e| RpcError::new(ERR_INTERNAL, e))
        } else {
            Ok(())
        }
    }

    #[cfg(test)]
    fn fail_persist_on_call(&self, call: u64) {
        self.fail_persist_on_call.store(call, Ordering::SeqCst);
    }

    fn remove_state_file_if_missing_before(&self, had_state_file: bool) {
        if !had_state_file && let Some(dir) = &self.data_dir {
            let _ = std::fs::remove_file(state_path(dir));
        }
    }

    fn mark_rollback_failure(&self, tx_id: &str, signature: &str, now: u64) -> bool {
        let mut retry = self.rollback_retry.lock();
        let changed = retry.tx_id != tx_id || retry.last_error.as_deref() != Some(signature);
        let failures = if retry.tx_id == tx_id {
            retry.failures.saturating_add(1)
        } else {
            1
        };
        retry.tx_id = tx_id.to_string();
        retry.failures = failures;
        retry.last_error = Some(signature.to_string());
        retry.next_attempt_at_ms = now.saturating_add(rollback_retry_delay_ms(failures));
        changed
    }

    async fn helper_apply(&self, ruleset: &str) -> Result<(), HelperError> {
        match &self.helper {
            Some(helper) => helper
                .call(HelperRequest::NftApply {
                    ruleset: ruleset.to_string(),
                })
                .await
                .map(|_| ()),
            None => Err(HelperError::Unavailable(
                "клиент helper не настроен".to_string(),
            )),
        }
    }

    fn helper_error(e: HelperError) -> RpcError {
        RpcError::new(ERR_INTERNAL, format!("firewall: {e}"))
    }

    pub fn snapshot(&self) -> FirewallStatusResponse {
        let state = self.state.lock();
        FirewallStatusResponse {
            enabled: state.enabled,
            rules: state.rules.clone(),
            revision: state.revision,
            pending: state.pending.as_ref().map(|p| PendingInfo {
                tx_id: p.tx_id.clone(),
                expires_at_ms: p.expires_at_ms,
            }),
            last_error: state.last_error.clone(),
        }
    }

    fn default_ruleset(&self) -> String {
        render_ruleset(&[], &self.protected_ports)
            .map(|r| r.ruleset)
            .unwrap_or_default()
    }

    // -- RPC handlers -------------------------------------------------------

    pub async fn rpc_status(&self, params: Value) -> Result<Value, RpcError> {
        let _ = params;
        Ok(json!(self.snapshot()))
    }

    pub async fn rpc_preview(&self, params: Value) -> Result<Value, RpcError> {
        let req: FirewallPreviewRequest =
            serde_json::from_value(if params.is_null() { json!({}) } else { params })
                .map_err(|e| RpcError::invalid_params(e.to_string()))?;
        let rendered = self.render(&req.rules).map_err(RpcError::invalid_params)?;
        Ok(json!(FirewallPreviewResponse {
            ruleset: rendered.ruleset,
            warnings: rendered.warnings,
            protected_ok: rendered.protected_ok,
        }))
    }

    pub async fn rpc_apply(&self, ctx: CallContext, params: Value) -> Result<Value, RpcError> {
        if !ctx.is_elevated() {
            return Err(RpcError::step_up_required());
        }
        let req: FirewallApplyRequest =
            serde_json::from_value(if params.is_null() { json!({}) } else { params })
                .map_err(|e| RpcError::invalid_params(e.to_string()))?;
        let rendered = self.render(&req.rules).map_err(RpcError::invalid_params)?;

        let _op = self.ops.lock().await;
        let (previous_state, previous_ruleset, had_state_file) = {
            let state = self.state.lock();
            if let Some(p) = &state.pending {
                return Err(RpcError::new(
                    ERR_CONFLICT,
                    format!(
                        "уже есть неподтверждённая транзакция {} до {}",
                        p.tx_id, p.expires_at_ms
                    ),
                ));
            }
            let previous_state = state.clone();
            let previous_ruleset = state
                .last_good
                .clone()
                .unwrap_or_else(|| self.default_ruleset());
            let had_state_file = self
                .data_dir
                .as_ref()
                .map(|dir| state_path(dir).exists())
                .unwrap_or(false);
            (previous_state, previous_ruleset, had_state_file)
        };

        let tx_id = Uuid::new_v4().to_string();
        let expires_at_ms =
            now_ms().saturating_add(self.rollback_window.as_millis().min(u64::MAX as u128) as u64);

        let next = FirewallState {
            enabled: true,
            rules: req.rules.clone(),
            revision: previous_state.revision.saturating_add(1),
            last_good: previous_state.last_good.clone(),
            pending: Some(PendingTx {
                tx_id: tx_id.clone(),
                expires_at_ms,
                previous_ruleset: previous_ruleset.clone(),
                rules: req.rules.clone(),
                ruleset: rendered.ruleset.clone(),
                previous_rules: previous_state.rules.clone(),
                previous_enabled: previous_state.enabled,
                previous_revision: previous_state.revision,
                applied: false,
            }),
            last_error: None,
        };

        // Persist the durable pending record BEFORE touching the live table.
        // If the process crashes after this write but before/while applying,
        // startup sees applied=false and rolls back the previous ruleset.
        if let Err(e) = self.persist(&next) {
            let mut state = self.state.lock();
            state.last_error = Some(format!(
                "не удалось сохранить состояние firewall: {}",
                e.message
            ));
            return Err(e);
        }
        *self.state.lock() = next.clone();

        if let Err(e) = self.helper_apply(&rendered.ruleset).await {
            let helper_err = Self::helper_error(e);
            // The new ruleset was not applied; try to clear the durable pending
            // record so the previous state stays live and confirmable state is clean.
            let restore = previous_state.clone();
            if self.persist(&restore).is_ok() {
                self.remove_state_file_if_missing_before(had_state_file);
                *self.state.lock() = restore;
            } else {
                // Disk still holds the durable pending applied=false record;
                // keep it in memory so the watchdog can retry reconciliation.
                let mut state = self.state.lock();
                state.last_error = Some(format!(
                    "не удалось очистить pending firewall: {}",
                    helper_err.message
                ));
            }
            return Err(helper_err);
        }

        let mut applied_state = next;
        if let Some(p) = applied_state.pending.as_mut() {
            p.applied = true;
        }
        if let Err(e) = self.persist(&applied_state) {
            // Live table has the new ruleset, but the durable pending record
            // still says applied=false with its deadline. Attempt rollback now;
            // never leave live unconfirmed rules without a durable deadline.
            match self.helper_apply(&previous_ruleset).await {
                Ok(()) => {
                    let restore = previous_state.clone();
                    if self.persist(&restore).is_ok() {
                        self.remove_state_file_if_missing_before(had_state_file);
                        *self.state.lock() = restore;
                    } else {
                        let mut state = applied_state;
                        if let Some(p) = state.pending.as_mut() {
                            p.applied = false;
                        }
                        state.last_error = Some(format!(
                            "откат применён, но состояние не сохранено: {}",
                            e.message
                        ));
                        *self.state.lock() = state;
                    }
                    return Err(e);
                }
                Err(rb_err) => {
                    let msg = format!(
                        "не удалось сохранить состояние firewall ({}); откат также не удался: {rb_err}",
                        e.message
                    );
                    let mut state = applied_state;
                    if let Some(p) = state.pending.as_mut() {
                        p.applied = false;
                    }
                    state.last_error = Some(msg.clone());
                    let _ = self.persist(&state);
                    *self.state.lock() = state;
                    return Err(RpcError::new(ERR_INTERNAL, msg));
                }
            }
        }
        *self.state.lock() = applied_state;
        *self.rollback_retry.lock() = RollbackRetry::default();
        Ok(json!(FirewallApplyResponse {
            tx_id,
            expires_at_ms,
        }))
    }

    pub async fn rpc_confirm(&self, ctx: CallContext, params: Value) -> Result<Value, RpcError> {
        if !ctx.is_elevated() {
            return Err(RpcError::step_up_required());
        }
        let req: FirewallConfirmRequest =
            serde_json::from_value(if params.is_null() { json!({}) } else { params })
                .map_err(|e| RpcError::invalid_params(e.to_string()))?;
        if req.tx_id.is_empty() {
            return Err(RpcError::invalid_params("tx_id обязателен"));
        }
        let _op = self.ops.lock().await;
        let pending = {
            let state = self.state.lock();
            match &state.pending {
                Some(p) if p.tx_id == req.tx_id => {
                    if !p.applied {
                        return Err(RpcError::new(
                            ERR_CONFLICT,
                            "транзакция ещё не применена к живому правилу",
                        ));
                    }
                    p.clone()
                }
                Some(_) => {
                    return Err(RpcError::new(
                        ERR_CONFLICT,
                        "tx_id не совпадает с активной транзакцией",
                    ));
                }
                None => {
                    return Err(RpcError::new(ERR_CONFLICT, "нет активной транзакции"));
                }
            }
        };

        if pending.expires_at_ms <= now_ms() {
            // Deadline already passed before the watchdog ran: roll back now.
            match self.helper_apply(&pending.previous_ruleset).await {
                Ok(()) => {
                    let next = {
                        let state = self.state.lock();
                        FirewallState {
                            enabled: pending.previous_enabled,
                            rules: pending.previous_rules.clone(),
                            revision: pending.previous_revision,
                            last_good: state.last_good.clone(),
                            pending: None,
                            last_error: None,
                        }
                    };
                    if let Err(e) = self.persist(&next) {
                        let mut state = self.state.lock();
                        state.last_error = Some(format!(
                            "откат применён, но состояние не сохранено: {}",
                            e.message
                        ));
                        return Err(RpcError::new(
                            ERR_INTERNAL,
                            format!("откат применён, но состояние не сохранено: {}", e.message),
                        ));
                    }
                    *self.rollback_retry.lock() = RollbackRetry::default();
                    *self.state.lock() = next;
                    return Err(RpcError::new(
                        ERR_INVALID_STATE,
                        "подтверждение истекло, выполнен откат",
                    ));
                }
                Err(e) => {
                    let error = format!("firewall: {e}");
                    let msg = format!("не удалось откатить firewall: {error}");
                    let mut state = self.state.lock();
                    if state.last_error.as_deref() != Some(msg.as_str()) {
                        state.last_error = Some(msg.clone());
                        let snapshot = state.clone();
                        drop(state);
                        let _ = self.persist(&snapshot);
                    }
                    return Err(RpcError::new(ERR_INTERNAL, msg));
                }
            }
        }

        let committed_ruleset = if pending.ruleset.is_empty() {
            self.render(&pending.rules)
                .map_err(RpcError::invalid_params)?
                .ruleset
        } else {
            pending.ruleset.clone()
        };
        let next = {
            let state = self.state.lock();
            FirewallState {
                enabled: true,
                rules: pending.rules.clone(),
                revision: state.revision,
                last_good: Some(committed_ruleset),
                pending: None,
                last_error: None,
            }
        };
        self.persist(&next)?;
        *self.rollback_retry.lock() = RollbackRetry::default();
        *self.state.lock() = next;
        Ok(json!(FirewallConfirmResponse {
            ok: true,
            revision: pending.previous_revision.saturating_add(1),
        }))
    }

    pub async fn rpc_cancel(&self, params: Value) -> Result<Value, RpcError> {
        let req: FirewallCancelRequest =
            serde_json::from_value(if params.is_null() { json!({}) } else { params })
                .map_err(|e| RpcError::invalid_params(e.to_string()))?;
        if req.tx_id.is_empty() {
            return Err(RpcError::invalid_params("tx_id обязателен"));
        }
        let _op = self.ops.lock().await;
        let pending = {
            let state = self.state.lock();
            match &state.pending {
                Some(p) if p.tx_id == req.tx_id => p.clone(),
                Some(_) => {
                    return Err(RpcError::new(
                        ERR_CONFLICT,
                        "tx_id не совпадает с активной транзакцией",
                    ));
                }
                None => {
                    return Err(RpcError::new(ERR_CONFLICT, "нет активной транзакции"));
                }
            }
        };
        if let Err(e) = self.helper_apply(&pending.previous_ruleset).await {
            let error = format!("firewall: {e}");
            let msg = format!("не удалось откатить firewall: {error}");
            let mut state = self.state.lock();
            if state.last_error.as_deref() != Some(msg.as_str()) {
                state.last_error = Some(msg.clone());
                let snapshot = state.clone();
                drop(state);
                let _ = self.persist(&snapshot);
            }
            return Err(RpcError::new(ERR_INTERNAL, msg));
        }
        let next = {
            let state = self.state.lock();
            FirewallState {
                enabled: pending.previous_enabled,
                rules: pending.previous_rules.clone(),
                revision: pending.previous_revision,
                last_good: state.last_good.clone(),
                pending: None,
                last_error: None,
            }
        };
        if let Err(e) = self.persist(&next) {
            let mut state = self.state.lock();
            state.last_error = Some(format!(
                "откат применён, но состояние не сохранено: {}",
                e.message
            ));
            return Err(e);
        }
        *self.rollback_retry.lock() = RollbackRetry::default();
        *self.state.lock() = next;
        Ok(json!(FirewallCancelResponse {
            ok: true,
            revision: pending.previous_revision,
        }))
    }

    /// Roll back an expired (or not-yet-applied) pending transaction.
    /// Safe to call repeatedly; failed rollbacks are retried with backoff.
    async fn rollback_expired(&self) -> RollbackOutcome {
        let _op = self.ops.lock().await;
        let now = now_ms();
        let pending = {
            let state = self.state.lock();
            match &state.pending {
                Some(p) if !p.applied || p.expires_at_ms <= now => Some(p.clone()),
                _ => None,
            }
        };
        let Some(pending) = pending else {
            return RollbackOutcome::NotDue;
        };
        {
            let retry = self.rollback_retry.lock();
            if retry.tx_id == pending.tx_id && retry.failures > 0 && now < retry.next_attempt_at_ms
            {
                return RollbackOutcome::NotDue;
            }
        }
        match self.helper_apply(&pending.previous_ruleset).await {
            Ok(()) => {
                let next = {
                    let state = self.state.lock();
                    if state.pending.as_ref().map(|p| p.tx_id.as_str())
                        != Some(pending.tx_id.as_str())
                    {
                        return RollbackOutcome::NotDue;
                    }
                    FirewallState {
                        enabled: pending.previous_enabled,
                        rules: pending.previous_rules.clone(),
                        revision: pending.previous_revision,
                        last_good: state.last_good.clone(),
                        pending: None,
                        last_error: None,
                    }
                };
                if let Err(e) = self.persist(&next) {
                    let signature =
                        format!("откат применён, но состояние не сохранено: {}", e.message);
                    let changed = self.mark_rollback_failure(&pending.tx_id, &signature, now_ms());
                    if changed {
                        let mut state = self.state.lock();
                        state.last_error = Some(signature);
                    }
                    return RollbackOutcome::Failed {
                        tx_id: pending.tx_id,
                        error: e.message,
                        changed,
                    };
                }
                *self.rollback_retry.lock() = RollbackRetry::default();
                *self.state.lock() = next;
                RollbackOutcome::RolledBack {
                    tx_id: pending.tx_id,
                }
            }
            Err(e) => {
                let error = format!("firewall: {e}");
                let signature = format!("не удалось откатить firewall: {error}");
                let changed = self.mark_rollback_failure(&pending.tx_id, &signature, now_ms());
                if changed {
                    let snapshot = {
                        let mut state = self.state.lock();
                        if state.pending.as_ref().map(|p| p.tx_id.as_str())
                            == Some(pending.tx_id.as_str())
                            && state.last_error.as_deref() != Some(signature.as_str())
                        {
                            state.last_error = Some(signature);
                            Some(state.clone())
                        } else {
                            None
                        }
                    };
                    if let Some(snapshot) = snapshot {
                        let _ = self.persist(&snapshot);
                    }
                }
                RollbackOutcome::Failed {
                    tx_id: pending.tx_id,
                    error,
                    changed,
                }
            }
        }
    }

    fn record_rollback(ctx: &ModuleCtx, outcome: &RollbackOutcome) {
        let (tx_id, result, error) = match outcome {
            RollbackOutcome::NotDue => return,
            RollbackOutcome::RolledBack { tx_id } => (tx_id.clone(), "ok", None),
            RollbackOutcome::Failed {
                tx_id,
                error,
                changed,
            } => {
                if !changed {
                    return;
                }
                (tx_id.clone(), "error", Some(error.clone()))
            }
        };
        ctx.events.publish(
            "firewall",
            "firewall.rollback",
            json!({"tx_id": tx_id, "ok": error.is_none(), "error": error}),
        );
        ctx.audit.record(AuditEvent {
            ts_ms: now_ms(),
            actor: "system".into(),
            device_id: None,
            method: "firewall.rollback".into(),
            params_summary: Some(format!("tx_id={tx_id}")),
            result: result.into(),
            error,
            duration_ms: 0,
            remote_addr: None,
        });
    }
}

#[async_trait]
impl Module for FirewallModule {
    fn manifest(&self) -> ModuleManifest {
        ModuleManifest {
            id: "firewall".into(),
            version: trihelm_protocol::VERSION.into(),
            protocol_min: trihelm_protocol::PROTOCOL_VERSION,
            permissions: vec![
                PermissionSpec {
                    id: "firewall.read".into(),
                    description: "Просмотр правил firewall и предпросмотр правил".into(),
                },
                PermissionSpec {
                    id: "firewall.control".into(),
                    description:
                        "Применение правил firewall через trihelm-helper с подтверждением и откатом"
                            .into(),
                },
            ],
            ui: Some(UiContribution {
                screen: "network".into(),
                title: "Сеть".into(),
                icon: "network".into(),
                order: 50,
            }),
        }
    }

    fn register(&self, reg: &mut ModuleRegistry) -> anyhow::Result<()> {
        let module = self.clone();
        reg.register(MethodSpec {
            name: "firewall.status",
            permission: "firewall.read",
            mutating: false,
            confirm: ConfirmKind::None,
            audit: false,
            handler: Handler::new(move |_ctx, params| {
                let m = module.clone();
                async move { m.rpc_status(params).await }
            }),
        });
        let module = self.clone();
        reg.register(MethodSpec {
            name: "firewall.preview",
            permission: "firewall.read",
            mutating: false,
            confirm: ConfirmKind::None,
            audit: false,
            handler: Handler::new(move |_ctx, params| {
                let m = module.clone();
                async move { m.rpc_preview(params).await }
            }),
        });
        let module = self.clone();
        reg.register(MethodSpec {
            name: "firewall.apply",
            permission: "firewall.control",
            mutating: true,
            confirm: ConfirmKind::StepUp,
            audit: true,
            handler: Handler::new(move |ctx, params| {
                let m = module.clone();
                async move { m.rpc_apply(ctx, params).await }
            }),
        });
        let module = self.clone();
        reg.register(MethodSpec {
            name: "firewall.confirm",
            permission: "firewall.control",
            mutating: true,
            confirm: ConfirmKind::StepUp,
            audit: true,
            handler: Handler::new(move |ctx, params| {
                let m = module.clone();
                async move { m.rpc_confirm(ctx, params).await }
            }),
        });
        let module = self.clone();
        reg.register(MethodSpec {
            name: "firewall.cancel",
            permission: "firewall.control",
            mutating: true,
            confirm: ConfirmKind::None,
            audit: true,
            handler: Handler::new(move |_ctx, params| {
                let m = module.clone();
                async move { m.rpc_cancel(params).await }
            }),
        });
        Ok(())
    }

    async fn start(&self, ctx: ModuleCtx) -> anyhow::Result<()> {
        // Best-effort recovery: roll back a pending transaction whose deadline
        // elapsed while the agent was down.
        let outcome = self.rollback_expired().await;
        Self::record_rollback(&ctx, &outcome);

        let module = self.clone();
        let ctx_task = ctx.clone();
        tokio::spawn(async move {
            let mut shutdown: watch::Receiver<bool> = ctx_task.shutdown.clone();
            loop {
                tokio::select! {
                    _ = shutdown.changed() => {
                        if *shutdown.borrow() {
                            break;
                        }
                    }
                    _ = tokio::time::sleep(Duration::from_millis(WATCHDOG_TICK_MS)) => {
                        let outcome = module.rollback_expired().await;
                        Self::record_rollback(&ctx_task, &outcome);
                    }
                }
            }
        });
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use std::sync::atomic::AtomicUsize;
    use std::time::Duration as StdDuration;
    use trihelm_core::{AuditEvent, AuditSink, ModuleRegistry, owner_ctx};

    fn rule(
        id: &str,
        action: FirewallAction,
        proto: &str,
        port: u16,
        sources: &[&str],
    ) -> FirewallRule {
        FirewallRule {
            id: id.into(),
            action,
            proto: proto.into(),
            port,
            sources: sources.iter().map(|s| s.to_string()).collect(),
        }
    }

    #[test]
    fn renders_block_and_restrict_golden_ruleset() {
        let rules = vec![
            rule(
                "web",
                FirewallAction::Restrict,
                "tcp",
                8006,
                &["192.0.2.0/24"],
            ),
            rule("dns", FirewallAction::Block, "udp", 53, &[]),
            rule(
                "admin",
                FirewallAction::Restrict,
                "tcp",
                9000,
                &["10.0.0.5", "2001:db8::/32", "198.51.100.0/24"],
            ),
        ];
        let rendered = render_ruleset(&rules, DEFAULT_PROTECTED_PORTS).unwrap();
        assert!(rendered.protected_ok);
        assert!(!rendered.ruleset.contains("policy drop"));
        assert!(!rendered.ruleset.contains("flush ruleset"));
        assert!(rendered.ruleset.contains("comment \"managed-by:trihelm\""));
        assert!(rendered.ruleset.starts_with("# managed-by:trihelm\n"));
        assert!(rendered.ruleset.contains("destroy table inet trihelm\n"));
        assert!(
            rendered
                .ruleset
                .contains("type filter hook prerouting priority -250; policy accept;")
        );
        assert!(
            rendered
                .ruleset
                .contains("type filter hook input priority 0; policy accept;")
        );
        assert!(
            rendered.ruleset.contains(
                "tcp dport { 22, 8787, 8788, 9443 } accept comment \"trihelm:protected\""
            )
        );
        assert!(rendered.ruleset.contains("iifname \"lo\" accept"));
        assert!(
            rendered
                .ruleset
                .contains("ct state established,related accept")
        );
        let pre_guard = rendered
            .ruleset
            .split("  chain pre_guard {\n")
            .nth(1)
            .unwrap()
            .split("  }\n")
            .next()
            .unwrap();
        let lo = pre_guard.find("iifname \"lo\" accept").unwrap();
        let established = pre_guard
            .find("ct state established,related accept")
            .unwrap();
        let first_drop = pre_guard.find("counter drop").unwrap();
        assert!(lo < established, "loopback must be before established");
        assert!(
            established < first_drop,
            "loopback/established accepts must precede drop rules in pre_guard"
        );

        let expected = r#"# managed-by:trihelm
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
"#;
        assert_eq!(rendered.ruleset, expected);
    }

    #[test]
    fn renderer_output_passes_helper_ruleset_validator() {
        let cases: Vec<Vec<FirewallRule>> = vec![
            vec![],
            vec![block_rule()],
            vec![
                rule(
                    "web",
                    FirewallAction::Restrict,
                    "tcp",
                    8006,
                    &["192.0.2.0/24"],
                ),
                rule("dns", FirewallAction::Block, "udp", 53, &[]),
                rule(
                    "admin",
                    FirewallAction::Restrict,
                    "tcp",
                    9000,
                    &["10.0.0.5", "2001:db8::/32", "198.51.100.0/24"],
                ),
                rule(
                    "v6only",
                    FirewallAction::Restrict,
                    "udp",
                    51820,
                    &["2001:db8::/128"],
                ),
            ],
        ];
        for (i, rules) in cases.iter().enumerate() {
            let rendered = render_ruleset(rules, DEFAULT_PROTECTED_PORTS).unwrap();
            trihelm_helper::server::validate_nft_ruleset(&rendered.ruleset).unwrap_or_else(|e| {
                panic!("case {i} rejected by helper: {e}\n{}", rendered.ruleset)
            });
        }
    }

    #[test]
    fn restrict_with_only_ipv6_drops_ipv4_and_empty_render_is_accept_only() {
        let rules = vec![rule(
            "v6only",
            FirewallAction::Restrict,
            "udp",
            51820,
            &["2001:db8::1"],
        )];
        let rendered = render_ruleset(&rules, DEFAULT_PROTECTED_PORTS).unwrap();
        assert!(rendered.ruleset.contains(
            "meta nfproto ipv4 udp dport 51820 counter drop comment \"trihelm:restrict:v6only:ipv4\""
        ));
        assert!(rendered.ruleset.contains(
            "ip6 saddr != { 2001:db8::1 } udp dport 51820 counter drop comment \"trihelm:restrict:v6only:ipv6\""
        ));

        let empty = render_ruleset(&[], DEFAULT_PROTECTED_PORTS).unwrap();
        assert_eq!(empty.warnings.len(), 1);
        assert!(empty.warnings[0].contains("accept-only"));
        assert!(empty.protected_ok);
        assert!(!empty.ruleset.contains("counter drop"));
    }

    #[test]
    fn renderer_is_order_independent_and_dedups_sources() {
        let a = vec![
            rule("b", FirewallAction::Block, "tcp", 9001, &[]),
            rule(
                "a",
                FirewallAction::Restrict,
                "tcp",
                8080,
                &["10.0.0.1", "10.0.0.1"],
            ),
        ];
        let b = vec![a[1].clone(), a[0].clone()];
        let ra = render_ruleset(&a, DEFAULT_PROTECTED_PORTS).unwrap();
        let rb = render_ruleset(&b, DEFAULT_PROTECTED_PORTS).unwrap();
        assert_eq!(ra.ruleset, rb.ruleset);
        assert!(
            ra.ruleset
                .contains("ip saddr != { 10.0.0.1 } tcp dport 8080")
        );
        assert!(!ra.ruleset.contains("10.0.0.1, 10.0.0.1"));
    }

    #[test]
    fn rejects_protected_ports_and_duplicates() {
        for port in [22u16, 9443, 8787, 8788] {
            for action in [FirewallAction::Block, FirewallAction::Restrict] {
                let r = rule(
                    "x",
                    action,
                    "tcp",
                    port,
                    if action == FirewallAction::Block {
                        &[]
                    } else {
                        &["10.0.0.1"]
                    },
                );
                let err = render_ruleset(&[r], DEFAULT_PROTECTED_PORTS).unwrap_err();
                assert!(err.contains("защищён"), "{err}");
            }
        }
        let dup = vec![
            rule("a", FirewallAction::Block, "tcp", 8080, &[]),
            rule("b", FirewallAction::Block, "tcp", 8080, &[]),
        ];
        assert!(
            render_ruleset(&dup, DEFAULT_PROTECTED_PORTS)
                .unwrap_err()
                .contains("повторяющееся правило")
        );
        let dup_id = vec![
            rule("a", FirewallAction::Block, "tcp", 8080, &[]),
            rule("a", FirewallAction::Block, "udp", 8080, &[]),
        ];
        assert!(
            render_ruleset(&dup_id, DEFAULT_PROTECTED_PORTS)
                .unwrap_err()
                .contains("повторяющийся id")
        );
    }

    #[test]
    fn validates_rule_fields_and_sources() {
        for (proto, port, id) in [
            ("icmp", 8080, "x"),
            ("TCP", 8080, "x"),
            ("tcp", 0, "x"),
            ("tcp", 8080, ""),
            ("tcp", 8080, "bad id"),
            ("tcp", 8080, "bad\"comment"),
            ("tcp", 8080, "bad;sql"),
        ] {
            let r = rule(id, FirewallAction::Block, proto, port, &[]);
            assert!(render_ruleset(&[r], DEFAULT_PROTECTED_PORTS).is_err());
        }
        let block_with_src = rule("x", FirewallAction::Block, "tcp", 8080, &["10.0.0.1"]);
        assert!(render_ruleset(&[block_with_src], DEFAULT_PROTECTED_PORTS).is_err());
        let restrict_empty = rule("x", FirewallAction::Restrict, "tcp", 8080, &[]);
        assert!(render_ruleset(&[restrict_empty], DEFAULT_PROTECTED_PORTS).is_err());
        for bad in [
            "10.0.0.0/33",
            "2001:db8::/129",
            "10.0.0.0/",
            "10.0.0.0/-1",
            "10.0.0.0/8/8",
            "not-an-ip",
            "10.0.0.1; drop",
            "10.0.0.1 10.0.0.2",
            "",
        ] {
            let r = rule("x", FirewallAction::Restrict, "tcp", 8080, &[bad]);
            assert!(
                render_ruleset(&[r], DEFAULT_PROTECTED_PORTS).is_err(),
                "expected invalid source: {bad:?}"
            );
        }
        let ok = rule(
            "x",
            FirewallAction::Restrict,
            "udp",
            8080,
            &["0.0.0.0/0", "2001:db8::/128"],
        );
        let rendered = render_ruleset(&[ok], DEFAULT_PROTECTED_PORTS).unwrap();
        assert_eq!(rendered.warnings.len(), 1);
        assert!(rendered.warnings[0].contains("все адреса"));
    }

    #[test]
    fn warns_on_empty_and_privileged_ports() {
        let r = rule("http", FirewallAction::Block, "tcp", 80, &[]);
        let rendered = render_ruleset(&[r], DEFAULT_PROTECTED_PORTS).unwrap();
        assert!(
            rendered
                .warnings
                .iter()
                .any(|w| w.contains("привилегированный"))
        );
        let r = rule("all", FirewallAction::Restrict, "tcp", 8080, &["0.0.0.0/0"]);
        let rendered = render_ruleset(&[r], DEFAULT_PROTECTED_PORTS).unwrap();
        assert!(rendered.warnings.iter().any(|w| w.contains("все адреса")));
    }

    fn write_executable(dir: &Path, name: &str, body: &str) -> PathBuf {
        let path = dir.join(name);
        std::fs::write(&path, body).unwrap();
        let mut perms = std::fs::metadata(&path).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&path, perms).unwrap();
        path
    }

    const NFT_SCRIPT: &str = r#"#!/bin/sh
set -eu
dir="$(dirname "$0")"
if [ "$1" = "-c" ]; then
  printf '.' >> "$dir/check-attempts"
  if [ -f "$dir/fail" ]; then
    printf 'simulated nft failure\n' >&2
    exit 1
  fi
  cat >/dev/null
  exit 0
fi
if [ -f "$dir/counter" ]; then
  n=$(( $(cat "$dir/counter") + 1 ))
else
  n=0
fi
printf '.' >> "$dir/attempts"
if [ -f "$dir/fail" ]; then
  printf 'simulated nft failure\n' >&2
  exit 1
fi
if [ -f "$dir/fail-from" ]; then
  threshold=$(cat "$dir/fail-from")
  if [ "$n" -ge "$threshold" ]; then
    printf 'simulated nft failure\n' >&2
    exit 1
  fi
fi
printf '%s' "$n" > "$dir/counter"
cat > "$dir/apply-$n.stdin"
"#;

    async fn wait_for_socket(path: &Path) {
        for _ in 0..200 {
            if tokio::net::UnixStream::connect(path).await.is_ok() {
                return;
            }
            tokio::time::sleep(StdDuration::from_millis(10)).await;
        }
        panic!("socket did not become ready: {}", path.display());
    }

    struct FakeHelper {
        dir: tempfile::TempDir,
        socket: PathBuf,
        task: tokio::task::JoinHandle<std::io::Result<()>>,
    }

    impl Drop for FakeHelper {
        fn drop(&mut self) {
            self.task.abort();
        }
    }

    impl FakeHelper {
        async fn start() -> Self {
            let dir = tempfile::TempDir::new().unwrap();
            let root = dir.path().to_path_buf();
            let socket = root.join("helper.sock");
            let config = trihelm_helper::HelperServerConfig {
                socket_path: socket.clone(),
                allow_uid: nix::unistd::Uid::effective().as_raw(),
                systemctl_path: write_executable(&root, "systemctl", "#!/bin/sh\nexit 0\n"),
                nft_path: write_executable(&root, "nft", NFT_SCRIPT),
                apt_get_path: root.join("apt-get"),
                useradd_path: root.join("useradd"),
                usermod_path: root.join("usermod"),
                userdel_path: root.join("userdel"),
                groupadd_path: root.join("groupadd"),
                groupdel_path: root.join("groupdel"),
                mdadm_path: root.join("mdadm"),
                cryptsetup_path: root.join("cryptsetup"),
                block_device_root: None,
                mounts_path: root.join("mounts"),
                mdstat_path: root.join("mdstat"),
                etc_dir: root.join("etc"),
                socket_group: None,
                install_root: root.join("opt"),
                helper_bin: root.join("helper-bin"),
                systemd_run_path: root.join("systemd-run"),
                update_public_key: trihelm_protocol::update::UPDATE_PUBLIC_KEY.to_string(),
                update_watcher_delay_ms: 10,
            };
            let task = tokio::spawn(trihelm_helper::serve(config));
            wait_for_socket(&socket).await;
            Self { dir, socket, task }
        }

        fn apply_log(&self, n: usize) -> String {
            std::fs::read_to_string(self.dir.path().join(format!("apply-{n}.stdin")))
                .unwrap_or_else(|e| panic!("missing apply-{n}.stdin: {e}"))
        }

        fn apply_count(&self) -> usize {
            match std::fs::read_to_string(self.dir.path().join("counter")) {
                Ok(s) => s.trim().parse::<usize>().unwrap() + 1,
                Err(_) => 0,
            }
        }

        fn set_fail(&self, fail: bool) {
            let path = self.dir.path().join("fail");
            if fail {
                std::fs::write(path, "1").unwrap();
            } else {
                let _ = std::fs::remove_file(path);
            }
        }

        fn set_fail_from(&self, threshold: Option<usize>) {
            let path = self.dir.path().join("fail-from");
            match threshold {
                Some(n) => std::fs::write(path, n.to_string()).unwrap(),
                None => {
                    let _ = std::fs::remove_file(path);
                }
            }
        }

        fn attempts(&self) -> usize {
            std::fs::read_to_string(self.dir.path().join("attempts"))
                .map(|s| s.len())
                .unwrap_or(0)
        }

        fn check_attempts(&self) -> usize {
            std::fs::read_to_string(self.dir.path().join("check-attempts"))
                .map(|s| s.len())
                .unwrap_or(0)
        }
    }

    struct CountingAudit {
        count: AtomicUsize,
    }

    impl CountingAudit {
        fn new() -> Self {
            Self {
                count: AtomicUsize::new(0),
            }
        }

        fn count(&self) -> usize {
            self.count.load(std::sync::atomic::Ordering::SeqCst)
        }
    }

    impl AuditSink for CountingAudit {
        fn record(&self, _event: AuditEvent) {
            self.count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
    }

    fn state_file(dir: &Path) -> PathBuf {
        dir.join(STATE_FILE)
    }

    fn read_state(dir: &Path) -> FirewallState {
        serde_json::from_slice(&std::fs::read(state_file(dir)).unwrap()).unwrap()
    }

    fn block_rule() -> FirewallRule {
        rule("web", FirewallAction::Block, "tcp", 8080, &[])
    }

    #[tokio::test]
    async fn apply_confirm_cancel_state_machine_with_fake_helper() {
        let helper = FakeHelper::start().await;
        let data = tempfile::TempDir::new().unwrap();
        let module = FirewallModule::new()
            .with_helper(HelperClient::new(&helper.socket))
            .with_data_dir(data.path());
        let ctx = owner_ctx(true);

        // Preview validates and rejects protected ports.
        let preview = module
            .rpc_preview(json!({"rules": [block_rule()]}))
            .await
            .unwrap();
        let preview: FirewallPreviewResponse = serde_json::from_value(preview).unwrap();
        assert!(preview.protected_ok);
        assert!(preview.ruleset.contains("tcp dport 8080 counter drop"));
        let bad = module
            .rpc_preview(json!({"rules": [rule("ssh", FirewallAction::Block, "tcp", 22, &[])]}))
            .await
            .unwrap_err();
        assert_eq!(bad.code, trihelm_protocol::ERR_INVALID_PARAMS);

        // Step-up is required for apply/confirm.
        let denied = module
            .rpc_apply(owner_ctx(false), json!({"rules": [block_rule()]}))
            .await
            .unwrap_err();
        assert_eq!(denied.code, trihelm_protocol::ERR_STEP_UP_REQUIRED);
        assert_eq!(helper.apply_count(), 0);
        assert!(!state_file(data.path()).exists());

        // Apply -> pending persisted, ruleset sent to helper.
        let applied: FirewallApplyResponse = serde_json::from_value(
            module
                .rpc_apply(ctx.clone(), json!({"rules": [block_rule()]}))
                .await
                .unwrap(),
        )
        .unwrap();
        assert!(!applied.tx_id.is_empty());
        assert!(applied.expires_at_ms > now_ms());
        assert_eq!(helper.apply_count(), 1);
        assert_eq!(helper.apply_log(0), preview.ruleset);
        let status = module.snapshot();
        assert!(status.enabled);
        assert_eq!(status.revision, 1);
        assert_eq!(status.rules, vec![block_rule()]);
        assert_eq!(status.pending.as_ref().unwrap().tx_id, applied.tx_id);
        let meta = std::fs::metadata(state_file(data.path())).unwrap();
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        let disk = read_state(data.path());
        assert_eq!(disk.pending.as_ref().unwrap().tx_id, applied.tx_id);
        assert!(disk.pending.as_ref().unwrap().applied);
        assert_eq!(
            disk.pending.as_ref().unwrap().previous_ruleset,
            render_ruleset(&[], DEFAULT_PROTECTED_PORTS)
                .unwrap()
                .ruleset
        );
        let leftovers: Vec<_> = std::fs::read_dir(data.path())
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().to_string())
            .filter(|n| n.contains(".tmp-"))
            .collect();
        assert!(leftovers.is_empty(), "temp files left: {leftovers:?}");

        // Second apply while pending is rejected.
        let conflict = module
            .rpc_apply(ctx.clone(), json!({"rules": []}))
            .await
            .unwrap_err();
        assert_eq!(conflict.code, trihelm_protocol::ERR_CONFLICT);
        assert_eq!(helper.apply_count(), 1);

        // Wrong tx_id cannot confirm or cancel.
        assert_eq!(
            module
                .rpc_confirm(ctx.clone(), json!({"tx_id": "wrong"}))
                .await
                .unwrap_err()
                .code,
            trihelm_protocol::ERR_CONFLICT
        );
        assert_eq!(
            module
                .rpc_cancel(json!({"tx_id": "wrong"}))
                .await
                .unwrap_err()
                .code,
            trihelm_protocol::ERR_CONFLICT
        );

        // Confirm commits last_good and clears pending.
        let confirmed: FirewallConfirmResponse = serde_json::from_value(
            module
                .rpc_confirm(ctx.clone(), json!({"tx_id": applied.tx_id}))
                .await
                .unwrap(),
        )
        .unwrap();
        assert!(confirmed.ok);
        assert_eq!(confirmed.revision, 1);
        let status = module.snapshot();
        assert!(status.pending.is_none());
        assert!(status.enabled);
        let disk = read_state(data.path());
        assert!(disk.pending.is_none());
        assert_eq!(disk.last_good, Some(preview.ruleset.clone()));

        // Apply a second change and cancel: previous last_good is re-applied.
        let second: FirewallApplyResponse = serde_json::from_value(
            module
                .rpc_apply(
                    ctx.clone(),
                    json!({"rules": [rule("dns", FirewallAction::Block, "udp", 53, &[])]}),
                )
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(helper.apply_count(), 2);
        let cancelled: FirewallCancelResponse = serde_json::from_value(
            module
                .rpc_cancel(json!({"tx_id": second.tx_id}))
                .await
                .unwrap(),
        )
        .unwrap();
        assert!(cancelled.ok);
        assert_eq!(helper.apply_count(), 3);
        assert_eq!(helper.apply_log(2), preview.ruleset);
        let status = module.snapshot();
        assert!(status.pending.is_none());
        assert_eq!(status.rules, vec![block_rule()]);
        assert_eq!(status.revision, 1);
        let disk = read_state(data.path());
        assert_eq!(disk.pending, None);
        assert_eq!(disk.rules, vec![block_rule()]);
    }

    #[tokio::test]
    async fn apply_without_helper_does_not_persist_pending() {
        let data = tempfile::TempDir::new().unwrap();
        let module = FirewallModule::new()
            .with_helper(HelperClient::new(data.path().join("missing.sock")))
            .with_data_dir(data.path());
        let err = module
            .rpc_apply(owner_ctx(true), json!({"rules": [block_rule()]}))
            .await
            .unwrap_err();
        assert_eq!(err.code, trihelm_protocol::ERR_INTERNAL);
        assert!(err.message.contains("trihelm-helper"), "{}", err.message);
        assert!(!state_file(data.path()).exists());
        assert!(module.snapshot().pending.is_none());

        // No helper configured at all.
        let module = FirewallModule::new().with_data_dir(data.path());
        let err = module
            .rpc_apply(owner_ctx(true), json!({"rules": [block_rule()]}))
            .await
            .unwrap_err();
        assert_eq!(err.code, trihelm_protocol::ERR_INTERNAL);
        assert!(
            err.message.contains("trihelm-helper недоступен"),
            "{}",
            err.message
        );
        assert!(!state_file(data.path()).exists());
    }

    #[tokio::test]
    async fn helper_failure_on_apply_leaves_no_pending_state() {
        let helper = FakeHelper::start().await;
        helper.set_fail(true);
        let data = tempfile::TempDir::new().unwrap();
        let module = FirewallModule::new()
            .with_helper(HelperClient::new(&helper.socket))
            .with_data_dir(data.path());
        let err = module
            .rpc_apply(owner_ctx(true), json!({"rules": [block_rule()]}))
            .await
            .unwrap_err();
        assert_eq!(err.code, trihelm_protocol::ERR_INTERNAL);
        assert!(
            err.message.contains("simulated nft failure"),
            "{}",
            err.message
        );
        assert!(!state_file(data.path()).exists());
        assert!(module.snapshot().pending.is_none());
    }

    #[tokio::test]
    async fn expired_transaction_rolls_back_via_watchdog_and_startup() {
        let helper = FakeHelper::start().await;
        let data = tempfile::TempDir::new().unwrap();
        let module = FirewallModule::new()
            .with_helper(HelperClient::new(&helper.socket))
            .with_data_dir(data.path())
            .with_rollback_window(Duration::from_millis(80));
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let ctx_mod = ModuleCtx {
            data_dir: data.path().to_path_buf(),
            events: trihelm_core::EventBus::new(16),
            audit: Arc::new(trihelm_core::NoopAudit),
            shutdown: shutdown_rx,
        };
        let mut events = ctx_mod.events.subscribe();
        module.start(ctx_mod).await.unwrap();

        let applied: FirewallApplyResponse = serde_json::from_value(
            module
                .rpc_apply(owner_ctx(true), json!({"rules": [block_rule()]}))
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(helper.apply_count(), 1);

        // Wait for the watchdog to roll back after the deadline.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        loop {
            if module.snapshot().pending.is_none() {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "watchdog did not roll back in time"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(helper.apply_count(), 2);
        assert_eq!(
            helper.apply_log(1),
            render_ruleset(&[], DEFAULT_PROTECTED_PORTS)
                .unwrap()
                .ruleset
        );
        let status = module.snapshot();
        assert_eq!(status.rules, vec![]);
        assert!(!status.enabled);
        assert_eq!(status.revision, 0);
        assert!(status.last_error.is_none());
        let disk = read_state(data.path());
        assert!(disk.pending.is_none());
        let ev = tokio::time::timeout(Duration::from_secs(1), events.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(ev.method, "firewall.rollback");
        assert_eq!(ev.payload["tx_id"], applied.tx_id);
        let _ = shutdown_tx.send(true);

        // Simulate an agent crash with an expired pending transaction: a fresh
        // module rolls it back during start().
        let crashed = FirewallModule::new()
            .with_helper(HelperClient::new(&helper.socket))
            .with_data_dir(data.path())
            .with_rollback_window(Duration::from_millis(40));
        crashed
            .rpc_apply(owner_ctx(true), json!({"rules": [block_rule()]}))
            .await
            .unwrap();
        assert_eq!(helper.apply_count(), 3);
        tokio::time::sleep(Duration::from_millis(80)).await;
        drop(crashed);
        let recovered = FirewallModule::new()
            .with_helper(HelperClient::new(&helper.socket))
            .with_data_dir(data.path());
        assert!(recovered.snapshot().pending.is_some());
        let (tx2, rx2) = watch::channel(false);
        recovered
            .start(ModuleCtx {
                data_dir: data.path().to_path_buf(),
                events: trihelm_core::EventBus::new(16),
                audit: Arc::new(trihelm_core::NoopAudit),
                shutdown: rx2,
            })
            .await
            .unwrap();
        assert!(recovered.snapshot().pending.is_none());
        assert_eq!(helper.apply_count(), 4);
        assert!(read_state(data.path()).pending.is_none());
        let _ = tx2.send(true);
    }

    #[tokio::test]
    async fn rollback_failure_records_last_error_and_retries() {
        let helper = FakeHelper::start().await;
        let data = tempfile::TempDir::new().unwrap();
        let module = FirewallModule::new()
            .with_helper(HelperClient::new(&helper.socket))
            .with_data_dir(data.path())
            .with_rollback_window(Duration::from_millis(40));
        let (tx, rx) = watch::channel(false);
        module
            .start(ModuleCtx {
                data_dir: data.path().to_path_buf(),
                events: trihelm_core::EventBus::new(16),
                audit: Arc::new(trihelm_core::NoopAudit),
                shutdown: rx,
            })
            .await
            .unwrap();
        let applied: FirewallApplyResponse = serde_json::from_value(
            module
                .rpc_apply(owner_ctx(true), json!({"rules": [block_rule()]}))
                .await
                .unwrap(),
        )
        .unwrap();
        helper.set_fail(true);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        loop {
            if module.snapshot().last_error.is_some() {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "no rollback error recorded"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let status = module.snapshot();
        assert!(status.pending.is_some());
        assert_eq!(status.pending.unwrap().tx_id, applied.tx_id);
        assert!(
            status
                .last_error
                .as_ref()
                .unwrap()
                .contains("не удалось откатить")
        );
        assert!(read_state(data.path()).last_error.is_some());

        // Recover once the helper works again: watchdog retries and succeeds.
        helper.set_fail(false);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        loop {
            if module.snapshot().pending.is_none() {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "retry did not succeed"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let status = module.snapshot();
        assert!(status.last_error.is_none());
        assert_eq!(helper.apply_count(), 2);
        let _ = tx.send(true);
    }

    #[tokio::test]
    async fn confirm_after_expiry_rolls_back_and_rejects() {
        let helper = FakeHelper::start().await;
        let data = tempfile::TempDir::new().unwrap();
        let module = FirewallModule::new()
            .with_helper(HelperClient::new(&helper.socket))
            .with_data_dir(data.path())
            .with_rollback_window(Duration::from_millis(30));
        let applied: FirewallApplyResponse = serde_json::from_value(
            module
                .rpc_apply(owner_ctx(true), json!({"rules": [block_rule()]}))
                .await
                .unwrap(),
        )
        .unwrap();
        tokio::time::sleep(Duration::from_millis(60)).await;
        let err = module
            .rpc_confirm(owner_ctx(true), json!({"tx_id": applied.tx_id}))
            .await
            .unwrap_err();
        assert_eq!(err.code, trihelm_protocol::ERR_INVALID_STATE);
        assert_eq!(helper.apply_count(), 2);
        assert!(module.snapshot().pending.is_none());
        assert_eq!(module.snapshot().revision, 0);
    }

    #[tokio::test]
    async fn persist_failure_before_apply_never_touches_live_rules() {
        let helper = FakeHelper::start().await;
        let data = tempfile::TempDir::new().unwrap();
        let module = FirewallModule::new()
            .with_helper(HelperClient::new(&helper.socket))
            .with_data_dir(data.path());
        module.fail_persist_on_call(1);
        let err = module
            .rpc_apply(owner_ctx(true), json!({"rules": [block_rule()]}))
            .await
            .unwrap_err();
        assert_eq!(err.code, trihelm_protocol::ERR_INTERNAL);
        assert!(
            err.message.contains("simulated persist failure"),
            "{}",
            err.message
        );
        assert_eq!(helper.check_attempts(), 0);
        assert_eq!(helper.attempts(), 0);
        assert_eq!(helper.apply_count(), 0);
        assert!(module.snapshot().pending.is_none());
        assert!(!state_file(data.path()).exists());
        assert!(module.snapshot().last_error.is_some());
    }

    #[tokio::test]
    async fn persist_failure_after_apply_rolls_back_previous_ruleset() {
        let helper = FakeHelper::start().await;
        let data = tempfile::TempDir::new().unwrap();
        let module = FirewallModule::new()
            .with_helper(HelperClient::new(&helper.socket))
            .with_data_dir(data.path());
        module.fail_persist_on_call(2);
        let err = module
            .rpc_apply(owner_ctx(true), json!({"rules": [block_rule()]}))
            .await
            .unwrap_err();
        assert_eq!(err.code, trihelm_protocol::ERR_INTERNAL);
        assert!(
            err.message.contains("simulated persist failure"),
            "{}",
            err.message
        );
        let new_ruleset = render_ruleset(&[block_rule()], DEFAULT_PROTECTED_PORTS)
            .unwrap()
            .ruleset;
        let previous_ruleset = render_ruleset(&[], DEFAULT_PROTECTED_PORTS)
            .unwrap()
            .ruleset;
        assert_eq!(helper.apply_count(), 2);
        assert_eq!(helper.apply_log(0), new_ruleset);
        assert_eq!(helper.apply_log(1), previous_ruleset);
        let status = module.snapshot();
        assert!(status.pending.is_none());
        assert!(!status.enabled);
        assert_eq!(status.rules, Vec::<FirewallRule>::new());
        assert_eq!(status.revision, 0);
        assert!(status.last_error.is_none());
        assert!(!state_file(data.path()).exists());
    }

    #[tokio::test]
    async fn persist_failure_after_apply_keeps_durable_pending_if_rollback_fails() {
        let helper = FakeHelper::start().await;
        helper.set_fail_from(Some(1));
        let data = tempfile::TempDir::new().unwrap();
        let module = FirewallModule::new()
            .with_helper(HelperClient::new(&helper.socket))
            .with_data_dir(data.path());
        module.fail_persist_on_call(2);
        let err = module
            .rpc_apply(owner_ctx(true), json!({"rules": [block_rule()]}))
            .await
            .unwrap_err();
        assert_eq!(err.code, trihelm_protocol::ERR_INTERNAL);
        assert!(
            err.message.contains("откат также не удался"),
            "{}",
            err.message
        );
        assert_eq!(helper.apply_count(), 1);

        let disk = read_state(data.path());
        let pending = disk.pending.as_ref().expect("durable pending retained");
        assert!(!pending.applied);
        assert!(pending.expires_at_ms > now_ms());
        assert!(disk.last_error.is_some());
        assert!(module.snapshot().pending.is_some());

        // Once the helper recovers, the watchdog/reconcile path can roll back
        // and clear the durable pending record.
        helper.set_fail_from(None);
        let outcome = module.rollback_expired().await;
        assert!(matches!(outcome, RollbackOutcome::RolledBack { .. }));
        assert_eq!(helper.apply_count(), 2);
        assert_eq!(
            helper.apply_log(1),
            render_ruleset(&[], DEFAULT_PROTECTED_PORTS)
                .unwrap()
                .ruleset
        );
        assert!(module.snapshot().pending.is_none());
        assert!(read_state(data.path()).pending.is_none());
    }

    #[tokio::test]
    async fn applied_false_pending_on_load_rolls_back_on_start_even_before_deadline() {
        let helper = FakeHelper::start().await;
        let data = tempfile::TempDir::new().unwrap();
        let writer = FirewallModule::new()
            .with_helper(HelperClient::new(&helper.socket))
            .with_data_dir(data.path())
            .with_rollback_window(Duration::from_secs(60));
        writer
            .rpc_apply(owner_ctx(true), json!({"rules": [block_rule()]}))
            .await
            .unwrap();
        assert_eq!(helper.apply_count(), 1);
        let mut disk = read_state(data.path());
        let pending = disk.pending.as_mut().unwrap();
        pending.applied = false;
        assert!(pending.expires_at_ms > now_ms() + 30_000);
        write_state_file(&state_file(data.path()), &disk).unwrap();
        drop(writer);

        let recovered = FirewallModule::new()
            .with_helper(HelperClient::new(&helper.socket))
            .with_data_dir(data.path());
        assert!(recovered.snapshot().pending.is_some());
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let ctx = ModuleCtx {
            data_dir: data.path().to_path_buf(),
            events: trihelm_core::EventBus::new(16),
            audit: Arc::new(trihelm_core::NoopAudit),
            shutdown: shutdown_rx,
        };
        recovered.start(ctx).await.unwrap();
        assert_eq!(helper.apply_count(), 2);
        assert_eq!(
            helper.apply_log(1),
            render_ruleset(&[], DEFAULT_PROTECTED_PORTS)
                .unwrap()
                .ruleset
        );
        let status = recovered.snapshot();
        assert!(status.pending.is_none());
        assert!(!status.enabled);
        assert_eq!(status.rules, Vec::<FirewallRule>::new());
        assert_eq!(status.revision, 0);
        assert!(read_state(data.path()).pending.is_none());
        let _ = shutdown_tx.send(true);
    }

    #[tokio::test]
    async fn confirm_rejects_unapplied_pending_and_cancel_reverts_safely() {
        let helper = FakeHelper::start().await;
        let data = tempfile::TempDir::new().unwrap();
        let new_rules = vec![block_rule()];
        let new_ruleset = render_ruleset(&new_rules, DEFAULT_PROTECTED_PORTS)
            .unwrap()
            .ruleset;
        let previous_ruleset = render_ruleset(&[], DEFAULT_PROTECTED_PORTS)
            .unwrap()
            .ruleset;
        let state = FirewallState {
            enabled: true,
            rules: new_rules.clone(),
            revision: 1,
            last_good: None,
            pending: Some(PendingTx {
                tx_id: "tx-unapplied".into(),
                expires_at_ms: now_ms() + 60_000,
                previous_ruleset: previous_ruleset.clone(),
                rules: new_rules.clone(),
                ruleset: new_ruleset,
                previous_rules: vec![],
                previous_enabled: false,
                previous_revision: 0,
                applied: false,
            }),
            last_error: None,
        };
        write_state_file(&state_file(data.path()), &state).unwrap();
        let module = FirewallModule::new()
            .with_helper(HelperClient::new(&helper.socket))
            .with_data_dir(data.path());

        let err = module
            .rpc_confirm(owner_ctx(true), json!({"tx_id": "tx-unapplied"}))
            .await
            .unwrap_err();
        assert_eq!(err.code, trihelm_protocol::ERR_CONFLICT);
        assert_eq!(helper.apply_count(), 0);
        assert!(module.snapshot().pending.is_some());

        let cancelled: FirewallCancelResponse = serde_json::from_value(
            module
                .rpc_cancel(json!({"tx_id": "tx-unapplied"}))
                .await
                .unwrap(),
        )
        .unwrap();
        assert!(cancelled.ok);
        assert_eq!(cancelled.revision, 0);
        assert_eq!(helper.apply_count(), 1);
        assert_eq!(helper.apply_log(0), previous_ruleset);
        let status = module.snapshot();
        assert!(status.pending.is_none());
        assert!(!status.enabled);
        assert_eq!(status.rules, Vec::<FirewallRule>::new());
        assert_eq!(status.revision, 0);
        assert!(read_state(data.path()).pending.is_none());
    }

    #[tokio::test]
    async fn rollback_failure_does_not_spam_events_audit_or_state_writes() {
        let helper = FakeHelper::start().await;
        let data = tempfile::TempDir::new().unwrap();
        let module = FirewallModule::new()
            .with_helper(HelperClient::new(&helper.socket))
            .with_data_dir(data.path())
            .with_rollback_window(Duration::from_millis(40));
        let events_bus = trihelm_core::EventBus::new(64);
        let mut events = events_bus.subscribe();
        let audit = Arc::new(CountingAudit::new());
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        module
            .start(ModuleCtx {
                data_dir: data.path().to_path_buf(),
                events: events_bus,
                audit: audit.clone(),
                shutdown: shutdown_rx,
            })
            .await
            .unwrap();
        module
            .rpc_apply(owner_ctx(true), json!({"rules": [block_rule()]}))
            .await
            .unwrap();
        helper.set_fail(true);

        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while module.snapshot().last_error.is_none() {
            assert!(
                tokio::time::Instant::now() < deadline,
                "no first rollback error recorded"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let ev = tokio::time::timeout(Duration::from_secs(1), events.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(ev.method, "firewall.rollback");
        assert_eq!(audit.count(), 1);
        let inode_before = std::fs::metadata(state_file(data.path())).unwrap().ino();
        let attempts_before = helper.check_attempts();

        // Backoff: no attempt inside the first retry delay.
        tokio::time::sleep(Duration::from_millis(250)).await;
        assert_eq!(helper.check_attempts(), attempts_before);
        assert_eq!(audit.count(), 1);
        assert!(events.try_recv().is_err());
        assert_eq!(
            std::fs::metadata(state_file(data.path())).unwrap().ino(),
            inode_before
        );

        // Wait for the backed-off retry to fail again; identical failure must
        // not publish/audit or rewrite firewall.json.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while helper.check_attempts() == attempts_before {
            assert!(
                tokio::time::Instant::now() < deadline,
                "backed-off retry did not happen"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(audit.count(), 1);
        assert!(events.try_recv().is_err());
        assert_eq!(
            std::fs::metadata(state_file(data.path())).unwrap().ino(),
            inode_before
        );

        // Recovery clears the error and emits exactly one success event.
        helper.set_fail(false);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while module.snapshot().pending.is_some() {
            assert!(
                tokio::time::Instant::now() < deadline,
                "rollback did not recover after retry"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let ev = tokio::time::timeout(Duration::from_secs(1), events.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(ev.method, "firewall.rollback");
        assert_eq!(ev.payload["ok"], json!(true));
        assert_eq!(audit.count(), 2);
        assert!(module.snapshot().last_error.is_none());
        let _ = shutdown_tx.send(true);
    }

    #[test]
    fn manifest_and_registry_metadata_match_contract() {
        let module = FirewallModule::new();
        let manifest = module.manifest();
        assert_eq!(manifest.id, "firewall");
        let ids: Vec<&str> = manifest.permissions.iter().map(|p| p.id.as_str()).collect();
        assert_eq!(ids, vec!["firewall.read", "firewall.control"]);
        let mut reg = ModuleRegistry::new();
        module.register(&mut reg).unwrap();
        for name in [
            "firewall.status",
            "firewall.preview",
            "firewall.apply",
            "firewall.confirm",
            "firewall.cancel",
        ] {
            assert!(reg.contains(name), "missing {name}");
        }
        let status = reg.meta("firewall.status").unwrap();
        assert_eq!(status.permission, "firewall.read");
        assert!(!status.mutating);
        assert!(!status.audit);
        assert_eq!(status.confirm, ConfirmKind::None);
        let preview = reg.meta("firewall.preview").unwrap();
        assert_eq!(preview.permission, "firewall.read");
        assert!(!preview.mutating);
        for name in ["firewall.apply", "firewall.confirm"] {
            let meta = reg.meta(name).unwrap();
            assert_eq!(meta.permission, "firewall.control");
            assert!(meta.mutating && meta.audit);
            assert_eq!(meta.confirm, ConfirmKind::StepUp);
        }
        let cancel = reg.meta("firewall.cancel").unwrap();
        assert_eq!(cancel.permission, "firewall.control");
        assert!(cancel.mutating && cancel.audit);
        assert_eq!(cancel.confirm, ConfirmKind::None);
    }

    #[tokio::test]
    async fn registry_enforces_permissions_and_step_up() {
        let module = FirewallModule::new();
        let mut reg = ModuleRegistry::new();
        module.register(&mut reg).unwrap();

        let mut viewer = owner_ctx(false);
        viewer.user.role = "viewer".into();
        viewer.permissions = vec!["read".into()];
        let err = reg
            .call("firewall.apply", viewer.clone(), json!({"rules": []}))
            .await
            .unwrap_err();
        assert_eq!(err.code, trihelm_protocol::ERR_FORBIDDEN);
        assert!(reg.call("firewall.status", viewer, json!({})).await.is_ok());
        let err = reg
            .call("firewall.apply", owner_ctx(false), json!({"rules": []}))
            .await
            .unwrap_err();
        assert_eq!(err.code, trihelm_protocol::ERR_STEP_UP_REQUIRED);
        let err = reg
            .call("firewall.confirm", owner_ctx(false), json!({"tx_id": "x"}))
            .await
            .unwrap_err();
        assert_eq!(err.code, trihelm_protocol::ERR_STEP_UP_REQUIRED);
    }
}
