//! Backend probe for the multi-VM lab: logs in over pinned TLS and checks every
//! operational module against the real host (Docker, systemd, files, network, resources).
#![allow(deprecated)]

use std::sync::Arc;

use serde_json::{Value, json};
use trihelm_agent::crypto::{TOTP_PERIOD_S, base32_decode, totp_code};
use trihelm_client_core::store::MemoryStore;
use trihelm_client_core::{ApiClient, RpcClient, Session};
use trihelm_protocol::*;

fn env(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| panic!("missing env {name}"))
}

struct Report {
    passed: usize,
    failures: Vec<String>,
}

impl Report {
    fn check(&mut self, ok: bool, name: &str, detail: impl std::fmt::Display) {
        if ok {
            self.passed += 1;
            println!("PROBE_OK {name}: {detail}");
        } else {
            self.failures.push(name.to_string());
            println!("PROBE_FAIL {name}: {detail}");
        }
    }
}

async fn call(rpc: &RpcClient, method: &str, params: Value) -> Result<Value, String> {
    rpc.request(method, params).await.map_err(|e| e.to_string())
}

async fn delete_owned_trash(rpc: &RpcClient, id: &str) -> Result<(), String> {
    match call(rpc, "fs.trash.delete", json!({"id": id})).await {
        Ok(v) if v["ok"].as_bool() == Some(true) => Ok(()),
        Ok(v) => Err(format!("trash delete unexpected: {v}")),
        Err(e) => Err(format!("trash delete {id}: {e}")),
    }
}

#[tokio::main]
async fn main() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let url = env("TRIHELM_URL");
    let pin = env("TRIHELM_PIN");
    let password = env("TRIHELM_PASSWORD");
    let secret = base32_decode(&env("TRIHELM_TOTP_SECRET")).expect("totp secret");
    let device_name = std::env::var("TRIHELM_LAB_DEVICE").unwrap_or_else(|_| "Lab probe".into());
    let logout = std::env::var("TRIHELM_LAB_LOGOUT").is_ok();

    let mut report = Report {
        passed: 0,
        failures: Vec::new(),
    };

    let api = Arc::new(ApiClient::new(&url, &pin).expect("api client"));
    match api.info().await {
        Ok(info) => report.check(
            info.capabilities.docker
                && info.capabilities.services
                && info.capabilities.files
                && info.capabilities.network
                && info.capabilities.resources,
            "info",
            format!(
                "{} modules, updates={}",
                info.modules.len(),
                info.capabilities.updates
            ),
        ),
        Err(e) => {
            println!("PROBE_FATAL info: {e}");
            std::process::exit(2);
        }
    }

    let step = now_ms() / 1000 / TOTP_PERIOD_S;
    let code = totp_code(&secret, step);
    let session = match Session::login(
        api.clone(),
        "lab-probe",
        Arc::new(MemoryStore::default()),
        &password,
        MfaMethod::Totp,
        &code,
        &device_name,
    )
    .await
    {
        Ok(s) => s,
        Err(e) => {
            println!("PROBE_FATAL login: {e}");
            std::process::exit(2);
        }
    };
    println!(
        "PROBE_LOGIN user={} device={}",
        session.user().username,
        session.device().name
    );

    let rpc = match RpcClient::connect(session.clone()).await {
        Ok(r) => r,
        Err(e) => {
            println!("PROBE_FATAL rpc connect: {e}");
            std::process::exit(2);
        }
    };

    macro_rules! parsed {
        ($method:expr, $params:expr, $ty:ty) => {
            async {
                match call(&rpc, $method, $params).await {
                    Ok(v) => match serde_json::from_value::<$ty>(v) {
                        Ok(r) => Ok(r),
                        Err(e) => Err(format!("{}: {e}", $method)),
                    },
                    Err(e) => Err(e),
                }
            }
        };
    }

    // Services: user scope list/logs/action and system logs.
    match call(&rpc, "services.list", json!({"scope": "user"})).await {
        Ok(v) => match serde_json::from_value::<ServicesResponse>(v) {
            Ok(r) => {
                let found = r
                    .services
                    .iter()
                    .find(|s| s.name == "trihelm-test.service")
                    .map(|s| format!("{} {}", s.active, s.sub));
                report.check(
                    r.error.is_none() && found.is_some(),
                    "services_user_list",
                    format!(
                        "error={:?} trihelm-test={:?} total={}",
                        r.error,
                        found,
                        r.services.len()
                    ),
                );
            }
            Err(e) => report.check(false, "services_user_list", e),
        },
        Err(e) => report.check(false, "services_user_list", e),
    }
    match call(
        &rpc,
        "services.logs",
        json!({
            "scope": "user",
            "name": "trihelm-test.service",
            "lines": 20,
            "priority": "info",
            "since": "1 hour ago"
        }),
    )
    .await
    {
        Ok(v) => {
            let logs = v["logs"].as_str().unwrap_or_default();
            report.check(
                logs.contains("trihelm-test-tick"),
                "services_user_logs",
                format!("{} chars", logs.len()),
            );
        }
        Err(e) => report.check(false, "services_user_logs", e),
    }
    match parsed!(
        "services.show",
        json!({"scope": "user", "name": "trihelm-test.service"}),
        ServiceDetail
    )
    .await
    {
        Ok(d) => report.check(
            d.name == "trihelm-test.service" && d.scope == "user" && d.active == "active",
            "services_user_show",
            format!(
                "load={} active={}/{} pid={:?}",
                d.load, d.active, d.sub, d.main_pid
            ),
        ),
        Err(e) => report.check(false, "services_user_show", e),
    }
    match call(
        &rpc,
        "services.show",
        json!({"scope": "user", "name": "bad name; rm"}),
    )
    .await
    {
        Ok(v) => report.check(false, "services_show_validation", v),
        Err(e) => report.check(e.contains("-32602"), "services_show_validation", e),
    }
    match call(
        &rpc,
        "services.logs",
        json!({"scope": "user", "name": "trihelm-test.service", "priority": "bogus"}),
    )
    .await
    {
        Ok(v) => report.check(false, "services_logs_validation", v),
        Err(e) => report.check(e.contains("-32602"), "services_logs_validation", e),
    }
    match call(
        &rpc,
        "services.logs",
        json!({"scope": "user", "name": "trihelm-test.service", "since": "a\nb"}),
    )
    .await
    {
        Ok(v) => report.check(false, "services_logs_since_validation", v),
        Err(e) => report.check(e.contains("-32602"), "services_logs_since_validation", e),
    }
    match call(
        &rpc,
        "services.action",
        json!({"scope": "user", "name": "trihelm-test.service", "action": "restart"}),
    )
    .await
    {
        Ok(v) => match serde_json::from_value::<OpsActionResponse>(v) {
            Ok(r) => report.check(
                r.ok && r.message.contains("trihelm-test.service") && !r.message.is_empty(),
                "services_user_restart",
                r.message,
            ),
            Err(e) => report.check(false, "services_user_restart", e),
        },
        Err(e) => report.check(false, "services_user_restart", e),
    }
    match call(&rpc, "services.list", json!({"scope": "system"})).await {
        Ok(v) => match serde_json::from_value::<ServicesResponse>(v) {
            Ok(r) => report.check(
                r.error.is_none() && r.services.iter().any(|s| s.name == "trihelm-agent.service"),
                "services_system_list",
                format!("error={:?} total={}", r.error, r.services.len()),
            ),
            Err(e) => report.check(false, "services_system_list", e),
        },
        Err(e) => report.check(false, "services_system_list", e),
    }
    match call(
        &rpc,
        "services.logs",
        json!({"scope": "system", "name": "trihelm-agent.service", "lines": 20}),
    )
    .await
    {
        Ok(v) => {
            let logs = v["logs"].as_str().unwrap_or_default();
            report.check(
                logs.contains("trihelm-agent"),
                "services_system_logs",
                format!("{} chars", logs.len()),
            );
        }
        Err(e) => report.check(false, "services_system_logs", e),
    }
    // System scope now requires step-up and then calls trihelm-helper; a missing
    // helper must surface a clear error, and validation happens before elevation.
    match call(
        &rpc,
        "services.action",
        json!({"scope": "system", "name": "ssh.service", "action": "restart"}),
    )
    .await
    {
        Ok(v) => report.check(false, "services_system_action_step_up", v),
        Err(e) => report.check(
            e.contains("1003") || e.contains("TOTP") || e.contains("повторное подтверждение"),
            "services_system_action_step_up",
            e,
        ),
    }
    match call(
        &rpc,
        "services.action",
        json!({"scope": "system", "name": "ssh.service", "action": "mask"}),
    )
    .await
    {
        Ok(v) => report.check(false, "services_action_validation", v),
        Err(e) => report.check(e.contains("-32602"), "services_action_validation", e),
    }
    // Phase 2: SSH profiles and firewall preview/validation. Nothing here calls
    // the helper or touches nftables; the live firewall state stays untouched.
    match parsed!(
        "terminal.profiles.list",
        Value::Null,
        SshProfileListResponse
    )
    .await
    {
        Ok(r) => {
            let shape_ok = r.profiles.iter().all(|p| {
                !p.id.is_empty()
                    && !p.name.is_empty()
                    && !p.host.is_empty()
                    && p.port > 0
                    && !p.user.is_empty()
                    && p.created_at_ms > 0
            });
            report.check(
                shape_ok,
                "ssh_profiles_initial",
                format!("{} existing profiles valid={shape_ok}", r.profiles.len()),
            );
        }
        Err(e) => report.check(false, "ssh_profiles_initial", e),
    }
    let mut invalid_profiles = Vec::new();
    for params in [
        json!({"name": "", "host": "server", "port": 22, "user": "admin"}),
        json!({"name": "bad\nname", "host": "server", "port": 22, "user": "admin"}),
        json!({"name": "probe", "host": "bad host", "port": 22, "user": "admin"}),
        json!({"name": "probe", "host": "999.1.1.1", "port": 22, "user": "admin"}),
        json!({"name": "probe", "host": "server", "port": 0, "user": "admin"}),
        json!({"name": "probe", "host": "server", "port": 22, "user": "-root"}),
        json!({"name": "probe", "host": "server", "port": 22, "user": "admin", "key_path": "relative/key"}),
        json!({"name": "probe", "host": "server", "port": 22, "user": "admin", "key_path": "/tmp/a;b"}),
        json!({"name": "probe", "host": "server", "port": 22, "user": "admin", "key_path": "/tmp/panel-probe-missing-key"}),
    ] {
        match call(&rpc, "terminal.profiles.create", params).await {
            Ok(v) => invalid_profiles.push(format!("accepted {v}")),
            Err(e) if !e.contains("-32602") => invalid_profiles.push(format!("wrong error: {e}")),
            Err(_) => {}
        }
    }
    report.check(
        invalid_profiles.is_empty(),
        "ssh_profile_validation",
        if invalid_profiles.is_empty() {
            "invalid profiles rejected".to_string()
        } else {
            invalid_profiles.join("; ")
        },
    );
    let profile_name = format!("lab-probe-{}", now_ms());
    let mut profile_id: Option<String> = None;
    match parsed!(
        "terminal.profiles.create",
        json!({
            "name": profile_name,
            "host": "192.0.2.10",
            "port": 2222,
            "user": "admin"
        }),
        SshProfile
    )
    .await
    {
        Ok(profile) => {
            let ok = profile.name == profile_name
                && profile.host == "192.0.2.10"
                && profile.port == 2222
                && profile.user == "admin"
                && profile.key_path.is_none()
                && profile.created_at_ms > 0;
            profile_id = Some(profile.id.clone());
            report.check(
                ok,
                "ssh_profile_create",
                format!("id={} host={}", profile.id, profile.host),
            );
        }
        Err(e) => report.check(false, "ssh_profile_create", e),
    }
    match parsed!(
        "terminal.profiles.list",
        Value::Null,
        SshProfileListResponse
    )
    .await
    {
        Ok(r) => report.check(
            profile_id
                .as_ref()
                .is_some_and(|id| r.profiles.iter().any(|p| &p.id == id)),
            "ssh_profiles_list",
            format!("{} profiles", r.profiles.len()),
        ),
        Err(e) => report.check(false, "ssh_profiles_list", e),
    }
    let mut bad_sessions = Vec::new();
    for bad in ["missing-profile", "../escape", ""] {
        match call(
            &rpc,
            "terminal.sessions.create",
            json!({"cols": 80, "rows": 24, "ssh_profile": bad}),
        )
        .await
        {
            Ok(v) => bad_sessions.push(format!("{bad:?} accepted {v}")),
            Err(e) if !e.contains("-32602") => {
                bad_sessions.push(format!("{bad:?} wrong error: {e}"))
            }
            Err(_) => {}
        }
    }
    report.check(
        bad_sessions.is_empty(),
        "ssh_session_invalid_profile",
        if bad_sessions.is_empty() {
            "missing/empty/invalid profile ids rejected".to_string()
        } else {
            bad_sessions.join("; ")
        },
    );
    let mut invalid_deletes = Vec::new();
    for bad_id in ["bad id", ""] {
        match call(&rpc, "terminal.profiles.delete", json!({"id": bad_id})).await {
            Ok(v) => invalid_deletes.push(format!("{bad_id:?} accepted {v}")),
            Err(e) if !e.contains("-32602") => {
                invalid_deletes.push(format!("{bad_id:?} wrong error: {e}"))
            }
            Err(_) => {}
        }
    }
    report.check(
        invalid_deletes.is_empty(),
        "ssh_profile_delete_validation",
        if invalid_deletes.is_empty() {
            "invalid profile ids rejected".to_string()
        } else {
            invalid_deletes.join("; ")
        },
    );
    if let Some(id) = profile_id {
        match call(&rpc, "terminal.profiles.delete", json!({"id": id})).await {
            Ok(v) => report.check(
                v["deleted"].as_bool() == Some(true),
                "ssh_profile_delete",
                format!("id={id}"),
            ),
            Err(e) => report.check(false, "ssh_profile_delete", e),
        }
        match parsed!(
            "terminal.profiles.list",
            Value::Null,
            SshProfileListResponse
        )
        .await
        {
            Ok(r) => report.check(
                !r.profiles.iter().any(|p| p.id == id),
                "ssh_profiles_list_after_delete",
                format!("{} profiles left", r.profiles.len()),
            ),
            Err(e) => report.check(false, "ssh_profiles_list_after_delete", e),
        }
        match call(&rpc, "terminal.profiles.delete", json!({"id": id})).await {
            Ok(v) => report.check(
                false,
                "ssh_profile_delete_missing",
                format!("unexpected ok: {v}"),
            ),
            Err(e) => report.check(e.contains("1005"), "ssh_profile_delete_missing", e),
        }
    }

    match parsed!("firewall.status", Value::Null, FirewallStatusResponse).await {
        Ok(s) => {
            let pending_ok = s
                .pending
                .as_ref()
                .is_none_or(|p| !p.tx_id.is_empty() && p.expires_at_ms > 0);
            let error_ok = match s.last_error.as_deref() {
                None => true,
                Some(e) => !e.trim().is_empty(),
            };
            let rules_ok = s.rules.iter().all(|r| {
                !r.id.is_empty()
                    && matches!(r.proto.as_str(), "tcp" | "udp")
                    && r.port != 0
                    && r.sources.iter().all(|src| !src.is_empty())
            });
            report.check(
                pending_ok && error_ok && rules_ok,
                "firewall_status",
                format!(
                    "enabled={} rules={} revision={} pending={:?} error={:?}",
                    s.enabled,
                    s.rules.len(),
                    s.revision,
                    s.pending,
                    s.last_error
                ),
            );
        }
        Err(e) => report.check(false, "firewall_status", e),
    }
    match parsed!(
        "firewall.preview",
        json!({"rules": []}),
        FirewallPreviewResponse
    )
    .await
    {
        Ok(p) => report.check(
            p.protected_ok
                && p.ruleset.contains("# managed-by:trihelm")
                && p.ruleset.contains("table inet trihelm")
                && p.ruleset.contains("chain pre_guard")
                && p.ruleset.contains("chain input")
                && p.ruleset.contains("policy accept")
                && p.ruleset.contains("trihelm:protected")
                && !p.ruleset.contains("flush ruleset")
                && !p.ruleset.contains("policy drop")
                && !p.warnings.is_empty(),
            "firewall_preview_empty",
            format!(
                "ruleset={} bytes warnings={}",
                p.ruleset.len(),
                p.warnings.len()
            ),
        ),
        Err(e) => report.check(false, "firewall_preview_empty", e),
    }
    let fw_rules = json!([
        {"id": "alt-https", "action": "block", "proto": "tcp", "port": 8443},
        {"id": "db-admin", "action": "restrict", "proto": "tcp", "port": 2222, "sources": ["192.0.2.0/24"]},
        {"id": "mdns", "action": "block", "proto": "udp", "port": 5353}
    ]);
    match parsed!(
        "firewall.preview",
        json!({"rules": fw_rules.clone()}),
        FirewallPreviewResponse
    )
    .await
    {
        Ok(p) => report.check(
            p.protected_ok
                && p.ruleset.contains("tcp dport 8443 counter drop")
                && p.ruleset
                    .contains("ip saddr != { 192.0.2.0/24 } tcp dport 2222 counter drop")
                && p.ruleset
                    .contains("meta nfproto ipv6 tcp dport 2222 counter drop"),
            "firewall_preview_rules",
            format!(
                "ruleset={} bytes warnings={}",
                p.ruleset.len(),
                p.warnings.len()
            ),
        ),
        Err(e) => report.check(false, "firewall_preview_rules", e),
    }
    let mut fw_invalid = Vec::new();
    for (label, rules) in [
        (
            "bad id",
            json!([{"id": "bad id", "action": "block", "proto": "tcp", "port": 8080}]),
        ),
        (
            "bad proto",
            json!([{"id": "a", "action": "block", "proto": "icmp", "port": 8080}]),
        ),
        (
            "port zero",
            json!([{"id": "a", "action": "block", "proto": "tcp", "port": 0}]),
        ),
        (
            "duplicate id",
            json!([
                {"id": "dup", "action": "block", "proto": "tcp", "port": 8080},
                {"id": "dup", "action": "block", "proto": "tcp", "port": 8081}
            ]),
        ),
        (
            "duplicate port",
            json!([
                {"id": "a", "action": "block", "proto": "tcp", "port": 8080},
                {"id": "b", "action": "block", "proto": "tcp", "port": 8080}
            ]),
        ),
        (
            "block with sources",
            json!([{"id": "a", "action": "block", "proto": "tcp", "port": 8080, "sources": ["192.0.2.5"]}]),
        ),
        (
            "restrict without sources",
            json!([{"id": "a", "action": "restrict", "proto": "tcp", "port": 8080, "sources": []}]),
        ),
        (
            "bad cidr",
            json!([{"id": "a", "action": "restrict", "proto": "tcp", "port": 8080, "sources": ["10.0.0.0/33"]}]),
        ),
    ] {
        match call(&rpc, "firewall.preview", json!({"rules": rules})).await {
            Ok(v) => fw_invalid.push(format!("{label} accepted {v}")),
            Err(e) if !e.contains("-32602") => fw_invalid.push(format!("{label} wrong error: {e}")),
            Err(_) => {}
        }
    }
    report.check(
        fw_invalid.is_empty(),
        "firewall_validation",
        if fw_invalid.is_empty() {
            "invalid rules rejected".to_string()
        } else {
            fw_invalid.join("; ")
        },
    );
    let mut fw_protected = Vec::new();
    for port in [22u16, 9443, 8787, 8788] {
        match call(
            &rpc,
            "firewall.preview",
            json!({"rules": [
                {"id": "protected", "action": "block", "proto": "tcp", "port": port}
            ]}),
        )
        .await
        {
            Ok(v) => fw_protected.push(format!("{port} accepted {v}")),
            Err(e) if !e.contains("-32602") || !e.contains("защищён") => {
                fw_protected.push(format!("{port} wrong error: {e}"))
            }
            Err(_) => {}
        }
    }
    report.check(
        fw_protected.is_empty(),
        "firewall_protected_ports",
        if fw_protected.is_empty() {
            "22/8787/8788/9443 rejected".to_string()
        } else {
            fw_protected.join("; ")
        },
    );
    match call(
        &rpc,
        "firewall.apply",
        json!({"rules": [
            {"id": "alt-https", "action": "block", "proto": "tcp", "port": 8443}
        ]}),
    )
    .await
    {
        Ok(v) => report.check(false, "firewall_apply_step_up", v),
        Err(e) => report.check(
            e.contains("1003") || e.contains("TOTP"),
            "firewall_apply_step_up",
            e,
        ),
    }
    match call(&rpc, "firewall.confirm", json!({"tx_id": "x"})).await {
        Ok(v) => report.check(false, "firewall_confirm_step_up", v),
        Err(e) => report.check(
            e.contains("1003") || e.contains("TOTP"),
            "firewall_confirm_step_up",
            e,
        ),
    }
    match call(&rpc, "firewall.cancel", json!({"tx_id": ""})).await {
        Ok(v) => report.check(false, "firewall_cancel_validation", v),
        Err(e) => report.check(e.contains("-32602"), "firewall_cancel_validation", e),
    }

    let next_code = totp_code(&secret, now_ms() / 1000 / TOTP_PERIOD_S + 1);
    match session.step_up(MfaMethod::Totp, &next_code).await {
        Ok(su) => report.check(
            su.elevated_until > now_ms(),
            "step_up",
            format!("elevated_until={}", su.elevated_until),
        ),
        Err(e) => report.check(false, "step_up", e),
    }
    match call(
        &rpc,
        "services.action",
        json!({
            "scope": "system",
            "name": "panel-probe-missing.service",
            "action": "start"
        }),
    )
    .await
    {
        Ok(v) => report.check(
            false,
            "services_system_action_helper",
            format!("unexpected ok: {v}"),
        ),
        Err(e) => report.check(
            !e.contains("1003") && (e.contains("trihelm-helper") || e.contains("systemctl")),
            "services_system_action_helper",
            e,
        ),
    }
    let mut fw_elevated = Vec::new();
    for params in [
        json!({"rules": [{"id": "panel", "action": "block", "proto": "tcp", "port": 9443}]}),
        json!({"rules": [{"id": "bad", "action": "block", "proto": "tcp", "port": 8443, "sources": ["192.0.2.5"]}]}),
        json!({"rules": [{"id": "bad", "action": "restrict", "proto": "tcp", "port": 8443, "sources": []}]}),
    ] {
        match call(&rpc, "firewall.apply", params).await {
            Ok(v) => fw_elevated.push(format!("accepted {v}")),
            Err(e) if !e.contains("-32602") => fw_elevated.push(format!("wrong error: {e}")),
            Err(_) => {}
        }
    }
    report.check(
        fw_elevated.is_empty(),
        "firewall_apply_validation",
        if fw_elevated.is_empty() {
            "protected ports and invalid rules rejected before helper".to_string()
        } else {
            fw_elevated.join("; ")
        },
    );
    match call(&rpc, "firewall.confirm", json!({"tx_id": ""})).await {
        Ok(v) => report.check(false, "firewall_confirm_validation", v),
        Err(e) => report.check(e.contains("-32602"), "firewall_confirm_validation", e),
    }

    // Docker.
    match call(&rpc, "docker.containers.list", Value::Null).await {
        Ok(v) => match serde_json::from_value::<ContainersResponse>(v) {
            Ok(r) => {
                let names: Vec<&str> = r.containers.iter().map(|c| c.name.as_str()).collect();
                report.check(
                    r.available
                        && names.contains(&"trihelm-demo")
                        && names.contains(&"trihelm-idle")
                        && names.contains(&"trihelm-once"),
                    "docker_list",
                    format!(
                        "available={} error={:?} names={names:?}",
                        r.available, r.error
                    ),
                );
            }
            Err(e) => report.check(false, "docker_list", e),
        },
        Err(e) => report.check(false, "docker_list", e),
    }
    match parsed!(
        "docker.container.get",
        json!({"id": "trihelm-demo"}),
        ContainerDetail
    )
    .await
    {
        Ok(d) => {
            let serialized = serde_json::to_string(&d).unwrap_or_default();
            report.check(
                d.name == "trihelm-demo"
                    && d.state == "running"
                    && !serialized.contains("\"Env\"")
                    && d.ports.iter().all(|p| !p.protocol.is_empty()),
                "docker_container_get",
                format!(
                    "image={} image_id={} ports={} mounts={} networks={}",
                    d.image,
                    d.image_id,
                    d.ports.len(),
                    d.mounts.len(),
                    d.networks.len()
                ),
            );
        }
        Err(e) => report.check(false, "docker_container_get", e),
    }
    match parsed!(
        "docker.container.stats",
        json!({"id": "trihelm-demo"}),
        ContainerStats
    )
    .await
    {
        Ok(s) => report.check(
            s.mem_limit_bytes > 0 && s.pids > 0,
            "docker_container_stats",
            format!(
                "cpu={:.1}% mem={}/{} pids={}",
                s.cpu_pct, s.mem_used_bytes, s.mem_limit_bytes, s.pids
            ),
        ),
        Err(e) => report.check(false, "docker_container_stats", e),
    }
    let mut docker_invalid = Vec::new();
    for (method, params) in [
        ("docker.container.get", json!({"id": "bad id;rm"})),
        ("docker.container.stats", json!({"id": "bad id;rm"})),
        (
            "docker.compose.action",
            json!({"project": "bad;rm", "action": "up"}),
        ),
        (
            "docker.compose.action",
            json!({"project": "web", "action": "rm"}),
        ),
    ] {
        match call(&rpc, method, params).await {
            Ok(v) => docker_invalid.push(format!("{method} accepted {v}")),
            Err(e) if !e.contains("-32602") => {
                docker_invalid.push(format!("{method} wrong error: {e}"))
            }
            Err(_) => {}
        }
    }
    report.check(
        docker_invalid.is_empty(),
        "docker_validation",
        if docker_invalid.is_empty() {
            "invalid ids/projects/actions rejected".to_string()
        } else {
            docker_invalid.join("; ")
        },
    );
    match parsed!("docker.compose.list", Value::Null, ComposeListResponse).await {
        Ok(r) => {
            let error_ok = match r.error.as_deref() {
                None => true,
                Some(e) => !e.trim().is_empty(),
            };
            let projects_ok = r
                .projects
                .iter()
                .all(|p| !p.name.is_empty() && !p.status.is_empty());
            report.check(
                error_ok && projects_ok,
                "docker_compose_list",
                format!("projects={} error={:?}", r.projects.len(), r.error),
            );
        }
        Err(e) => report.check(false, "docker_compose_list", e),
    }
    match parsed!(
        "docker.compose.action",
        json!({"project": "panel-probe-nonexistent", "action": "up"}),
        ComposeActionResponse
    )
    .await
    {
        Ok(r) => report.check(
            !r.ok && !r.message.is_empty(),
            "docker_compose_action_graceful",
            format!("ok={} message={}", r.ok, r.message),
        ),
        Err(e) => report.check(false, "docker_compose_action_graceful", e),
    }
    match call(
        &rpc,
        "docker.container.logs",
        json!({"id": "trihelm-demo", "tail": 20}),
    )
    .await
    {
        Ok(v) => {
            let logs = v["logs"].as_str().unwrap_or_default();
            report.check(
                logs.contains("trihelm demo tick"),
                "docker_logs",
                format!("{} chars", logs.len()),
            );
        }
        Err(e) => report.check(false, "docker_logs", e),
    }
    let stop_ok = call(
        &rpc,
        "docker.container.action",
        json!({"id": "trihelm-idle", "action": "stop"}),
    )
    .await;
    match stop_ok {
        Ok(v) => match serde_json::from_value::<OpsActionResponse>(v) {
            Ok(r) => report.check(r.ok && !r.message.is_empty(), "docker_stop", r.message),
            Err(e) => report.check(false, "docker_stop", e),
        },
        Err(e) => report.check(false, "docker_stop", e),
    }
    match call(&rpc, "docker.containers.list", Value::Null).await {
        Ok(v) => match serde_json::from_value::<ContainersResponse>(v) {
            Ok(r) => {
                let state = r
                    .containers
                    .iter()
                    .find(|c| c.name == "trihelm-idle")
                    .map(|c| c.state.clone());
                report.check(
                    state.as_deref() == Some("exited"),
                    "docker_stopped_state",
                    format!("state={state:?}"),
                );
            }
            Err(e) => report.check(false, "docker_stopped_state", e),
        },
        Err(e) => report.check(false, "docker_stopped_state", e),
    }
    match call(
        &rpc,
        "docker.container.action",
        json!({"id": "trihelm-idle", "action": "start"}),
    )
    .await
    {
        Ok(v) => match serde_json::from_value::<OpsActionResponse>(v) {
            Ok(r) => report.check(r.ok && !r.message.is_empty(), "docker_start", r.message),
            Err(e) => report.check(false, "docker_start", e),
        },
        Err(e) => report.check(false, "docker_start", e),
    }
    match call(&rpc, "docker.containers.list", Value::Null).await {
        Ok(v) => match serde_json::from_value::<ContainersResponse>(v) {
            Ok(r) => {
                let state = r
                    .containers
                    .iter()
                    .find(|c| c.name == "trihelm-idle")
                    .map(|c| c.state.clone());
                report.check(
                    state.as_deref() == Some("running"),
                    "docker_started_state",
                    format!("state={state:?}"),
                );
            }
            Err(e) => report.check(false, "docker_started_state", e),
        },
        Err(e) => report.check(false, "docker_started_state", e),
    }

    // Network.
    match call(&rpc, "net.interfaces.list", Value::Null).await {
        Ok(v) => match serde_json::from_value::<InterfacesResponse>(v) {
            Ok(r) => {
                let names: Vec<&str> = r.interfaces.iter().map(|i| i.name.as_str()).collect();
                report.check(
                    r.interfaces
                        .iter()
                        .any(|i| i.name == "enp0s2" && !i.addrs.is_empty()),
                    "net_interfaces",
                    format!("{names:?}"),
                );
            }
            Err(e) => report.check(false, "net_interfaces", e),
        },
        Err(e) => report.check(false, "net_interfaces", e),
    }
    match call(&rpc, "net.ports.list", Value::Null).await {
        Ok(v) => match serde_json::from_value::<PortsResponse>(v) {
            Ok(r) => report.check(
                r.ports.iter().any(|p| p.port == 9443),
                "net_ports",
                format!(
                    "{} ports, 9443={}",
                    r.ports.len(),
                    r.ports.iter().any(|p| p.port == 9443)
                ),
            ),
            Err(e) => report.check(false, "net_ports", e),
        },
        Err(e) => report.check(false, "net_ports", e),
    }
    match call(&rpc, "net.connections.list", Value::Null).await {
        Ok(v) => match serde_json::from_value::<ConnectionsResponse>(v) {
            Ok(r) => report.check(
                r.connections
                    .iter()
                    .any(|c| c.local_port == 9443 || c.remote_port == 9443),
                "net_connections",
                format!("{} connections", r.connections.len()),
            ),
            Err(e) => report.check(false, "net_connections", e),
        },
        Err(e) => report.check(false, "net_connections", e),
    }

    match parsed!("net.topology.get", Value::Null, TopologyResponse).await {
        Ok(r) => report.check(
            r.generated_at_ms > 0
                && r.nodes.iter().any(|n| n.id == "host")
                && r.nodes.iter().any(|n| n.kind == "interface")
                && !r.edges.is_empty(),
            "net_topology",
            format!(
                "nodes={} edges={} warnings={}",
                r.nodes.len(),
                r.edges.len(),
                r.warnings.len()
            ),
        ),
        Err(e) => report.check(false, "net_topology", e),
    }
    match parsed!("net.routes.list", Value::Null, NetRoutesResponse).await {
        Ok(r) => report.check(
            !r.routes.is_empty() && r.routes.iter().all(|route| !route.interface.is_empty()),
            "net_routes",
            format!(
                "routes={} gateway={:?} dns={}",
                r.routes.len(),
                r.default_gateway,
                r.dns.servers.len()
            ),
        ),
        Err(e) => report.check(false, "net_routes", e),
    }
    match parsed!("net.ports.inventory", Value::Null, PortInventoryResponse).await {
        Ok(r) => report.check(
            r.ports.iter().any(|p| p.port == 9443) && r.ports.iter().all(|p| !p.proto.is_empty()),
            "net_ports_inventory",
            format!("ports={} warnings={}", r.ports.len(), r.warnings.len()),
        ),
        Err(e) => report.check(false, "net_ports_inventory", e),
    }

    // Files. The session was elevated once earlier; destructive operations below
    // stay within the probe's own unique paths and tracked trash ids.
    match parsed!("fs.list", json!({"path": "/home/admin"}), FsListResponse).await {
        Ok(r) => {
            let has_note = r.entries.iter().any(|e| e.name == "trihelm-lab-note.txt");
            let roots_ok = r.roots.iter().any(|root| root == "/home/admin");
            report.check(
                has_note && roots_ok,
                "fs_list_home",
                format!("{} entries roots={:?}", r.entries.len(), r.roots),
            );
        }
        Err(e) => report.check(false, "fs_list_home", e),
    }
    let note_content = "hello from the Linux lab VM\n";
    match call(
        &rpc,
        "fs.read",
        json!({"path": "/home/admin/trihelm-lab-note.txt"}),
    )
    .await
    {
        Ok(v) => report.check(
            v["content"].as_str() == Some(note_content),
            "fs_read_note",
            v["content"].as_str().unwrap_or("?").trim(),
        ),
        Err(e) => report.check(false, "fs_read_note", e),
    }
    match call(&rpc, "fs.list", json!({"path": "/var/lib/trihelm"})).await {
        Ok(v) => report.check(false, "fs_denied_panel_state", v),
        Err(e) => report.check(
            e.contains("закрыт") || e.contains("forbidden"),
            "fs_denied_panel_state",
            e,
        ),
    }

    let stamp = now_ms();
    let probe_prefix = format!("panel-probe-{}-{stamp}", std::process::id());
    let probe_dir = format!("{probe_prefix}-dir");
    let probe_dest = format!("{probe_prefix}-dest");
    let probe_dir_path = format!("/home/admin/{probe_dir}");
    let probe_dest_path = format!("/home/admin/{probe_dest}");
    let moved_target = format!("{probe_dest_path}/sub-renamed");
    let probe_file_path = format!("{probe_dest_path}/trihelm-lab-note.txt");
    let mut owned_trash: Vec<String> = Vec::new();
    match parsed!(
        "fs.mkdir",
        json!({"path": "/home/admin", "name": probe_dir}),
        FsEntryResponse
    )
    .await
    {
        Ok(r) => report.check(
            r.entry.kind == "dir" && r.entry.name == probe_dir,
            "fs_mkdir",
            r.entry.path,
        ),
        Err(e) => report.check(false, "fs_mkdir", e),
    }
    let mut files_ok = true;
    let mut files_detail = String::new();
    match parsed!(
        "fs.mkdir",
        json!({"path": probe_dir_path, "name": "sub"}),
        FsEntryResponse
    )
    .await
    {
        Ok(_) => match parsed!(
            "fs.rename",
            json!({"path": format!("{probe_dir_path}/sub"), "new_name": "sub-renamed"}),
            FsEntryResponse
        )
        .await
        {
            Ok(r) => {
                if r.entry.name == "sub-renamed" && r.entry.kind == "dir" {
                    files_detail.push_str("rename ok; ");
                } else {
                    files_ok = false;
                    files_detail.push_str("rename wrong entry; ");
                }
            }
            Err(e) => {
                files_ok = false;
                files_detail.push_str(&format!("rename: {e}; "));
            }
        },
        Err(e) => {
            files_ok = false;
            files_detail.push_str(&format!("nested mkdir: {e}; "));
        }
    }
    match parsed!(
        "fs.mkdir",
        json!({"path": "/home/admin", "name": probe_dest}),
        FsEntryResponse
    )
    .await
    {
        Ok(_) => match parsed!(
            "fs.move",
            json!({
                "paths": [format!("{probe_dir_path}/sub-renamed")],
                "dest_dir": probe_dest_path,
                "on_conflict": "fail"
            }),
            FsBatchResponse
        )
        .await
        {
            Ok(r) => {
                let target_ok = r.results.len() == 1
                    && r.results[0].target.as_deref() == Some(moved_target.as_str());
                if r.ok && target_ok {
                    files_detail.push_str("move ok; ");
                } else {
                    files_ok = false;
                    files_detail.push_str(&format!("move result: {r:?}; "));
                }
            }
            Err(e) => {
                files_ok = false;
                files_detail.push_str(&format!("move: {e}; "));
            }
        },
        Err(e) => {
            files_ok = false;
            files_detail.push_str(&format!("dest mkdir: {e}; "));
        }
    }
    match parsed!(
        "fs.copy",
        json!({
            "paths": ["/home/admin/trihelm-lab-note.txt"],
            "dest_dir": probe_dest_path
        }),
        FsBatchResponse
    )
    .await
    {
        Ok(r)
            if r.ok
                && r.results.len() == 1
                && r.results[0].target.as_deref() == Some(probe_file_path.as_str()) =>
        {
            files_detail.push_str("copy file ok; ");
        }
        Ok(r) => {
            files_ok = false;
            files_detail.push_str(&format!("copy result: {r:?}; "));
        }
        Err(e) => {
            files_ok = false;
            files_detail.push_str(&format!("copy: {e}; "));
        }
    }
    match parsed!(
        "fs.search",
        json!({"root": "/home/admin", "query": "panel-probe", "limit": 50}),
        FsSearchResponse
    )
    .await
    {
        Ok(r) => {
            let found_dir = r.entries.iter().any(|e| e.path == probe_dir_path);
            let found_dest = r.entries.iter().any(|e| e.path == probe_dest_path);
            if found_dir && found_dest {
                files_detail.push_str(&format!("search={}; ", r.entries.len()));
            } else {
                files_ok = false;
                files_detail.push_str(&format!("search missing temp dirs: {r:?}; "));
            }
        }
        Err(e) => {
            files_ok = false;
            files_detail.push_str(&format!("search: {e}; "));
        }
    }

    // Probe-owned file delete -> trash metadata -> restore -> delete again -> purge.
    match parsed!(
        "fs.delete",
        json!({"path": probe_file_path}),
        FsDeleteResponse
    )
    .await
    {
        Ok(r) if r.ok && r.trash_id.is_some() => {
            let id = r.trash_id.unwrap_or_default();
            owned_trash.push(id.clone());
            match parsed!("fs.trash.list", Value::Null, TrashListResponse).await {
                Ok(list) => match list.entries.iter().find(|e| e.id == id) {
                    Some(item)
                        if item.original_path == probe_file_path
                            && item.kind == "file"
                            && item.size == note_content.len() as u64
                            && item.deleted_at_ms > 0 =>
                    {
                        files_detail.push_str("file trash listed; ");
                    }
                    other => {
                        files_ok = false;
                        files_detail.push_str(&format!("file trash metadata: {other:?}; "));
                    }
                },
                Err(e) => {
                    files_ok = false;
                    files_detail.push_str(&format!("file trash list: {e}; "));
                }
            }
            match parsed!("fs.trash.restore", json!({"id": id}), FsEntryResponse).await {
                Ok(r) if r.entry.path == probe_file_path => {
                    files_detail.push_str("file restore ok; ");
                }
                Ok(r) => {
                    files_ok = false;
                    files_detail.push_str(&format!("file restore path: {}; ", r.entry.path));
                }
                Err(e) => {
                    files_ok = false;
                    files_detail.push_str(&format!("file restore: {e}; "));
                }
            }
            match call(&rpc, "fs.read", json!({"path": probe_file_path})).await {
                Ok(v) if v["content"].as_str() == Some(note_content) => {
                    files_detail.push_str("file restore read ok; ");
                }
                Ok(v) => {
                    files_ok = false;
                    files_detail.push_str(&format!("file restore read mismatch: {v}; "));
                }
                Err(e) => {
                    files_ok = false;
                    files_detail.push_str(&format!("file restore read: {e}; "));
                }
            }
            match parsed!(
                "fs.delete",
                json!({"path": probe_file_path}),
                FsDeleteResponse
            )
            .await
            {
                Ok(r) if r.ok && r.trash_id.is_some() => {
                    let id2 = r.trash_id.unwrap_or_default();
                    owned_trash.push(id2.clone());
                    match delete_owned_trash(&rpc, &id2).await {
                        Ok(()) => files_detail.push_str("file trash delete ok; "),
                        Err(e) => {
                            files_ok = false;
                            files_detail.push_str(&format!("{e}; "));
                        }
                    }
                }
                Ok(r) => {
                    files_ok = false;
                    files_detail.push_str(&format!("file delete again: {r:?}; "));
                }
                Err(e) => {
                    files_ok = false;
                    files_detail.push_str(&format!("file delete again: {e}; "));
                }
            }
        }
        Ok(r) => {
            files_ok = false;
            files_detail.push_str(&format!("file delete missing trash id: {r:?}; "));
        }
        Err(e) => {
            files_ok = false;
            files_detail.push_str(&format!("file delete: {e}; "));
        }
    }

    // Probe-owned directory delete -> trash metadata -> restore -> delete again -> purge.
    let mut dir_trash_id = String::new();
    match parsed!("fs.delete", json!({"path": moved_target}), FsDeleteResponse).await {
        Ok(r) => {
            if r.ok && r.trash_id.is_some() {
                dir_trash_id = r.trash_id.unwrap_or_default();
                owned_trash.push(dir_trash_id.clone());
            } else {
                files_ok = false;
                files_detail.push_str("delete missing trash id; ");
            }
        }
        Err(e) => {
            files_ok = false;
            files_detail.push_str(&format!("delete: {e}; "));
        }
    }
    if !dir_trash_id.is_empty() {
        match parsed!("fs.trash.list", Value::Null, TrashListResponse).await {
            Ok(list) => match list.entries.iter().find(|e| e.id == dir_trash_id) {
                Some(item)
                    if item.original_path == moved_target
                        && item.kind == "dir"
                        && item.deleted_at_ms > 0 =>
                {
                    files_detail.push_str("dir trash listed; ");
                }
                other => {
                    files_ok = false;
                    files_detail.push_str(&format!("dir trash metadata: {other:?}; "));
                }
            },
            Err(e) => {
                files_ok = false;
                files_detail.push_str(&format!("trash list: {e}; "));
            }
        }
        match parsed!(
            "fs.trash.restore",
            json!({"id": dir_trash_id}),
            FsEntryResponse
        )
        .await
        {
            Ok(r) => {
                if r.entry.path == moved_target {
                    files_detail.push_str("restore ok; ");
                } else {
                    files_ok = false;
                    files_detail.push_str(&format!("restore path: {}; ", r.entry.path));
                }
            }
            Err(e) => {
                files_ok = false;
                files_detail.push_str(&format!("restore: {e}; "));
            }
        }
        match parsed!("fs.delete", json!({"path": moved_target}), FsDeleteResponse).await {
            Ok(r) => match r.trash_id {
                Some(id) if r.ok => {
                    owned_trash.push(id.clone());
                    match delete_owned_trash(&rpc, &id).await {
                        Ok(()) => files_detail.push_str("dir trash delete ok; "),
                        Err(e) => {
                            files_ok = false;
                            files_detail.push_str(&format!("{e}; "));
                        }
                    }
                }
                _ => {
                    files_ok = false;
                    files_detail.push_str(&format!("delete again unexpected: {r:?}; "));
                }
            },
            Err(e) => {
                files_ok = false;
                files_detail.push_str(&format!("delete again: {e}; "));
            }
        }
    }

    for path in [&probe_dir_path, &probe_dest_path] {
        match parsed!("fs.delete", json!({"path": path}), FsDeleteResponse).await {
            Ok(r) if r.ok && r.trash_id.is_some() => {
                let id = r.trash_id.unwrap_or_default();
                owned_trash.push(id.clone());
                match delete_owned_trash(&rpc, &id).await {
                    Ok(()) => files_detail.push_str(&format!("cleanup trash {path} ok; ")),
                    Err(e) => {
                        files_ok = false;
                        files_detail.push_str(&format!("{e}; "));
                    }
                }
            }
            Ok(r) => {
                files_ok = false;
                files_detail.push_str(&format!("cleanup delete {path} unexpected: {r:?}; "));
            }
            Err(e) => {
                files_ok = false;
                files_detail.push_str(&format!("cleanup delete {path}: {e}; "));
            }
        }
    }
    match parsed!("fs.trash.list", Value::Null, TrashListResponse).await {
        Ok(list) => {
            let leftovers: Vec<_> = list
                .entries
                .iter()
                .filter(|e| {
                    owned_trash.iter().any(|id| id == &e.id)
                        || e.original_path == probe_dir_path
                        || e.original_path == probe_dest_path
                        || e.original_path == probe_file_path
                        || e.original_path.starts_with(&format!("{probe_dir_path}/"))
                        || e.original_path.starts_with(&format!("{probe_dest_path}/"))
                })
                .collect();
            if leftovers.is_empty() {
                files_detail.push_str("owned trash clean");
            } else {
                files_ok = false;
                files_detail.push_str(&format!("owned trash leftovers: {leftovers:?}; "));
            }
        }
        Err(e) => {
            files_ok = false;
            files_detail.push_str(&format!("trash final list: {e}; "));
        }
    }
    report.check(
        files_ok,
        "fs_ops_trash",
        files_detail.trim_end_matches("; "),
    );
    match parsed!("storage.disks.list", Value::Null, DisksResponse).await {
        Ok(r) => report.check(
            !r.mounts.is_empty()
                && r.mounts
                    .iter()
                    .any(|m| m.target == "/" && m.total_bytes > 0),
            "storage_disks",
            format!(
                "devices={} mounts={} warnings={}",
                r.devices.len(),
                r.mounts.len(),
                r.warnings.len()
            ),
        ),
        Err(e) => report.check(false, "storage_disks", e),
    }

    // Resources + monitor.
    match call(&rpc, "resources.summary.get", Value::Null).await {
        Ok(v) => match serde_json::from_value::<ResourcesResponse>(v) {
            Ok(r) => report.check(
                r.snapshot.mem.total > 0 && !r.top_cpu.is_empty() && !r.top_mem.is_empty(),
                "resources_summary",
                format!(
                    "mem={}/{} top_cpu={}",
                    r.snapshot.mem.used,
                    r.snapshot.mem.total,
                    r.top_cpu.len()
                ),
            ),
            Err(e) => report.check(false, "resources_summary", e),
        },
        Err(e) => report.check(false, "resources_summary", e),
    }
    match call(
        &rpc,
        "monitor.history.get",
        json!({"range": "15m", "metrics": ["cpu.total", "mem.used_pct"]}),
    )
    .await
    {
        Ok(v) => {
            let points = v["series"][0]["points"]
                .as_array()
                .map(|p| p.len())
                .unwrap_or(0);
            report.check(points > 0, "monitor_history", format!("{points} points"));
        }
        Err(e) => report.check(false, "monitor_history", e),
    }

    // Devices + audit.
    match session.devices().await {
        Ok(devs) => report.check(
            devs.iter().any(|d| d.name == device_name),
            "devices",
            format!("{} active", devs.len()),
        ),
        Err(e) => report.check(false, "devices", e),
    }
    match call(&rpc, "audit.list", json!({"limit": 20})).await {
        Ok(v) => {
            let n = v["events"].as_array().map(|a| a.len()).unwrap_or(0);
            report.check(n > 0, "audit", format!("{n} events"));
        }
        Err(e) => report.check(false, "audit", e),
    }

    if logout {
        match session.logout().await {
            Ok(out) => report.check(
                out.server_revoked && out.local_cleared,
                "logout",
                format!(
                    "server_revoked={} local_cleared={} server_error={:?} local_error={:?}",
                    out.server_revoked, out.local_cleared, out.server_error, out.local_error
                ),
            ),
            Err(e) => report.check(false, "logout", e),
        }
    }

    println!(
        "PROBE_SUMMARY passed={} failed={}",
        report.passed,
        report.failures.len()
    );
    if !report.failures.is_empty() {
        eprintln!("PROBE_FAILED: {:?}", report.failures);
        std::process::exit(1);
    }
}
