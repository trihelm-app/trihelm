//! End-to-end client used by the two-container Docker test.
//! Simulates a second machine (the Windows client) talking to the agent over TLS.
#![allow(deprecated)]

use std::sync::Arc;
use std::time::Duration;

use ed25519_dalek::SigningKey;
use sha2::{Digest, Sha256};
use tokio::time::timeout;
use trihelm_agent::crypto::{TOTP_PERIOD_S, base32_decode, totp_code};
use trihelm_client_core::rpc::ConnectionState;
use trihelm_client_core::store::{MemoryStore, TokenStore};
use trihelm_client_core::terminal::TermEvent;
use trihelm_client_core::updater::{UpdateManifest, check_and_download, sign_manifest};
use trihelm_client_core::{ApiClient, ClientError, RpcClient, Session, TerminalClient};
use trihelm_protocol::*;

fn env(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| panic!("missing env {name}"))
}

fn checkpoint(name: &str) {
    println!("E2E_CHECK {name}");
}

fn rpc_error_code(err: &ClientError) -> Option<i32> {
    match err {
        ClientError::Rpc(e) => Some(e.code),
        _ => None,
    }
}

/// Elevate the session once using a fresh TOTP step derived from the shared secret.
async fn elevate(session: &Session, secret: &[u8]) {
    let step = now_ms() / 1000 / TOTP_PERIOD_S + 1;
    let code = totp_code(secret, step);
    let su = session
        .step_up(MfaMethod::Totp, &code)
        .await
        .expect("step-up");
    assert!(su.elevated_until > now_ms());
}

/// Wait for the agent to finish starting; only transport errors on the valid-pin
/// client are retried so a wrong-pin/TLS failure still fails immediately.
async fn wait_for_initial_info(api: &ApiClient) -> ServerInfo {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    loop {
        match api.info().await {
            Ok(info) => return info,
            Err(e @ (ClientError::Transport(_) | ClientError::Timeout)) => {
                if tokio::time::Instant::now() >= deadline {
                    panic!("info over pinned TLS: {e}");
                }
                tokio::time::sleep(Duration::from_millis(250)).await;
            }
            Err(e) => panic!("info over pinned TLS: {e}"),
        }
    }
}

#[tokio::main]
async fn main() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let url = env("TRIHELM_URL");
    let pin = env("TRIHELM_PIN");
    let password = env("TRIHELM_PASSWORD");
    let secret_b32 = env("TRIHELM_TOTP_SECRET");
    let updates_dir =
        std::env::var("TRIHELM_UPDATES_DIR").unwrap_or_else(|_| "/shared/updates".into());
    let secret = base32_decode(&secret_b32).expect("totp secret base32");
    let e2e_root = format!(
        "/home/admin/trihelm-e2e-{}-{}",
        std::process::id(),
        now_ms()
    );

    // 1. Public info over pinned TLS (bounded retry while the agent starts up).
    let api = Arc::new(ApiClient::new(&url, &pin).expect("api client"));
    let info = wait_for_initial_info(&api).await;
    let ids: Vec<&str> = info.modules.iter().map(|m| m.id.as_str()).collect();
    assert!(
        ids.contains(&"system") && ids.contains(&"terminal"),
        "modules: {ids:?}"
    );
    assert!(info.capabilities.monitor && info.capabilities.terminal);
    checkpoint("info_tls_pinned");

    // 2. Wrong pin must be rejected.
    let bad = ApiClient::new(&url, &"0".repeat(64)).unwrap();
    assert!(bad.info().await.is_err(), "wrong pin must fail TLS");
    checkpoint("wrong_pin_rejected");

    // 3. Password + TOTP login.
    let step = now_ms() / 1000 / TOTP_PERIOD_S;
    let code = totp_code(&secret, step);
    let store = Arc::new(MemoryStore::default());
    let session = Session::login(
        api.clone(),
        "e2e",
        store,
        &password,
        MfaMethod::Totp,
        &code,
        "E2E Windows Client",
    )
    .await
    .expect("login");
    assert_eq!(session.user().username, "admin");
    assert_eq!(session.device().name, "E2E Windows Client");
    checkpoint("login_totp");

    // 4. RPC: hello, monitor subscription, snapshot, processes, history.
    let rpc = RpcClient::connect(session.clone())
        .await
        .expect("rpc connect");
    let hello = rpc
        .request("core.hello", serde_json::json!(null))
        .await
        .unwrap();
    assert_eq!(hello["protocol"], 1);
    assert_eq!(rpc.current_state(), ConnectionState::Connected);
    let mut notes = rpc.notifications();
    rpc.subscribe(&["monitor"]).await.unwrap();
    let tick = timeout(Duration::from_secs(6), async {
        loop {
            let n = notes.recv().await.expect("notification channel");
            if n.method == "monitor.tick" {
                return n.params.unwrap();
            }
        }
    })
    .await
    .expect("monitor.tick");
    assert!(tick["mem"]["total"].as_u64().unwrap() > 0);
    assert!(!tick["cpu"]["cores_pct"].as_array().unwrap().is_empty());
    let snap = rpc
        .request("monitor.snapshot.get", serde_json::json!(null))
        .await
        .unwrap();
    assert!(snap["mem"]["total"].as_u64().unwrap() > 0);
    let procs = rpc
        .request(
            "monitor.processes.list",
            serde_json::json!({"limit": 10, "sort": "mem"}),
        )
        .await
        .unwrap();
    assert!(!procs["procs"].as_array().unwrap().is_empty());
    let hist = rpc
        .request(
            "monitor.history.get",
            serde_json::json!({"range": "15m", "metrics": ["cpu.total", "mem.used_pct"]}),
        )
        .await
        .unwrap();
    assert_eq!(hist["step"], "1s");
    assert!(!hist["series"][0]["points"].as_array().unwrap().is_empty());
    checkpoint("monitor_rpc_live");

    // 5. Terminal: create, attach, run a command, resize, close.
    let created = rpc
        .request(
            "terminal.sessions.create",
            serde_json::json!({"cols": 100, "rows": 30}),
        )
        .await
        .unwrap();
    let sid = created["session_id"].as_str().unwrap().to_string();
    let term = TerminalClient::connect(session.clone(), sid.clone(), None)
        .await
        .expect("terminal connect");
    let mut tev = term.events();
    loop {
        if let TermEvent::Meta { .. } = timeout(Duration::from_secs(5), tev.recv())
            .await
            .expect("terminal meta timeout")
            .unwrap()
        {
            break;
        }
    }
    let fixture_cmd = format!(
        "mkdir -p '{e2e_root}/src' '{e2e_root}/dest' && printf 'e2e-note\\n' > '{e2e_root}/src/note.txt' && printf 'second\\n' > '{e2e_root}/src/second.txt' && echo E2E_HELLO_$((40+2))\n"
    );
    term.send_input(fixture_cmd.into_bytes());
    let mut out = Vec::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(8);
    while !String::from_utf8_lossy(&out).contains("E2E_HELLO_42") {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if let TermEvent::Output(d) = timeout(remaining, tev.recv())
            .await
            .expect("terminal output timeout")
            .unwrap()
        {
            out.extend_from_slice(&d);
        }
    }
    term.resize(120, 36);
    term.close().await;
    let closed = rpc
        .request(
            "terminal.sessions.close",
            serde_json::json!({"session_id": sid}),
        )
        .await
        .unwrap();
    assert_eq!(closed["closed"], true);
    checkpoint("terminal_pty");

    // 5b. Phase 1 modules over RPC (agent container has no systemd/docker/helper).
    let fs_root = e2e_root.clone();
    let note = format!("{fs_root}/src/note.txt");
    let read_note: FsReadResponse = serde_json::from_value(
        rpc.request("fs.read", serde_json::json!({"path": note}))
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(read_note.content, "e2e-note\n");

    let newdir: FsEntryResponse = serde_json::from_value(
        rpc.request(
            "fs.mkdir",
            serde_json::json!({"path": fs_root, "name": "newdir"}),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    assert_eq!(newdir.entry.kind, "dir");
    let dup = rpc
        .request(
            "fs.mkdir",
            serde_json::json!({"path": fs_root, "name": "newdir"}),
        )
        .await
        .unwrap_err();
    assert_eq!(
        rpc_error_code(&dup),
        Some(ERR_ALREADY_EXISTS),
        "duplicate mkdir: {dup:?}"
    );

    let renamed: FsEntryResponse = serde_json::from_value(
        rpc.request(
            "fs.rename",
            serde_json::json!({
                "path": format!("{fs_root}/newdir"),
                "new_name": "renamed"
            }),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    assert_eq!(renamed.entry.name, "renamed");

    let dest = format!("{fs_root}/dest");
    let note_in_dest = format!("{dest}/note.txt");
    let copy1: FsBatchResponse = serde_json::from_value(
        rpc.request(
            "fs.copy",
            serde_json::json!({"paths": [note], "dest_dir": dest}),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    assert!(copy1.ok, "copy1: {copy1:?}");
    assert_eq!(
        copy1.results[0].target.as_deref(),
        Some(note_in_dest.as_str())
    );
    let copy_fail: FsBatchResponse = serde_json::from_value(
        rpc.request(
            "fs.copy",
            serde_json::json!({"paths": [note], "dest_dir": dest, "on_conflict": "fail"}),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    assert!(!copy_fail.ok);
    assert!(copy_fail.results[0].error.is_some());
    assert!(copy_fail.results[0].target.is_none());
    let copy_keep: FsBatchResponse = serde_json::from_value(
        rpc.request(
            "fs.copy",
            serde_json::json!({"paths": [note], "dest_dir": dest, "on_conflict": "keep_both"}),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    assert!(copy_keep.ok, "copy keep_both: {copy_keep:?}");
    let kept_target = copy_keep.results[0]
        .target
        .clone()
        .expect("keep_both target");
    assert!(
        kept_target.ends_with("/note (2).txt"),
        "unexpected keep_both target: {kept_target}"
    );
    let kept_read: FsReadResponse = serde_json::from_value(
        rpc.request("fs.read", serde_json::json!({"path": kept_target}))
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(kept_read.content, "e2e-note\n");

    let second = format!("{fs_root}/src/second.txt");
    let copy_second: FsBatchResponse = serde_json::from_value(
        rpc.request(
            "fs.copy",
            serde_json::json!({"paths": [second], "dest_dir": dest}),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    assert!(copy_second.ok);
    let move_keep: FsBatchResponse = serde_json::from_value(
        rpc.request(
            "fs.move",
            serde_json::json!({"paths": [second], "dest_dir": dest, "on_conflict": "keep_both"}),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    assert!(move_keep.ok, "move keep_both: {move_keep:?}");
    let second_target = move_keep.results[0].target.clone().expect("move target");
    assert!(
        second_target.ends_with("/second (2).txt"),
        "unexpected move target: {second_target}"
    );
    let src_after_move: FsListResponse = serde_json::from_value(
        rpc.request(
            "fs.list",
            serde_json::json!({"path": format!("{fs_root}/src")}),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    assert_eq!(src_after_move.entries.len(), 1);
    assert_eq!(src_after_move.entries[0].name, "note.txt");
    assert!(
        !src_after_move.roots.is_empty(),
        "fs.list must report configured roots: {:?}",
        src_after_move.roots
    );

    let move_fail: FsBatchResponse = serde_json::from_value(
        rpc.request(
            "fs.move",
            serde_json::json!({"paths": [note], "dest_dir": dest, "on_conflict": "fail"}),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    assert!(!move_fail.ok);
    assert!(move_fail.results[0].error.is_some());
    // Destructive and overwrite operations must require step-up before elevation.
    let victim = format!("{dest}/note (2).txt");
    for (method, params) in [
        (
            "fs.move",
            serde_json::json!({"paths": [note], "dest_dir": dest, "on_conflict": "overwrite"}),
        ),
        (
            "fs.copy",
            serde_json::json!({"paths": [note], "dest_dir": dest, "on_conflict": "overwrite"}),
        ),
        ("fs.delete", serde_json::json!({"path": victim})),
        (
            "fs.trash.delete",
            serde_json::json!({"id": "e2e-unowned-trash"}),
        ),
        ("fs.trash.empty", serde_json::json!(null)),
    ] {
        let err = rpc.request(method, params).await.unwrap_err();
        assert_eq!(
            rpc_error_code(&err),
            Some(ERR_STEP_UP_REQUIRED),
            "{method} must require step-up: {err:?}"
        );
    }
    let victim_still: FsReadResponse = serde_json::from_value(
        rpc.request("fs.read", serde_json::json!({"path": victim}))
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(victim_still.content, "e2e-note\n");
    let note_still: FsReadResponse = serde_json::from_value(
        rpc.request("fs.read", serde_json::json!({"path": note}))
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(note_still.content, "e2e-note\n");
    checkpoint("phase1_files_step_up_gates");

    let search_limited: FsSearchResponse = serde_json::from_value(
        rpc.request(
            "fs.search",
            serde_json::json!({"root": fs_root, "query": "NOTE", "limit": 1}),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    assert_eq!(search_limited.entries.len(), 1);
    assert!(search_limited.truncated);
    let search_all: FsSearchResponse = serde_json::from_value(
        rpc.request(
            "fs.search",
            serde_json::json!({"root": fs_root, "query": "note", "limit": 100}),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    assert!(search_all.entries.iter().any(|e| e.name == "note.txt"));
    assert!(search_all.entries.iter().any(|e| e.name == "note (2).txt"));

    let disks: DisksResponse = serde_json::from_value(
        rpc.request("storage.disks.list", serde_json::json!(null))
            .await
            .unwrap(),
    )
    .unwrap();
    assert!(!disks.mounts.is_empty(), "expected mounted filesystems");
    assert!(
        disks
            .mounts
            .iter()
            .any(|m| m.target == "/" && m.total_bytes > 0),
        "root mount missing: {:?}",
        disks.mounts
    );

    for (method, params, expected) in [
        (
            "fs.read",
            serde_json::json!({"path": "/var/lib/trihelm/master.key"}),
            ERR_FORBIDDEN,
        ),
        (
            "fs.mkdir",
            serde_json::json!({"path": "/etc", "name": "trihelm-e2e"}),
            ERR_FORBIDDEN,
        ),
        (
            "fs.list",
            serde_json::json!({"path": "relative"}),
            ERR_INVALID_PARAMS,
        ),
        (
            "fs.mkdir",
            serde_json::json!({"path": fs_root, "name": "../escape"}),
            ERR_INVALID_PARAMS,
        ),
        (
            "fs.rename",
            serde_json::json!({"path": format!("{fs_root}/renamed"), "new_name": "a/b"}),
            ERR_INVALID_PARAMS,
        ),
    ] {
        let err = rpc.request(method, params).await.unwrap_err();
        assert_eq!(
            rpc_error_code(&err),
            Some(expected),
            "{method} should be rejected cleanly, got {err:?}"
        );
    }

    let containers: ContainersResponse = serde_json::from_value(
        rpc.request("docker.containers.list", serde_json::json!(null))
            .await
            .unwrap(),
    )
    .unwrap();
    assert!(!containers.available);
    assert!(containers.containers.is_empty());
    assert!(
        containers
            .error
            .as_deref()
            .is_some_and(|e| e.contains("Docker")),
        "docker unavailable error: {:?}",
        containers.error
    );
    for (method, params) in [
        (
            "docker.container.get",
            serde_json::json!({"id": "bad id;rm"}),
        ),
        (
            "docker.container.stats",
            serde_json::json!({"id": "bad id;rm"}),
        ),
        (
            "docker.container.logs",
            serde_json::json!({"id": "bad id;rm", "tail": 5}),
        ),
    ] {
        let err = rpc.request(method, params).await.unwrap_err();
        assert_eq!(
            rpc_error_code(&err),
            Some(ERR_INVALID_PARAMS),
            "{method}: {err:?}"
        );
    }
    for method in ["docker.container.get", "docker.container.stats"] {
        let err = rpc
            .request(method, serde_json::json!({"id": "trihelm-demo"}))
            .await
            .unwrap_err();
        assert_eq!(
            rpc_error_code(&err),
            Some(ERR_INTERNAL),
            "{method}: {err:?}"
        );
        assert!(
            err.message().contains("Docker"),
            "{method} should explain missing Docker: {}",
            err.message()
        );
    }
    let compose_list: ComposeListResponse = serde_json::from_value(
        rpc.request("docker.compose.list", serde_json::json!(null))
            .await
            .unwrap(),
    )
    .unwrap();
    assert!(compose_list.projects.is_empty());
    assert!(
        compose_list
            .error
            .as_deref()
            .is_some_and(|e| e.contains("Docker")),
        "compose unavailable error: {:?}",
        compose_list.error
    );

    let topo: TopologyResponse = serde_json::from_value(
        rpc.request("net.topology.get", serde_json::json!(null))
            .await
            .unwrap(),
    )
    .unwrap();
    assert!(topo.generated_at_ms > 0);
    assert!(
        topo.nodes
            .iter()
            .any(|n| n.id == "host" && n.kind == "host")
    );
    assert!(topo.nodes.iter().any(|n| n.kind == "interface"));
    assert!(!topo.edges.is_empty());
    let routes: NetRoutesResponse = serde_json::from_value(
        rpc.request("net.routes.list", serde_json::json!(null))
            .await
            .unwrap(),
    )
    .unwrap();
    assert!(!routes.routes.is_empty());
    assert!(
        routes
            .dns
            .servers
            .iter()
            .any(|s| s.parse::<std::net::IpAddr>().is_ok())
    );
    let inventory: PortInventoryResponse = serde_json::from_value(
        rpc.request("net.ports.inventory", serde_json::json!(null))
            .await
            .unwrap(),
    )
    .unwrap();
    assert!(
        inventory.ports.iter().any(|p| p.port == 9443),
        "agent listener 9443 missing from inventory"
    );
    assert!(inventory.ports.iter().all(|p| !p.proto.is_empty()));
    assert!(
        inventory
            .ports
            .iter()
            .all(|p| { matches!(p.scope.as_str(), "loopback" | "any" | "lan" | "unknown") })
    );

    let svcs: ServicesResponse = serde_json::from_value(
        rpc.request("services.list", serde_json::json!({"scope": "user"}))
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(svcs.scope, "user");
    assert!(
        svcs.error.is_some(),
        "expected systemctl unavailable in agent container: {:?}",
        svcs.error
    );
    let show_bad = rpc
        .request(
            "services.show",
            serde_json::json!({"name": "bad name; rm", "scope": "user"}),
        )
        .await
        .unwrap_err();
    assert_eq!(rpc_error_code(&show_bad), Some(ERR_INVALID_PARAMS));
    let show = rpc
        .request(
            "services.show",
            serde_json::json!({"name": "trihelm-test.service", "scope": "user"}),
        )
        .await
        .unwrap_err();
    assert_eq!(rpc_error_code(&show), Some(ERR_INTERNAL));
    assert!(
        show.message().contains("systemctl"),
        "show should explain missing systemd: {}",
        show.message()
    );
    let bad_action = rpc
        .request(
            "services.action",
            serde_json::json!({"scope": "system", "name": "ssh.service", "action": "mask"}),
        )
        .await
        .unwrap_err();
    assert_eq!(rpc_error_code(&bad_action), Some(ERR_INVALID_PARAMS));
    let bad_priority = rpc
        .request(
            "services.logs",
            serde_json::json!({"scope": "user", "name": "trihelm-test.service", "priority": "warn"}),
        )
        .await
        .unwrap_err();
    assert_eq!(rpc_error_code(&bad_priority), Some(ERR_INVALID_PARAMS));
    let bad_since = rpc
        .request(
            "services.logs",
            serde_json::json!({"scope": "user", "name": "trihelm-test.service", "since": "a\nb"}),
        )
        .await
        .unwrap_err();
    assert_eq!(rpc_error_code(&bad_since), Some(ERR_INVALID_PARAMS));

    checkpoint("ops_modules_rpc");

    // 5c. Phase 2: SSH profiles and firewall validation without helper/nft.
    let initial_profiles: SshProfileListResponse = serde_json::from_value(
        rpc.request("terminal.profiles.list", serde_json::json!(null))
            .await
            .unwrap(),
    )
    .unwrap();
    assert!(
        initial_profiles
            .profiles
            .iter()
            .all(|p| !p.id.is_empty() && !p.name.is_empty() && !p.host.is_empty()),
        "existing SSH profiles must be structurally valid: {:?}",
        initial_profiles.profiles
    );
    for params in [
        serde_json::json!({"name": "", "host": "server", "port": 22, "user": "admin"}),
        serde_json::json!({"name": "bad\nname", "host": "server", "port": 22, "user": "admin"}),
        serde_json::json!({"name": "E2E", "host": "bad host", "port": 22, "user": "admin"}),
        serde_json::json!({"name": "E2E", "host": "999.1.1.1", "port": 22, "user": "admin"}),
        serde_json::json!({"name": "E2E", "host": "server", "port": 0, "user": "admin"}),
        serde_json::json!({"name": "E2E", "host": "server", "port": 22, "user": "-root"}),
        serde_json::json!({"name": "E2E", "host": "server", "port": 22, "user": "admin", "key_path": "relative/key"}),
        serde_json::json!({"name": "E2E", "host": "server", "port": 22, "user": "admin", "key_path": "/tmp/a;b"}),
        serde_json::json!({"name": "E2E", "host": "server", "port": 22, "user": "admin", "key_path": "/tmp/trihelm-e2e-missing-key"}),
    ] {
        let err = rpc
            .request("terminal.profiles.create", params.clone())
            .await
            .unwrap_err();
        assert_eq!(
            rpc_error_code(&err),
            Some(ERR_INVALID_PARAMS),
            "profile create must reject {params}: {err:?}"
        );
    }
    let profile_name = format!("E2E SSH {}", now_ms());
    let profile: SshProfile = serde_json::from_value(
        rpc.request(
            "terminal.profiles.create",
            serde_json::json!({
                "name": profile_name,
                "host": "server.lan",
                "port": 2222,
                "user": "admin"
            }),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    assert_eq!(profile.name, profile_name);
    assert_eq!(profile.host, "server.lan");
    assert_eq!(profile.port, 2222);
    assert_eq!(profile.user, "admin");
    assert!(profile.key_path.is_none());
    assert!(profile.created_at_ms > 0);
    let listed_profiles: SshProfileListResponse = serde_json::from_value(
        rpc.request("terminal.profiles.list", serde_json::json!(null))
            .await
            .unwrap(),
    )
    .unwrap();
    assert!(
        listed_profiles
            .profiles
            .iter()
            .any(|p| p.id == profile.id && p.name == profile.name),
        "created profile missing from list: {:?}",
        listed_profiles.profiles
    );
    for bad_profile in ["missing-profile", "../escape", ""] {
        let err = rpc
            .request(
                "terminal.sessions.create",
                serde_json::json!({"cols": 80, "rows": 24, "ssh_profile": bad_profile}),
            )
            .await
            .unwrap_err();
        assert_eq!(
            rpc_error_code(&err),
            Some(ERR_INVALID_PARAMS),
            "invalid ssh_profile {bad_profile:?}: {err:?}"
        );
    }
    for bad_id in ["bad id", "", "../escape"] {
        let err = rpc
            .request(
                "terminal.profiles.delete",
                serde_json::json!({"id": bad_id}),
            )
            .await
            .unwrap_err();
        assert_eq!(rpc_error_code(&err), Some(ERR_INVALID_PARAMS));
    }
    let deleted_profile: SshProfileDeleteResponse = serde_json::from_value(
        rpc.request(
            "terminal.profiles.delete",
            serde_json::json!({"id": profile.id}),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    assert!(deleted_profile.deleted);
    let delete_again = rpc
        .request(
            "terminal.profiles.delete",
            serde_json::json!({"id": profile.id}),
        )
        .await
        .unwrap_err();
    assert_eq!(rpc_error_code(&delete_again), Some(ERR_NOT_FOUND));
    let profiles_after: SshProfileListResponse = serde_json::from_value(
        rpc.request("terminal.profiles.list", serde_json::json!(null))
            .await
            .unwrap(),
    )
    .unwrap();
    assert!(
        !profiles_after.profiles.iter().any(|p| p.id == profile.id),
        "deleted profile still listed: {:?}",
        profiles_after.profiles
    );

    let fw_status: FirewallStatusResponse = serde_json::from_value(
        rpc.request("firewall.status", serde_json::json!(null))
            .await
            .unwrap(),
    )
    .unwrap();
    assert!(
        fw_status.pending.is_none(),
        "unexpected pending firewall transaction before test: {:?}",
        fw_status.pending
    );
    let fw_empty: FirewallPreviewResponse = serde_json::from_value(
        rpc.request("firewall.preview", serde_json::json!({"rules": []}))
            .await
            .unwrap(),
    )
    .unwrap();
    assert!(fw_empty.protected_ok);
    assert!(!fw_empty.warnings.is_empty());
    for needle in [
        "# managed-by:trihelm",
        "table inet trihelm",
        "chain pre_guard",
        "chain input",
        "policy accept",
        "trihelm:protected",
    ] {
        assert!(
            fw_empty.ruleset.contains(needle),
            "ruleset missing {needle}: {}",
            fw_empty.ruleset
        );
    }
    assert!(!fw_empty.ruleset.contains("flush ruleset"));
    assert!(!fw_empty.ruleset.contains("policy drop"));

    let fw_rules = serde_json::json!([
        {"id": "alt-https", "action": "block", "proto": "tcp", "port": 8443},
        {"id": "db-admin", "action": "restrict", "proto": "tcp", "port": 2222, "sources": ["192.0.2.0/24"]},
        {"id": "mdns", "action": "block", "proto": "udp", "port": 5353}
    ]);
    let fw_preview: FirewallPreviewResponse = serde_json::from_value(
        rpc.request("firewall.preview", serde_json::json!({"rules": fw_rules}))
            .await
            .unwrap(),
    )
    .unwrap();
    assert!(fw_preview.protected_ok);
    assert!(fw_preview.ruleset.contains("tcp dport 8443 counter drop"));
    assert!(
        fw_preview
            .ruleset
            .contains("ip saddr != { 192.0.2.0/24 } tcp dport 2222 counter drop")
    );
    assert!(
        fw_preview
            .ruleset
            .contains("meta nfproto ipv6 tcp dport 2222 counter drop")
    );
    for (label, rules) in [
        (
            "bad id",
            serde_json::json!([{"id": "bad id", "action": "block", "proto": "tcp", "port": 8080}]),
        ),
        (
            "bad proto",
            serde_json::json!([{"id": "a", "action": "block", "proto": "icmp", "port": 8080}]),
        ),
        (
            "port zero",
            serde_json::json!([{"id": "a", "action": "block", "proto": "tcp", "port": 0}]),
        ),
        (
            "duplicate id",
            serde_json::json!([
                {"id": "dup", "action": "block", "proto": "tcp", "port": 8080},
                {"id": "dup", "action": "block", "proto": "tcp", "port": 8081}
            ]),
        ),
        (
            "duplicate port",
            serde_json::json!([
                {"id": "a", "action": "block", "proto": "tcp", "port": 8080},
                {"id": "b", "action": "block", "proto": "tcp", "port": 8080}
            ]),
        ),
        (
            "block with sources",
            serde_json::json!([{"id": "a", "action": "block", "proto": "tcp", "port": 8080, "sources": ["192.0.2.5"]}]),
        ),
        (
            "restrict without sources",
            serde_json::json!([{"id": "a", "action": "restrict", "proto": "tcp", "port": 8080, "sources": []}]),
        ),
        (
            "bad cidr",
            serde_json::json!([{"id": "a", "action": "restrict", "proto": "tcp", "port": 8080, "sources": ["10.0.0.0/33"]}]),
        ),
    ] {
        let err = rpc
            .request("firewall.preview", serde_json::json!({"rules": rules}))
            .await
            .unwrap_err();
        assert_eq!(
            rpc_error_code(&err),
            Some(ERR_INVALID_PARAMS),
            "firewall preview must reject {label}: {err:?}"
        );
    }
    for port in [22u16, 9443, 8787, 8788] {
        let err = rpc
            .request(
                "firewall.preview",
                serde_json::json!({"rules": [
                    {"id": "protected", "action": "block", "proto": "tcp", "port": port}
                ]}),
            )
            .await
            .unwrap_err();
        assert_eq!(rpc_error_code(&err), Some(ERR_INVALID_PARAMS));
        assert!(err.message().contains("защищён"), "{err}");
    }
    let fw_apply_step = rpc
        .request("firewall.apply", serde_json::json!({"rules": fw_rules}))
        .await
        .unwrap_err();
    assert_eq!(
        rpc_error_code(&fw_apply_step),
        Some(ERR_STEP_UP_REQUIRED),
        "firewall.apply must require step-up: {fw_apply_step:?}"
    );
    let fw_confirm_step = rpc
        .request("firewall.confirm", serde_json::json!({"tx_id": "x"}))
        .await
        .unwrap_err();
    assert_eq!(
        rpc_error_code(&fw_confirm_step),
        Some(ERR_STEP_UP_REQUIRED),
        "firewall.confirm must require step-up: {fw_confirm_step:?}"
    );
    let fw_cancel_empty = rpc
        .request("firewall.cancel", serde_json::json!({"tx_id": ""}))
        .await
        .unwrap_err();
    assert_eq!(rpc_error_code(&fw_cancel_empty), Some(ERR_INVALID_PARAMS));
    checkpoint("phase2_ssh_profiles_firewall_validation");

    // 6. Step-up, pairing, refresh rotation and reuse detection.
    let svc_step = rpc
        .request(
            "services.action",
            serde_json::json!({"scope": "system", "name": "ssh.service", "action": "restart"}),
        )
        .await
        .unwrap_err();
    assert_eq!(
        rpc_error_code(&svc_step),
        Some(ERR_STEP_UP_REQUIRED),
        "system service action must require step-up: {svc_step:?}"
    );
    let compose_step = rpc
        .request(
            "docker.compose.action",
            serde_json::json!({"project": "trihelm-e2e-none", "action": "up"}),
        )
        .await
        .unwrap_err();
    assert_eq!(
        rpc_error_code(&compose_step),
        Some(ERR_STEP_UP_REQUIRED),
        "compose.action must require step-up: {compose_step:?}"
    );
    let err = session.pair_start().await.unwrap_err();
    assert!(
        err.is_step_up_required(),
        "pair_start must require step-up: {err:?}"
    );
    elevate(&session, &secret).await;
    // Elevated file/trash operations, cleaned up using only test-owned ids.
    let move_overwrite: FsBatchResponse = serde_json::from_value(
        rpc.request(
            "fs.move",
            serde_json::json!({"paths": [note], "dest_dir": dest, "on_conflict": "overwrite"}),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    assert!(move_overwrite.ok, "move overwrite: {move_overwrite:?}");
    assert_eq!(
        move_overwrite.results[0].target.as_deref(),
        Some(note_in_dest.as_str())
    );
    let mut owned_trash: Vec<String> = Vec::new();
    let deleted: FsDeleteResponse = serde_json::from_value(
        rpc.request("fs.delete", serde_json::json!({"path": victim}))
            .await
            .unwrap(),
    )
    .unwrap();
    assert!(deleted.ok && deleted.trashed_to.is_some());
    let trash_id = deleted.trash_id.expect("trash id");
    owned_trash.push(trash_id.clone());
    let trash_list: TrashListResponse = serde_json::from_value(
        rpc.request("fs.trash.list", serde_json::json!(null))
            .await
            .unwrap(),
    )
    .unwrap();
    let item = trash_list
        .entries
        .iter()
        .find(|e| e.id == trash_id)
        .expect("trash entry listed");
    assert_eq!(item.name, "note (2).txt");
    assert_eq!(item.original_path, victim);
    assert_eq!(item.kind, "file");
    assert_eq!(item.size, 9);
    assert!(item.deleted_at_ms > 0);
    let restored: FsEntryResponse = serde_json::from_value(
        rpc.request("fs.trash.restore", serde_json::json!({"id": trash_id}))
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(restored.entry.path, victim);
    let restored_read: FsReadResponse = serde_json::from_value(
        rpc.request("fs.read", serde_json::json!({"path": victim}))
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(restored_read.content, "e2e-note\n");
    let restore_again = rpc
        .request("fs.trash.restore", serde_json::json!({"id": trash_id}))
        .await
        .unwrap_err();
    assert_eq!(rpc_error_code(&restore_again), Some(ERR_NOT_FOUND));
    let deleted2: FsDeleteResponse = serde_json::from_value(
        rpc.request("fs.delete", serde_json::json!({"path": victim}))
            .await
            .unwrap(),
    )
    .unwrap();
    let id2 = deleted2.trash_id.expect("trash id 2");
    owned_trash.push(id2.clone());
    let trash_deleted = rpc
        .request("fs.trash.delete", serde_json::json!({"id": id2}))
        .await
        .unwrap();
    assert_eq!(trash_deleted["ok"], true);
    let deleted3: FsDeleteResponse = serde_json::from_value(
        rpc.request("fs.delete", serde_json::json!({"path": note_in_dest}))
            .await
            .unwrap(),
    )
    .unwrap();
    let id3 = deleted3.trash_id.expect("trash id 3");
    owned_trash.push(id3.clone());
    let trash_deleted3 = rpc
        .request("fs.trash.delete", serde_json::json!({"id": id3}))
        .await
        .unwrap();
    assert_eq!(trash_deleted3["ok"], true);
    let cleanup_del: FsDeleteResponse = serde_json::from_value(
        rpc.request("fs.delete", serde_json::json!({"path": fs_root}))
            .await
            .unwrap(),
    )
    .unwrap();
    let cleanup_id = cleanup_del.trash_id.expect("cleanup trash id");
    owned_trash.push(cleanup_id.clone());
    let cleanup = rpc
        .request("fs.trash.delete", serde_json::json!({"id": cleanup_id}))
        .await
        .unwrap();
    assert_eq!(cleanup["ok"], true);
    let trash_final: TrashListResponse = serde_json::from_value(
        rpc.request("fs.trash.list", serde_json::json!(null))
            .await
            .unwrap(),
    )
    .unwrap();
    assert!(
        !trash_final.entries.iter().any(|e| {
            owned_trash.iter().any(|id| id == &e.id)
                || e.original_path == fs_root
                || e.original_path.starts_with(&format!("{fs_root}/"))
        }),
        "test-owned trash entries remain: {:?}",
        trash_final.entries
    );
    checkpoint("phase1_files_elevated_trash");
    let svc_helper = rpc
        .request(
            "services.action",
            serde_json::json!({
                "scope": "system",
                "name": "panel-probe-missing.service",
                "action": "start"
            }),
        )
        .await
        .unwrap_err();
    assert_eq!(rpc_error_code(&svc_helper), Some(ERR_INTERNAL));
    assert!(
        svc_helper.message().contains("trihelm-helper недоступен"),
        "elevated system action must explain missing helper: {}",
        svc_helper.message()
    );
    let compose_bad_action = rpc
        .request(
            "docker.compose.action",
            serde_json::json!({"project": "trihelm-e2e-none", "action": "rm"}),
        )
        .await
        .unwrap_err();
    assert_eq!(
        rpc_error_code(&compose_bad_action),
        Some(ERR_INVALID_PARAMS)
    );
    let compose_bad_project = rpc
        .request(
            "docker.compose.action",
            serde_json::json!({"project": "bad;rm", "action": "up"}),
        )
        .await
        .unwrap_err();
    assert_eq!(
        rpc_error_code(&compose_bad_project),
        Some(ERR_INVALID_PARAMS)
    );
    let compose_ok: ComposeActionResponse = serde_json::from_value(
        rpc.request(
            "docker.compose.action",
            serde_json::json!({"project": "trihelm-e2e-none", "action": "up"}),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    assert!(!compose_ok.ok);
    assert!(!compose_ok.message.is_empty());

    // Elevated firewall validation still happens before helper/nft; no helper in this container.
    let fw_protected = rpc
        .request(
            "firewall.apply",
            serde_json::json!({"rules": [
                {"id": "panel", "action": "block", "proto": "tcp", "port": 9443}
            ]}),
        )
        .await
        .unwrap_err();
    assert_eq!(rpc_error_code(&fw_protected), Some(ERR_INVALID_PARAMS));
    assert!(fw_protected.message().contains("защищён"));
    let fw_apply = rpc
        .request("firewall.apply", serde_json::json!({"rules": fw_rules}))
        .await
        .unwrap_err();
    assert_eq!(
        rpc_error_code(&fw_apply),
        Some(ERR_INTERNAL),
        "{fw_apply:?}"
    );
    assert!(
        fw_apply.message().contains("trihelm-helper недоступен"),
        "apply without helper must explain it: {}",
        fw_apply.message()
    );
    let fw_after: FirewallStatusResponse = serde_json::from_value(
        rpc.request("firewall.status", serde_json::json!(null))
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        fw_after, fw_status,
        "failed apply without helper must leave firewall state unchanged"
    );
    let fw_confirm_empty = rpc
        .request("firewall.confirm", serde_json::json!({"tx_id": ""}))
        .await
        .unwrap_err();
    assert_eq!(rpc_error_code(&fw_confirm_empty), Some(ERR_INVALID_PARAMS));
    let fw_cancel_missing = rpc
        .request("firewall.cancel", serde_json::json!({"tx_id": "missing"}))
        .await
        .unwrap_err();
    assert_eq!(rpc_error_code(&fw_cancel_missing), Some(ERR_CONFLICT));
    checkpoint("phase2_firewall_elevated_validation");
    checkpoint("phase1_step_up");
    let ps = session.pair_start().await.expect("pair start");
    let store2 = Arc::new(MemoryStore::default());
    let session2 = Session::pair_with_code(
        api.clone(),
        "e2e-2",
        store2.clone(),
        &ps.code,
        "Second Device",
    )
    .await
    .expect("pair complete");
    assert_eq!(session2.device().name, "Second Device");
    let devs = session.devices().await.unwrap();
    assert!(devs.len() >= 2, "devices: {devs:?}");
    // Refresh rotation: the old refresh token is rejected on reuse and revokes the device family.
    let old_refresh = store2
        .load("e2e-2")
        .unwrap()
        .expect("stored refresh")
        .refresh_token;
    let rotated = api.refresh(&old_refresh).await.expect("refresh");
    assert_ne!(rotated.refresh_token, old_refresh);
    assert!(
        api.refresh(&old_refresh).await.is_err(),
        "refresh reuse must be rejected"
    );
    assert!(
        session2.devices().await.is_err(),
        "device family must be revoked after refresh reuse"
    );
    // Pair a third device and revoke it explicitly via the authenticated client.
    let ps3 = session.pair_start().await.expect("pair start 3");
    let session3 = Session::pair_with_code(
        api.clone(),
        "e2e-3",
        Arc::new(MemoryStore::default()),
        &ps3.code,
        "Third Device",
    )
    .await
    .expect("pair complete 3");
    let devs = session.devices().await.unwrap();
    let third_id = devs
        .iter()
        .find(|d| d.name == "Third Device")
        .map(|d| d.id.clone())
        .expect("third device listed");
    assert!(session.revoke_device(&third_id).await.unwrap());
    assert!(
        session3.devices().await.is_err(),
        "revoked device token must be rejected"
    );
    checkpoint("stepup_pairing_refresh_revoke");

    // 7. Updater: signed manifest + package served by the agent over TLS.
    let signing = SigningKey::from_bytes(&[42u8; 32]);
    let pk = hex::encode(signing.verifying_key().to_bytes());
    let pkg = b"e2e-update-package-payload".to_vec();
    std::fs::create_dir_all(&updates_dir).expect("updates dir");
    std::fs::write(format!("{updates_dir}/trihelm-0.2.0.bin"), &pkg).unwrap();
    let mut manifest = UpdateManifest {
        version: "0.2.0".into(),
        url: "/updates/trihelm-0.2.0.bin".into(),
        sha256: hex::encode(Sha256::digest(&pkg)),
        size: pkg.len() as u64,
        notes: "E2E update".into(),
        signature: String::new(),
    };
    sign_manifest(&mut manifest, &signing);
    std::fs::write(
        format!("{updates_dir}/latest.json"),
        serde_json::to_string(&manifest).unwrap(),
    )
    .unwrap();
    let dl = check_and_download(&api, &pk, trihelm_protocol::VERSION)
        .await
        .expect("update check")
        .expect("update available");
    assert_eq!(dl.bytes, pkg);
    assert!(
        check_and_download(&api, &pk, "0.2.0")
            .await
            .unwrap()
            .is_none()
    );
    checkpoint("updater_manifest_package");

    // 8. Audit log has the important events.
    let audit = rpc
        .request("audit.list", serde_json::json!({"limit": 100}))
        .await
        .unwrap();
    let methods: Vec<String> = audit["events"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["method"].as_str().unwrap_or("").to_string())
        .collect();
    for expected in [
        "auth.password.verify",
        "auth.mfa.verify",
        "terminal.sessions.create",
        "auth.step_up",
        "auth.pair.complete",
    ] {
        assert!(
            methods.iter().any(|m| m == expected),
            "audit missing {expected}: {methods:?}"
        );
    }
    checkpoint("audit_log");

    // 9. Logout revokes session and closes the websocket.
    let mut rpc_notes = rpc.notifications();
    session.logout().await.expect("logout");
    let revoked = timeout(Duration::from_secs(4), async {
        loop {
            if let Ok(n) = rpc_notes.recv().await
                && n.method == "core.revoked"
            {
                return true;
            }
            if rpc.current_state() == ConnectionState::Closed {
                return true;
            }
        }
    })
    .await;
    assert!(revoked.is_ok(), "logout must close the control websocket");
    assert!(session.devices().await.is_err());
    checkpoint("logout_revokes");
    rpc.shutdown().await;
    println!("E2E_OK");
}
