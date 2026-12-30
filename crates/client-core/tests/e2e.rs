//! Client-core end-to-end tests against a real in-process agent over pinned TLS.
#![allow(deprecated)]

use std::sync::Arc;
use std::time::Duration;

use ed25519_dalek::SigningKey;
use sha2::{Digest, Sha256};
use tokio::time::timeout;
use trihelm_agent::config::{AppConfig, AuthConfig, FilesSettings, TlsConfig, UpdateSettings};
use trihelm_agent::crypto::TOTP_PERIOD_S;
use trihelm_agent::server::{AgentHandle, start_agent};
use trihelm_client_core::rpc::ConnectionState;
use trihelm_client_core::store::{FileStore, MemoryStore, TokenStore};
use trihelm_client_core::terminal::TermEvent;
use trihelm_client_core::updater::{UpdateManifest, check_and_download, sign_manifest};
use trihelm_client_core::{ApiClient, ClientError, Session, TerminalClient};
use trihelm_protocol::*;

struct Fixture {
    handle: AgentHandle,
    base: String,
    pin: String,
    #[allow(dead_code)]
    dir: tempfile::TempDir,
    files_root: std::path::PathBuf,
    updates: std::path::PathBuf,
}

async fn fixture() -> Fixture {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let dir = tempfile::tempdir().unwrap();
    let updates = dir.path().join("updates");
    std::fs::create_dir_all(&updates).unwrap();
    let files_root = dir.path().join("files");
    std::fs::create_dir_all(&files_root).unwrap();
    let cfg = AppConfig {
        name: "client-test".into(),
        bind: "127.0.0.1:0".into(),
        health_bind: "127.0.0.1:0".into(),
        data_dir: dir.path().join("data"),
        log_dir: dir.path().join("logs"),
        helper_socket: dir.path().join("helper.sock"),
        auth: AuthConfig::for_tests(),
        files: FilesSettings {
            roots: vec![files_root.clone()],
        },
        tls: TlsConfig {
            enabled: true,
            san_ips: vec!["127.0.0.1".into()],
            ..Default::default()
        },
        updates: UpdateSettings {
            dir: Some(updates.clone()),
            github_repo: None,
        },
        ..Default::default()
    };
    {
        let (auth, _m, _p, _a) = trihelm_agent::server::open_auth_offline(&cfg)
            .await
            .unwrap();
        auth.init_admin("trihelm-e2e-passphrase").await.unwrap();
    }
    let handle = start_agent(cfg).await.unwrap();
    let base = format!("https://{}", handle.addr);
    let pin = handle.tls_fingerprint.clone().unwrap();
    Fixture {
        handle,
        base,
        pin,
        dir,
        files_root,
        updates,
    }
}

fn rpc_error_code(err: &ClientError) -> Option<i32> {
    match err {
        ClientError::Rpc(e) => Some(e.code),
        _ => None,
    }
}

async fn login(f: &Fixture, store: Arc<dyn TokenStore>) -> Arc<Session> {
    let api = Arc::new(ApiClient::new(&f.base, &f.pin).unwrap());
    let code = f.handle.state.auth.local_totp_code().await.unwrap();
    Session::login(
        api,
        "default",
        store,
        "trihelm-e2e-passphrase",
        MfaMethod::Totp,
        &code,
        "Win11 PC",
    )
    .await
    .unwrap()
}

/// Elevate the session once with a fresh TOTP step derived from the fixture's secret.
async fn elevate(f: &Fixture, session: &Session) {
    let secret = f.handle.state.auth.totp_secret_for_local().await.unwrap();
    let step = now_ms() / 1000 / TOTP_PERIOD_S + 1;
    let code = trihelm_agent::crypto::totp_code(&secret, step);
    let su = session
        .step_up(MfaMethod::Totp, &code)
        .await
        .expect("step-up");
    assert!(su.elevated_until > now_ms());
}

#[tokio::test]
async fn pin_mismatch_is_rejected() {
    let f = fixture().await;
    let good = ApiClient::new(&f.base, &f.pin).unwrap();
    let info = good.info().await.unwrap();
    assert_eq!(info.name, "client-test");
    // Wrong pin → TLS handshake fails.
    let bad = ApiClient::new(&f.base, &"0".repeat(64)).unwrap();
    let err = bad.info().await.unwrap_err();
    assert!(
        matches!(
            err,
            trihelm_client_core::ClientError::Transport(_)
                | trihelm_client_core::ClientError::Tls(_)
        ),
        "expected transport/TLS error, got {err:?}"
    );
    assert!(
        err.message().contains("отпечаток") || err.message().contains("сертификат"),
        "wrong-pin error should explain the TLS pin mismatch: {}",
        err.message()
    );
    // Invalid pin format is rejected before any connection.
    assert!(ApiClient::new(&f.base, "not-a-pin").is_err());
}

#[tokio::test]
async fn login_rpc_monitor_terminal_devices_and_updater() {
    let f = fixture().await;
    let store: Arc<dyn TokenStore> = Arc::new(MemoryStore::default());
    let session = login(&f, store.clone()).await;
    assert_eq!(session.user().username, "admin");

    let rpc = trihelm_client_core::RpcClient::connect(session.clone())
        .await
        .unwrap();
    let hello = rpc
        .request("core.hello", serde_json::json!(null))
        .await
        .unwrap();
    assert_eq!(hello["user"]["username"], "admin");
    assert_eq!(rpc.current_state(), ConnectionState::Connected);

    let mut notes = rpc.notifications();
    rpc.subscribe(&["monitor"]).await.unwrap();
    let tick = timeout(Duration::from_secs(4), async {
        loop {
            let n = notes.recv().await.unwrap();
            if n.method == "monitor.tick" {
                return n.params.unwrap();
            }
        }
    })
    .await
    .expect("monitor.tick notification");
    assert!(tick["mem"]["total"].as_u64().unwrap() > 0);
    let snap = rpc
        .request("monitor.snapshot.get", serde_json::json!(null))
        .await
        .unwrap();
    assert!(snap["mem"]["total"].as_u64().unwrap() > 0);
    let procs = rpc
        .request("monitor.processes.list", serde_json::json!({"limit": 3}))
        .await
        .unwrap();
    assert_eq!(procs["procs"].as_array().unwrap().len(), 3);
    let hist = rpc
        .request(
            "monitor.history.get",
            serde_json::json!({"range": "15m", "metrics": ["cpu.total"]}),
        )
        .await
        .unwrap();
    assert_eq!(hist["step"], "1s");

    // Terminal through client-core.
    let created = rpc
        .request(
            "terminal.sessions.create",
            serde_json::json!({"cols": 90, "rows": 25}),
        )
        .await
        .unwrap();
    let sid = created["session_id"].as_str().unwrap().to_string();
    let term = TerminalClient::connect(session.clone(), sid.clone(), None)
        .await
        .unwrap();
    let mut tev = term.events();
    let meta = timeout(Duration::from_secs(3), async {
        loop {
            if let TermEvent::Meta { seq, .. } = tev.recv().await.unwrap() {
                return seq;
            }
        }
    })
    .await
    .expect("terminal meta");
    // The shell may emit its prompt before attach, so the cursor can already be non-zero.
    assert!(meta < 1_000_000);
    term.send_input(b"echo CLIENT_HELLO\n".to_vec());
    let mut out = Vec::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(6);
    while !String::from_utf8_lossy(&out).contains("CLIENT_HELLO") {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if let TermEvent::Output(data) = timeout(remaining, tev.recv())
            .await
            .expect("terminal output timeout")
            .unwrap()
        {
            out.extend_from_slice(&data);
        }
    }
    term.resize(110, 30);
    let sessions = rpc
        .request("terminal.sessions.list", serde_json::json!(null))
        .await
        .unwrap();
    assert_eq!(sessions["sessions"][0]["cols"], 110);
    term.close().await;
    let closed = rpc
        .request(
            "terminal.sessions.close",
            serde_json::json!({"session_id": sid}),
        )
        .await
        .unwrap();
    assert_eq!(closed["closed"], true);

    // Devices + step-up + pairing.
    let devices = session.devices().await.unwrap();
    assert_eq!(devices.len(), 1);
    assert!(devices[0].current);
    let err = session.pair_start().await.unwrap_err();
    assert!(
        err.is_step_up_required(),
        "pair_start must require step-up, got {err:?}"
    );
    elevate(&f, &session).await;
    let ps = session.pair_start().await.unwrap();
    let api = Arc::new(ApiClient::new(&f.base, &f.pin).unwrap());
    let session2 = Session::pair_with_code(
        api.clone(),
        "default",
        Arc::new(MemoryStore::default()),
        &ps.code,
        "Второй ПК",
    )
    .await
    .unwrap();
    assert_eq!(session2.device().name, "Второй ПК");

    // Updater: signed manifest + package served by the agent.
    let signing = SigningKey::from_bytes(&[9u8; 32]);
    let pk = hex::encode(signing.verifying_key().to_bytes());
    let pkg = b"panel-update-archive-bytes".to_vec();
    std::fs::write(f.updates.join("trihelm-0.2.0.bin"), &pkg).unwrap();
    let mut manifest = UpdateManifest {
        version: "0.2.0".into(),
        url: "/updates/trihelm-0.2.0.bin".into(),
        sha256: hex::encode(Sha256::digest(&pkg)),
        size: pkg.len() as u64,
        notes: "Новая версия".into(),
        signature: String::new(),
    };
    sign_manifest(&mut manifest, &signing);
    std::fs::write(
        f.updates.join("latest.json"),
        serde_json::to_string(&manifest).unwrap(),
    )
    .unwrap();
    let dl = check_and_download(&api, &pk, "0.1.0")
        .await
        .unwrap()
        .expect("update available");
    assert_eq!(dl.manifest.version, "0.2.0");
    assert_eq!(dl.bytes, pkg);
    assert!(
        check_and_download(&api, &pk, "0.2.0")
            .await
            .unwrap()
            .is_none()
    );
    let wrong_pk = hex::encode(
        SigningKey::from_bytes(&[1u8; 32])
            .verifying_key()
            .to_bytes(),
    );
    assert!(check_and_download(&api, &wrong_pk, "0.1.0").await.is_err());
    let mut m2 = manifest.clone();
    m2.sha256 = "0".repeat(64);
    sign_manifest(&mut m2, &signing);
    std::fs::write(
        f.updates.join("latest.json"),
        serde_json::to_string(&m2).unwrap(),
    )
    .unwrap();
    assert!(check_and_download(&api, &pk, "0.1.0").await.is_err());

    // Logout closes the RPC connection via core.revoked.
    let mut rpc_notes = rpc.notifications();
    session.logout().await.unwrap();
    let revoked = timeout(Duration::from_secs(3), async {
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
    assert!(revoked.is_ok(), "logout must revoke the websocket session");
    assert!(session.devices().await.is_err());
    rpc.shutdown().await;
}

#[tokio::test]
async fn restore_session_from_store_and_rotate_refresh() {
    let f = fixture().await;
    let store: Arc<dyn TokenStore> = Arc::new(MemoryStore::default());
    let session = login(&f, store.clone()).await;
    let saved = store.load("default").unwrap().expect("tokens stored");
    assert_eq!(saved.device_name, "Win11 PC");
    drop(session);
    let restored = Session::restore(&f.base, &f.pin, "default", store.clone())
        .await
        .unwrap()
        .expect("restored");
    assert_eq!(restored.user().username, "admin");
    let saved2 = store.load("default").unwrap().unwrap();
    assert_ne!(saved.refresh_token, saved2.refresh_token);
    let restored2 = Session::restore(&f.base, &f.pin, "default", store.clone())
        .await
        .unwrap()
        .expect("restored again");
    assert_eq!(restored2.devices().await.unwrap().len(), 1);
    assert!(
        Session::restore(&f.base, &"0".repeat(64), "default", store.clone())
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn terminal_reconnects_with_cursor_and_replays_missed_output() {
    let f = fixture().await;
    let store: Arc<dyn TokenStore> = Arc::new(MemoryStore::default());
    let session = login(&f, store).await;
    let rpc = trihelm_client_core::RpcClient::connect(session.clone())
        .await
        .unwrap();
    let created = rpc
        .request(
            "terminal.sessions.create",
            serde_json::json!({"cols": 90, "rows": 25}),
        )
        .await
        .unwrap();
    let sid = created["session_id"].as_str().unwrap().to_string();
    let term = TerminalClient::connect(session.clone(), sid.clone(), None)
        .await
        .unwrap();
    let mut tev = term.events();
    loop {
        if let TermEvent::Meta { .. } = timeout(Duration::from_secs(3), tev.recv())
            .await
            .unwrap()
            .unwrap()
        {
            break;
        }
    }
    // Produce output, wait until the shell has written it to the ring, then close the
    // websocket (the server keeps the session for 60s) and reconnect from cursor 0.
    term.send_input(b"echo LATE_MARKER\n".to_vec());
    tokio::time::sleep(Duration::from_millis(900)).await;
    term.close().await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    let term2 = TerminalClient::connect(session.clone(), sid.clone(), Some(0))
        .await
        .unwrap();
    let mut tev2 = term2.events();
    let mut replay = Vec::new();
    let mut got_meta = false;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while !(got_meta && String::from_utf8_lossy(&replay).contains("LATE_MARKER")) {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        match timeout(remaining, tev2.recv())
            .await
            .expect("reconnect replay timeout")
            .unwrap()
        {
            TermEvent::Output(d) => replay.extend_from_slice(&d),
            TermEvent::Meta { replay: r, .. } if r => {
                got_meta = true;
            }
            _ => {}
        }
    }
    assert!(String::from_utf8_lossy(&replay).contains("LATE_MARKER"));
    term2.close().await;
    rpc.shutdown().await;
}

#[tokio::test]
async fn concurrent_refresh_is_single_flight() {
    let f = fixture().await;
    let store: Arc<dyn TokenStore> = Arc::new(MemoryStore::default());
    let session = login(&f, store).await;
    // Three concurrent rotations must send only one HTTP refresh; otherwise the server
    // sees a replayed token and revokes the device family.
    let (a, b, c) = tokio::join!(
        session.refresh_now(),
        session.refresh_now(),
        session.refresh_now()
    );
    assert!(
        a.is_ok() && b.is_ok() && c.is_ok(),
        "refresh failed: {a:?} {b:?} {c:?}"
    );
    let devices = session.devices().await.expect("device must stay active");
    assert_eq!(devices.len(), 1);
}

#[tokio::test]
async fn device_revocation_pushes_core_revoked_and_closes_terminal() {
    let f = fixture().await;
    let store: Arc<dyn TokenStore> = Arc::new(MemoryStore::default());
    let session = login(&f, store).await;
    let rpc = trihelm_client_core::RpcClient::connect(session.clone())
        .await
        .unwrap();
    let mut notes = rpc.notifications();
    rpc.subscribe(&["monitor"]).await.unwrap();
    let created = rpc
        .request(
            "terminal.sessions.create",
            serde_json::json!({"cols": 80, "rows": 24}),
        )
        .await
        .unwrap();
    let sid = created["session_id"].as_str().unwrap().to_string();
    let term = TerminalClient::connect(session.clone(), sid, None)
        .await
        .unwrap();
    let mut tev = term.events();
    loop {
        if let TermEvent::Meta { .. } = timeout(Duration::from_secs(3), tev.recv())
            .await
            .unwrap()
            .unwrap()
        {
            break;
        }
    }

    // Pair a second device that will revoke the first one.
    elevate(&f, &session).await;
    let ps = session.pair_start().await.unwrap();
    let api = Arc::new(ApiClient::new(&f.base, &f.pin).unwrap());
    let revoker = Session::pair_with_code(
        api.clone(),
        "revoker",
        Arc::new(MemoryStore::default()),
        &ps.code,
        "Revoker",
    )
    .await
    .unwrap();
    let target = session.device().id.clone();
    assert!(revoker.revoke_device(&target).await.unwrap());

    let revoked = timeout(Duration::from_secs(3), async {
        loop {
            match notes.recv().await {
                Ok(n) if n.method == "core.revoked" => return true,
                Ok(_) => {}
                Err(_) => return false,
            }
        }
    })
    .await;
    assert_eq!(revoked, Ok(true), "revoked device must get core.revoked");

    let closed = timeout(Duration::from_secs(5), async {
        loop {
            match tev.recv().await {
                Ok(TermEvent::Closed) | Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                    return true;
                }
                Ok(_) | Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
            }
        }
    })
    .await;
    assert_eq!(closed, Ok(true), "revoked device terminal must close");

    assert!(session.devices().await.is_err());
    assert!(session.refresh_now().await.is_err());
    rpc.shutdown().await;
}

#[tokio::test]
async fn rpc_resubscribes_after_connection_drop() {
    let f = fixture().await;
    // TCP proxy in front of the agent so the test can sever the WebSocket connection.
    let proxy = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy.local_addr().unwrap();
    let agent_addr = f.handle.addr;
    let conns: Arc<parking_lot::Mutex<Vec<tokio::task::JoinHandle<()>>>> =
        Arc::new(parking_lot::Mutex::new(Vec::new()));
    let accept_conns = conns.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut inbound, _)) = proxy.accept().await else {
                break;
            };
            let Ok(mut outbound) = tokio::net::TcpStream::connect(agent_addr).await else {
                continue;
            };
            let h = tokio::spawn(async move {
                let _ = tokio::io::copy_bidirectional(&mut inbound, &mut outbound).await;
            });
            accept_conns.lock().push(h);
        }
    });
    let base = format!("https://{proxy_addr}");
    let api = Arc::new(ApiClient::new(&base, &f.pin).unwrap());
    let code = f.handle.state.auth.local_totp_code().await.unwrap();
    let store: Arc<dyn TokenStore> = Arc::new(MemoryStore::default());
    let session = Session::login(
        api,
        "proxy",
        store,
        "trihelm-e2e-passphrase",
        MfaMethod::Totp,
        &code,
        "Proxy PC",
    )
    .await
    .unwrap();
    let rpc = trihelm_client_core::RpcClient::connect(session.clone())
        .await
        .unwrap();
    let mut notes = rpc.notifications();
    rpc.subscribe(&["monitor"]).await.unwrap();
    timeout(Duration::from_secs(4), async {
        loop {
            if let Ok(n) = notes.recv().await
                && n.method == "monitor.tick"
            {
                return;
            }
        }
    })
    .await
    .expect("initial monitor.tick");

    // Sever every proxied connection; the client must reconnect and replay its subscriptions.
    for h in conns.lock().drain(..) {
        h.abort();
    }
    let tick = timeout(Duration::from_secs(10), async {
        loop {
            if let Ok(n) = notes.recv().await
                && n.method == "monitor.tick"
            {
                return true;
            }
        }
    })
    .await;
    assert_eq!(tick, Ok(true), "subscription must survive reconnect");
    rpc.shutdown().await;
}

#[tokio::test]
async fn ops_modules_rpc_roundtrip() {
    let f = fixture().await;
    let store: Arc<dyn TokenStore> = Arc::new(MemoryStore::default());
    let session = login(&f, store).await;
    let rpc = trihelm_client_core::RpcClient::connect(session.clone())
        .await
        .unwrap();

    // Network: interfaces, ports and connections come from /sys and /proc.
    let ifaces = rpc
        .request("net.interfaces.list", serde_json::json!(null))
        .await
        .unwrap();
    assert!(!ifaces["interfaces"].as_array().unwrap().is_empty());
    let ports = rpc
        .request("net.ports.list", serde_json::json!(null))
        .await
        .unwrap();
    assert!(ports["ports"].is_array());
    let conns = rpc
        .request("net.connections.list", serde_json::json!(null))
        .await
        .unwrap();
    assert!(conns["connections"].is_array());

    // Files: list, read and path jail inside the fixture's own temp root.
    let dir = tempfile::Builder::new()
        .prefix("panel-fs-")
        .tempdir_in(&f.files_root)
        .unwrap();
    let file = dir.path().join("hello.txt");
    std::fs::write(&file, "привет").unwrap();
    let listed: FsListResponse = serde_json::from_value(
        rpc.request(
            "fs.list",
            serde_json::json!({"path": dir.path().to_string_lossy()}),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    assert_eq!(listed.entries.len(), 1);
    let canonical_root = std::fs::canonicalize(&f.files_root).unwrap();
    assert_eq!(
        listed.roots,
        vec![canonical_root.to_string_lossy().to_string()]
    );
    let read = rpc
        .request(
            "fs.read",
            serde_json::json!({"path": file.to_string_lossy()}),
        )
        .await
        .unwrap();
    assert_eq!(read["content"], "привет");
    assert!(
        rpc.request("fs.list", serde_json::json!({"path": "relative"}))
            .await
            .is_err()
    );
    // Trihelm state and keys must never be readable through the file browser.
    let secret_path = f.dir.path().join("data").join("master.key");
    assert!(
        rpc.request(
            "fs.read",
            serde_json::json!({"path": secret_path.to_string_lossy()})
        )
        .await
        .is_err(),
        "master.key must be denied for fs.read"
    );
    assert!(
        rpc.request(
            "fs.list",
            serde_json::json!({"path": f.dir.path().join("data").to_string_lossy()})
        )
        .await
        .is_err(),
        "panel data dir must be denied for fs.list"
    );
    // Destructive/overwrite file operations are gated behind step-up.
    for (method, params) in [
        (
            "fs.delete",
            serde_json::json!({"path": file.to_string_lossy()}),
        ),
        (
            "fs.copy",
            serde_json::json!({"paths": [file.to_string_lossy()], "dest_dir": dir.path().to_string_lossy(), "on_conflict": "overwrite"}),
        ),
        (
            "fs.move",
            serde_json::json!({"paths": [file.to_string_lossy()], "dest_dir": dir.path().to_string_lossy(), "on_conflict": "overwrite"}),
        ),
        (
            "fs.trash.delete",
            serde_json::json!({"id": "trihelm-e2e-unowned"}),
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
    assert!(file.exists(), "unelevated delete must keep the file");

    // Network: topology, routes/DNS and unified port inventory.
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
    let routes: NetRoutesResponse = serde_json::from_value(
        rpc.request("net.routes.list", serde_json::json!(null))
            .await
            .unwrap(),
    )
    .unwrap();
    assert!(!routes.routes.is_empty());
    assert!(routes.routes.iter().all(|r| !r.interface.is_empty()));
    let inventory: PortInventoryResponse = serde_json::from_value(
        rpc.request("net.ports.inventory", serde_json::json!(null))
            .await
            .unwrap(),
    )
    .unwrap();
    assert!(!inventory.ports.is_empty());
    assert!(inventory.ports.iter().all(|p| !p.proto.is_empty()));
    assert!(
        inventory
            .ports
            .iter()
            .all(|p| { matches!(p.scope.as_str(), "loopback" | "any" | "lan" | "unknown") })
    );

    // Storage disks.
    let disks: DisksResponse = serde_json::from_value(
        rpc.request("storage.disks.list", serde_json::json!(null))
            .await
            .unwrap(),
    )
    .unwrap();
    assert!(!disks.mounts.is_empty());
    assert!(disks.mounts.iter().any(|m| m.total_bytes > 0));

    // Services: list works (possibly empty without systemd), details degrade clearly,
    // invalid params are rejected and system scope mutations require step-up.
    let svcs: ServicesResponse = serde_json::from_value(
        rpc.request("services.list", serde_json::json!({"scope": "user"}))
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(svcs.scope, "user");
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
        .await;
    match show {
        Ok(v) => {
            let detail: ServiceDetail = serde_json::from_value(v).unwrap();
            assert_eq!(detail.name, "trihelm-test.service");
            assert_eq!(detail.scope, "user");
        }
        Err(e) => {
            assert_eq!(rpc_error_code(&e), Some(ERR_INTERNAL), "{e:?}");
            assert!(
                e.message().contains("systemctl"),
                "show should explain missing systemd: {}",
                e.message()
            );
        }
    }
    let logs_bad_priority = rpc
        .request(
            "services.logs",
            serde_json::json!({"name": "trihelm-test.service", "scope": "user", "priority": "warn"}),
        )
        .await
        .unwrap_err();
    assert_eq!(rpc_error_code(&logs_bad_priority), Some(ERR_INVALID_PARAMS));
    let logs_bad_since = rpc
        .request(
            "services.logs",
            serde_json::json!({"name": "trihelm-test.service", "scope": "user", "since": "a\nb"}),
        )
        .await
        .unwrap_err();
    assert_eq!(rpc_error_code(&logs_bad_since), Some(ERR_INVALID_PARAMS));
    let logs_ok: ServiceLogsResponse = serde_json::from_value(
        rpc.request(
            "services.logs",
            serde_json::json!({
                "name": "trihelm-test.service",
                "scope": "user",
                "lines": 5,
                "priority": "info"
            }),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    assert_eq!(logs_ok.name, "trihelm-test.service");
    assert!(
        rpc.request(
            "services.logs",
            serde_json::json!({"name": "bad name; rm -rf /", "scope": "user"})
        )
        .await
        .is_err()
    );
    let svc_err = rpc
        .request(
            "services.action",
            serde_json::json!({"name": "ssh.service", "scope": "system", "action": "restart"}),
        )
        .await
        .unwrap_err();
    assert_eq!(
        rpc_error_code(&svc_err),
        Some(ERR_STEP_UP_REQUIRED),
        "system action must require step-up: {svc_err:?}"
    );
    assert!(svc_err.message().contains("TOTP"));

    // Resources: summary built from the system monitor collectors.
    let res = rpc
        .request("resources.summary.get", serde_json::json!(null))
        .await
        .unwrap();
    assert!(!res["snapshot"]["hostname"].as_str().unwrap().is_empty());
    assert!(res["top_cpu"].is_array());

    // Docker: list responds (available may be false without a daemon), new read methods
    // degrade clearly, invalid ids and compose params are rejected, compose.action
    // requires step-up.
    let dock: ContainersResponse = serde_json::from_value(
        rpc.request("docker.containers.list", serde_json::json!(null))
            .await
            .unwrap(),
    )
    .unwrap();
    if dock.available {
        assert!(
            dock.error.is_none(),
            "available docker returned error: {:?}",
            dock.error
        );
        assert!(
            dock.containers
                .iter()
                .all(|c| !c.id.is_empty() && !c.name.is_empty()),
            "available docker returned malformed containers: {:?}",
            dock.containers
        );
    } else {
        assert!(dock.containers.is_empty());
        assert!(
            dock.error.as_deref().is_some_and(|e| !e.is_empty()),
            "unavailable docker must explain the error: {:?}",
            dock.error
        );
    }
    assert!(
        rpc.request(
            "docker.container.action",
            serde_json::json!({"id": "bad id;rm", "action": "stop"})
        )
        .await
        .is_err()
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
    let compose_list: ComposeListResponse = serde_json::from_value(
        rpc.request("docker.compose.list", serde_json::json!(null))
            .await
            .unwrap(),
    )
    .unwrap();
    if dock.available {
        assert!(
            compose_list
                .projects
                .iter()
                .all(|p| !p.name.is_empty() && !p.status.is_empty()),
            "available compose returned malformed projects: {:?}",
            compose_list.projects
        );
        if let Some(err) = &compose_list.error {
            assert!(!err.trim().is_empty(), "compose error must explain failure");
        }
    } else {
        assert!(compose_list.projects.is_empty());
        assert!(
            compose_list.error.as_deref().is_some_and(|e| !e.is_empty()),
            "compose unavailable must explain the error: {:?}",
            compose_list.error
        );
    }
    for method in ["docker.container.get", "docker.container.stats"] {
        let err = rpc
            .request(method, serde_json::json!({"id": "trihelm-e2e-none"}))
            .await
            .unwrap_err();
        assert_eq!(
            rpc_error_code(&err),
            Some(ERR_INTERNAL),
            "{method} should fail gracefully without a container/daemon: {err:?}"
        );
        assert!(!err.message().is_empty());
    }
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

    // Step-up gates and the configured missing helper error.
    elevate(&f, &session).await;
    assert_eq!(
        rpc_error_code(
            &rpc.request("fs.delete", serde_json::json!({"path": "/etc/hosts"}),)
                .await
                .unwrap_err()
        ),
        Some(ERR_FORBIDDEN),
        "elevated delete outside roots must be rejected"
    );
    let deleted: FsDeleteResponse = serde_json::from_value(
        rpc.request(
            "fs.delete",
            serde_json::json!({"path": file.to_string_lossy()}),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    assert!(deleted.ok);
    let trash_id = deleted
        .trash_id
        .expect("delete-to-trash must return a trash id");
    assert!(!file.exists());
    let trash_deleted = rpc
        .request("fs.trash.delete", serde_json::json!({"id": trash_id}))
        .await
        .unwrap();
    assert_eq!(trash_deleted["ok"], true);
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
    let helper_err = rpc
        .request(
            "services.action",
            serde_json::json!({
                "name": "trihelm-e2e-missing.service",
                "scope": "system",
                "action": "start"
            }),
        )
        .await
        .unwrap_err();
    assert_eq!(rpc_error_code(&helper_err), Some(ERR_INTERNAL));
    assert!(
        helper_err.message().contains("trihelm-helper недоступен"),
        "elevated system action must explain missing helper: {}",
        helper_err.message()
    );
    rpc.shutdown().await;
}

#[tokio::test]
async fn phase1_files_ops_trash_search_and_disks() {
    let f = fixture().await;
    let store: Arc<dyn TokenStore> = Arc::new(MemoryStore::default());
    let session = login(&f, store).await;
    let rpc = trihelm_client_core::RpcClient::connect(session.clone())
        .await
        .unwrap();

    let dir = tempfile::Builder::new()
        .prefix("panel-files-")
        .tempdir_in(&f.files_root)
        .unwrap();
    let root = dir.path().to_path_buf();
    let src = root.join("src");
    std::fs::create_dir_all(&src).unwrap();
    std::fs::write(src.join("note.txt"), "hello").unwrap();
    std::fs::write(src.join("second.txt"), "second").unwrap();
    let root_s = root.to_string_lossy().to_string();
    let canonical_root = std::fs::canonicalize(&f.files_root).unwrap();

    // An empty path lists the first configured root and reports all roots.
    let first_root: FsListResponse = serde_json::from_value(
        rpc.request("fs.list", serde_json::json!({"path": ""}))
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        first_root.path,
        canonical_root.to_string_lossy().to_string()
    );
    assert_eq!(
        first_root.roots,
        vec![canonical_root.to_string_lossy().to_string()]
    );

    let mk: FsEntryResponse = serde_json::from_value(
        rpc.request(
            "fs.mkdir",
            serde_json::json!({"path": root_s, "name": "dest"}),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    assert_eq!(mk.entry.kind, "dir");
    let dup = rpc
        .request(
            "fs.mkdir",
            serde_json::json!({"path": root_s, "name": "dest"}),
        )
        .await
        .unwrap_err();
    assert_eq!(rpc_error_code(&dup), Some(ERR_ALREADY_EXISTS));

    let old: FsEntryResponse = serde_json::from_value(
        rpc.request(
            "fs.mkdir",
            serde_json::json!({"path": root_s, "name": "oldname"}),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    assert_eq!(old.entry.name, "oldname");
    let renamed: FsEntryResponse = serde_json::from_value(
        rpc.request(
            "fs.rename",
            serde_json::json!({"path": old.entry.path, "new_name": "renamed"}),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    assert_eq!(renamed.entry.name, "renamed");
    assert!(root.join("renamed").is_dir());
    assert!(!root.join("oldname").exists());

    let note = src.join("note.txt").to_string_lossy().to_string();
    let second = src.join("second.txt").to_string_lossy().to_string();
    let dest = root.join("dest");
    let dest_s = dest.to_string_lossy().to_string();
    let copy1: FsBatchResponse = serde_json::from_value(
        rpc.request(
            "fs.copy",
            serde_json::json!({"paths": [note], "dest_dir": dest_s}),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    assert!(copy1.ok);
    assert_eq!(
        copy1.results[0].target.as_deref(),
        Some(dest.join("note.txt").to_string_lossy().as_ref())
    );
    let copy_fail: FsBatchResponse = serde_json::from_value(
        rpc.request(
            "fs.copy",
            serde_json::json!({"paths": [note], "dest_dir": dest_s, "on_conflict": "fail"}),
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
            serde_json::json!({"paths": [note], "dest_dir": dest_s, "on_conflict": "keep_both"}),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    assert!(copy_keep.ok);
    let keep_target = copy_keep.results[0]
        .target
        .clone()
        .expect("keep_both target");
    assert!(keep_target.ends_with("note (2).txt"), "{keep_target}");

    let copy_second: FsBatchResponse = serde_json::from_value(
        rpc.request(
            "fs.copy",
            serde_json::json!({"paths": [second], "dest_dir": dest_s}),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    assert!(copy_second.ok);
    let move_keep: FsBatchResponse = serde_json::from_value(
        rpc.request(
            "fs.move",
            serde_json::json!({"paths": [second], "dest_dir": dest_s, "on_conflict": "keep_both"}),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    assert!(move_keep.ok);
    let second_target = move_keep.results[0].target.clone().expect("move target");
    assert!(second_target.ends_with("second (2).txt"), "{second_target}");
    assert!(!src.join("second.txt").exists());

    let move_fail: FsBatchResponse = serde_json::from_value(
        rpc.request(
            "fs.move",
            serde_json::json!({"paths": [note], "dest_dir": dest_s, "on_conflict": "fail"}),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    assert!(!move_fail.ok);
    assert!(move_fail.results[0].error.is_some());
    assert!(src.join("note.txt").exists());

    // Overwrite transfer and destructive operations require step-up.
    let victim = dest.join("note (2).txt");
    let victim_s = victim.to_string_lossy().to_string();
    for (method, params) in [
        (
            "fs.move",
            serde_json::json!({"paths": [note], "dest_dir": dest_s, "on_conflict": "overwrite"}),
        ),
        (
            "fs.copy",
            serde_json::json!({"paths": [note], "dest_dir": dest_s, "on_conflict": "overwrite"}),
        ),
        ("fs.delete", serde_json::json!({"path": victim_s})),
        (
            "fs.trash.delete",
            serde_json::json!({"id": "trihelm-e2e-unowned"}),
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
    assert!(src.join("note.txt").exists());
    assert!(victim.exists());

    elevate(&f, &session).await;
    let move_overwrite: FsBatchResponse = serde_json::from_value(
        rpc.request(
            "fs.move",
            serde_json::json!({"paths": [note], "dest_dir": dest_s, "on_conflict": "overwrite"}),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    assert!(move_overwrite.ok);
    assert_eq!(
        move_overwrite.results[0].target.as_deref(),
        Some(dest.join("note.txt").to_string_lossy().as_ref())
    );
    assert!(!src.join("note.txt").exists());

    let search_limited: FsSearchResponse = serde_json::from_value(
        rpc.request(
            "fs.search",
            serde_json::json!({"root": root_s, "query": "NOTE", "limit": 1}),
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
            serde_json::json!({"root": root_s, "query": "note", "limit": 100}),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    assert!(search_all.entries.iter().any(|e| e.name == "note.txt"));
    assert!(search_all.entries.iter().any(|e| e.name == "note (2).txt"));

    let deleted: FsDeleteResponse = serde_json::from_value(
        rpc.request("fs.delete", serde_json::json!({"path": victim_s}))
            .await
            .unwrap(),
    )
    .unwrap();
    assert!(deleted.ok);
    assert!(deleted.trashed_to.is_some());
    let trash_id = deleted.trash_id.expect("trash id");
    assert!(!victim.exists());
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
    assert_eq!(item.original_path, victim_s);
    assert_eq!(item.kind, "file");
    assert_eq!(item.size, 5);
    assert!(item.deleted_at_ms > 0);
    let restored: FsEntryResponse = serde_json::from_value(
        rpc.request("fs.trash.restore", serde_json::json!({"id": trash_id}))
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(restored.entry.path, victim_s);
    assert_eq!(std::fs::read_to_string(&victim).unwrap(), "hello");
    let restore_again = rpc
        .request("fs.trash.restore", serde_json::json!({"id": trash_id}))
        .await
        .unwrap_err();
    assert_eq!(rpc_error_code(&restore_again), Some(ERR_NOT_FOUND));
    let deleted2: FsDeleteResponse = serde_json::from_value(
        rpc.request("fs.delete", serde_json::json!({"path": victim_s}))
            .await
            .unwrap(),
    )
    .unwrap();
    let id2 = deleted2.trash_id.expect("trash id 2");
    let trash_deleted = rpc
        .request("fs.trash.delete", serde_json::json!({"id": id2}))
        .await
        .unwrap();
    assert_eq!(trash_deleted["ok"], true);
    let _deleted3: FsDeleteResponse = serde_json::from_value(
        rpc.request(
            "fs.delete",
            serde_json::json!({"path": dest_s + "/note.txt"}),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    let emptied = rpc
        .request("fs.trash.empty", serde_json::json!(null))
        .await
        .unwrap();
    assert_eq!(emptied["ok"], true);
    assert!(emptied["removed"].as_u64().unwrap() >= 1);
    let trash_after: TrashListResponse = serde_json::from_value(
        rpc.request("fs.trash.list", serde_json::json!(null))
            .await
            .unwrap(),
    )
    .unwrap();
    assert!(trash_after.entries.is_empty());

    let disks: DisksResponse = serde_json::from_value(
        rpc.request("storage.disks.list", serde_json::json!(null))
            .await
            .unwrap(),
    )
    .unwrap();
    assert!(!disks.mounts.is_empty());
    assert!(
        disks
            .mounts
            .iter()
            .any(|m| m.target == "/" && m.total_bytes > 0)
    );

    let secret_path = f.dir.path().join("data").join("master.key");
    for (method, params, expected) in [
        (
            "fs.read",
            serde_json::json!({"path": "/proc/self/environ"}),
            ERR_FORBIDDEN,
        ),
        (
            "fs.read",
            serde_json::json!({"path": secret_path.to_string_lossy()}),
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
            serde_json::json!({"path": root_s, "name": "../escape"}),
            ERR_INVALID_PARAMS,
        ),
        (
            "fs.rename",
            serde_json::json!({"path": renamed.entry.path, "new_name": "a/b"}),
            ERR_INVALID_PARAMS,
        ),
    ] {
        let err = rpc.request(method, params).await.unwrap_err();
        assert_eq!(
            rpc_error_code(&err),
            Some(expected),
            "{method} should be rejected cleanly: {err:?}"
        );
    }
    rpc.shutdown().await;
    drop(dir);
}

#[tokio::test]
async fn phase2_ssh_profiles_and_firewall_safety() {
    let f = fixture().await;
    let store: Arc<dyn TokenStore> = Arc::new(MemoryStore::default());
    let session = login(&f, store).await;
    let rpc = trihelm_client_core::RpcClient::connect(session.clone())
        .await
        .unwrap();

    // SSH profiles live in the fixture's temporary data dir and are validated first.
    let initial: SshProfileListResponse = serde_json::from_value(
        rpc.request("terminal.profiles.list", serde_json::json!(null))
            .await
            .unwrap(),
    )
    .unwrap();
    assert!(initial.profiles.is_empty());

    let missing_key = f
        .dir
        .path()
        .join("missing-key")
        .to_string_lossy()
        .to_string();
    for params in [
        serde_json::json!({"name": "", "host": "server", "port": 22, "user": "admin"}),
        serde_json::json!({"name": "   ", "host": "server", "port": 22, "user": "admin"}),
        serde_json::json!({"name": "bad\nname", "host": "server", "port": 22, "user": "admin"}),
        serde_json::json!({"name": "Дом", "host": "bad host", "port": 22, "user": "admin"}),
        serde_json::json!({"name": "Дом", "host": "999.1.1.1", "port": 22, "user": "admin"}),
        serde_json::json!({"name": "Дом", "host": "-bad.example", "port": 22, "user": "admin"}),
        serde_json::json!({"name": "Дом", "host": "server", "port": 0, "user": "admin"}),
        serde_json::json!({"name": "Дом", "host": "server", "port": 22, "user": "-root"}),
        serde_json::json!({"name": "Дом", "host": "server", "port": 22, "user": "admin", "key_path": "relative/key"}),
        serde_json::json!({"name": "Дом", "host": "server", "port": 22, "user": "admin", "key_path": "/tmp/a;b"}),
        serde_json::json!({"name": "Дом", "host": "server", "port": 22, "user": "admin", "key_path": missing_key}),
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

    let key = f.dir.path().join("id_ed25519");
    std::fs::write(&key, "test-key").unwrap();
    let key_s = key.to_string_lossy().to_string();
    let created: SshProfile = serde_json::from_value(
        rpc.request(
            "terminal.profiles.create",
            serde_json::json!({
                "name": "Дом",
                "host": "192.0.2.10",
                "port": 2222,
                "user": "admin",
                "key_path": key_s
            }),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    assert!(!created.id.is_empty());
    assert_eq!(created.name, "Дом");
    assert_eq!(created.host, "192.0.2.10");
    assert_eq!(created.port, 2222);
    assert_eq!(created.user, "admin");
    assert_eq!(created.key_path.as_deref(), Some(key_s.as_str()));
    assert!(created.created_at_ms > 0);

    let profiles_path = f.dir.path().join("data").join("ssh_profiles.json");
    assert!(profiles_path.is_file(), "profiles must be persisted");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&profiles_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }
    let raw = std::fs::read_to_string(&profiles_path).unwrap();
    assert!(raw.contains(&created.id));
    assert!(!raw.contains("password"));

    let listed: SshProfileListResponse = serde_json::from_value(
        rpc.request("terminal.profiles.list", serde_json::json!(null))
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(listed.profiles, vec![created.clone()]);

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
            "invalid ssh_profile {bad_profile:?} must be rejected: {err:?}"
        );
    }
    let sessions: TerminalListResponse = serde_json::from_value(
        rpc.request("terminal.sessions.list", serde_json::json!(null))
            .await
            .unwrap(),
    )
    .unwrap();
    assert!(
        sessions.sessions.is_empty(),
        "rejected SSH profiles must not spawn sessions: {sessions:?}"
    );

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
    let deleted: SshProfileDeleteResponse = serde_json::from_value(
        rpc.request(
            "terminal.profiles.delete",
            serde_json::json!({"id": created.id}),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    assert!(deleted.deleted);
    let again = rpc
        .request(
            "terminal.profiles.delete",
            serde_json::json!({"id": created.id}),
        )
        .await
        .unwrap_err();
    assert_eq!(rpc_error_code(&again), Some(ERR_NOT_FOUND));
    let final_list: SshProfileListResponse = serde_json::from_value(
        rpc.request("terminal.profiles.list", serde_json::json!(null))
            .await
            .unwrap(),
    )
    .unwrap();
    assert!(final_list.profiles.is_empty());

    // Firewall: status/preview are read-only; apply/confirm gate on step-up.
    let status: FirewallStatusResponse = serde_json::from_value(
        rpc.request("firewall.status", serde_json::json!(null))
            .await
            .unwrap(),
    )
    .unwrap();
    assert!(!status.enabled);
    assert!(status.rules.is_empty());
    assert_eq!(status.revision, 0);
    assert!(status.pending.is_none());
    assert!(status.last_error.is_none());

    let empty_preview: FirewallPreviewResponse = serde_json::from_value(
        rpc.request("firewall.preview", serde_json::json!({"rules": []}))
            .await
            .unwrap(),
    )
    .unwrap();
    assert!(empty_preview.protected_ok);
    assert!(!empty_preview.warnings.is_empty());
    let assert_ruleset = |ruleset: &str| {
        assert!(ruleset.contains("# managed-by:trihelm"), "{ruleset}");
        assert!(ruleset.contains("table inet trihelm"), "{ruleset}");
        assert!(ruleset.contains("chain pre_guard"), "{ruleset}");
        assert!(ruleset.contains("chain input"), "{ruleset}");
        assert!(ruleset.contains("policy accept"), "{ruleset}");
        assert!(ruleset.contains("trihelm:protected"), "{ruleset}");
        assert!(!ruleset.contains("flush ruleset"), "{ruleset}");
        assert!(!ruleset.contains("policy drop"), "{ruleset}");
    };
    assert_ruleset(&empty_preview.ruleset);

    let valid_rules = serde_json::json!([
        {"id": "alt-https", "action": "block", "proto": "tcp", "port": 8443},
        {"id": "db-admin", "action": "restrict", "proto": "tcp", "port": 2222, "sources": ["192.0.2.0/24"]},
        {"id": "mdns", "action": "block", "proto": "udp", "port": 5353}
    ]);
    let preview: FirewallPreviewResponse = serde_json::from_value(
        rpc.request(
            "firewall.preview",
            serde_json::json!({"rules": valid_rules}),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    assert!(preview.protected_ok);
    assert_ruleset(&preview.ruleset);
    assert!(preview.ruleset.contains("tcp dport 8443 counter drop"));
    assert!(
        preview
            .ruleset
            .contains("ip saddr != { 192.0.2.0/24 } tcp dport 2222 counter drop")
    );
    assert!(
        preview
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
        (
            "source with space",
            serde_json::json!([{"id": "a", "action": "restrict", "proto": "tcp", "port": 8080, "sources": ["10.0.0.1 10.0.0.2"]}]),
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
        assert_eq!(rpc_error_code(&err), Some(ERR_INVALID_PARAMS), "{err:?}");
        assert!(
            err.message().contains("защищён"),
            "protected port {port} error should explain protection: {}",
            err.message()
        );
    }
    let err = rpc
        .request(
            "firewall.preview",
            serde_json::json!({"rules": [
                {"id": "protected-restrict", "action": "restrict", "proto": "tcp", "port": 22, "sources": ["10.0.0.1"]}
            ]}),
        )
        .await
        .unwrap_err();
    assert_eq!(rpc_error_code(&err), Some(ERR_INVALID_PARAMS));

    let apply_err = rpc
        .request("firewall.apply", serde_json::json!({"rules": valid_rules}))
        .await
        .unwrap_err();
    assert_eq!(
        rpc_error_code(&apply_err),
        Some(ERR_STEP_UP_REQUIRED),
        "firewall.apply must require step-up: {apply_err:?}"
    );
    assert!(apply_err.message().contains("TOTP"));
    let confirm_err = rpc
        .request("firewall.confirm", serde_json::json!({"tx_id": "missing"}))
        .await
        .unwrap_err();
    assert_eq!(rpc_error_code(&confirm_err), Some(ERR_STEP_UP_REQUIRED));
    for params in [
        serde_json::json!({"tx_id": ""}),
        serde_json::json!({"tx_id": "missing"}),
    ] {
        let err = rpc.request("firewall.cancel", params).await.unwrap_err();
        assert!(
            matches!(
                rpc_error_code(&err),
                Some(ERR_INVALID_PARAMS) | Some(ERR_CONFLICT)
            ),
            "cancel before any pending tx should reject cleanly: {err:?}"
        );
    }

    elevate(&f, &session).await;

    // Elevated validation still runs before the helper is contacted.
    let protected_err = rpc
        .request(
            "firewall.apply",
            serde_json::json!({"rules": [
                {"id": "panel", "action": "block", "proto": "tcp", "port": 9443}
            ]}),
        )
        .await
        .unwrap_err();
    assert_eq!(rpc_error_code(&protected_err), Some(ERR_INVALID_PARAMS));
    assert!(protected_err.message().contains("защищён"));

    // No helper socket exists in the fixture: apply must fail clearly and persist no pending tx.
    let helper_err = rpc
        .request("firewall.apply", serde_json::json!({"rules": valid_rules}))
        .await
        .unwrap_err();
    assert_eq!(
        rpc_error_code(&helper_err),
        Some(ERR_INTERNAL),
        "{helper_err:?}"
    );
    assert!(
        helper_err.message().contains("trihelm-helper недоступен"),
        "apply without helper should explain it: {}",
        helper_err.message()
    );
    let after: FirewallStatusResponse = serde_json::from_value(
        rpc.request("firewall.status", serde_json::json!(null))
            .await
            .unwrap(),
    )
    .unwrap();
    assert!(after.pending.is_none());
    assert!(after.rules.is_empty());
    assert_eq!(after.revision, 0);
    assert!(!f.dir.path().join("data").join("firewall.json").exists());

    let confirm_empty = rpc
        .request("firewall.confirm", serde_json::json!({"tx_id": ""}))
        .await
        .unwrap_err();
    assert_eq!(rpc_error_code(&confirm_empty), Some(ERR_INVALID_PARAMS));
    let confirm_missing = rpc
        .request("firewall.confirm", serde_json::json!({"tx_id": "missing"}))
        .await
        .unwrap_err();
    assert_eq!(rpc_error_code(&confirm_missing), Some(ERR_CONFLICT));
    let cancel_empty = rpc
        .request("firewall.cancel", serde_json::json!({"tx_id": ""}))
        .await
        .unwrap_err();
    assert_eq!(rpc_error_code(&cancel_empty), Some(ERR_INVALID_PARAMS));
    let cancel_missing = rpc
        .request("firewall.cancel", serde_json::json!({"tx_id": "missing"}))
        .await
        .unwrap_err();
    assert_eq!(rpc_error_code(&cancel_missing), Some(ERR_CONFLICT));

    rpc.shutdown().await;
}

#[tokio::test]
async fn file_store_keeps_sessions_for_multiple_server_profiles() {
    let a = fixture().await;
    let b = fixture().await;
    let dir = tempfile::tempdir().unwrap();
    let store: Arc<dyn TokenStore> = Arc::new(FileStore::new(dir.path().join("tokens.json")));

    let api_a = Arc::new(ApiClient::new(&a.base, &a.pin).unwrap());
    let code_a = a.handle.state.auth.local_totp_code().await.unwrap();
    let session_a = Session::login(
        api_a,
        "default",
        store.clone(),
        "trihelm-e2e-passphrase",
        MfaMethod::Totp,
        &code_a,
        "PC A",
    )
    .await
    .unwrap();
    let api_b = Arc::new(ApiClient::new(&b.base, &b.pin).unwrap());
    let code_b = b.handle.state.auth.local_totp_code().await.unwrap();
    let session_b = Session::login(
        api_b,
        "srv_b",
        store.clone(),
        "trihelm-e2e-passphrase",
        MfaMethod::Totp,
        &code_b,
        "PC B",
    )
    .await
    .unwrap();
    assert_eq!(store.load("default").unwrap().unwrap().base_url, a.base);
    assert_eq!(store.load("srv_b").unwrap().unwrap().base_url, b.base);
    drop(session_a);
    drop(session_b);

    // Each profile restores only against its own server and pin.
    let restored_a = Session::restore(&a.base, &a.pin, "default", store.clone())
        .await
        .unwrap()
        .expect("profile default restored");
    let restored_b = Session::restore(&b.base, &b.pin, "srv_b", store.clone())
        .await
        .unwrap()
        .expect("profile srv_b restored");
    assert_eq!(restored_a.device().name, "PC A");
    assert_eq!(restored_b.device().name, "PC B");
    assert!(
        Session::restore(&b.base, &b.pin, "default", store.clone())
            .await
            .unwrap()
            .is_none()
    );

    // Clearing one profile's token does not disturb the other.
    store.clear("default").unwrap();
    assert!(store.load("default").unwrap().is_none());
    drop(restored_a);
    drop(restored_b);
    let restored_b2 = Session::restore(&b.base, &b.pin, "srv_b", store.clone())
        .await
        .unwrap()
        .expect("profile srv_b still restored");
    assert_eq!(restored_b2.device().name, "PC B");
}
