//! End-to-end tests for the `trihelmctl` binary against an in-process agent over pinned TLS.
#![allow(deprecated)]

use std::path::{Path, PathBuf};
use std::process::Stdio;
#[cfg(unix)]
use std::sync::Arc;
#[cfg(unix)]
use std::sync::atomic::{AtomicUsize, Ordering};

use serde_json::Value;
use tempfile::TempDir;
use tokio::io::AsyncWriteExt;
use trihelm_agent::config::{AppConfig, AuthConfig, FilesSettings, TlsConfig, UpdateSettings};
use trihelm_agent::server::{AgentHandle, start_agent};

struct Fixture {
    handle: AgentHandle,
    base: String,
    pin: String,
    recovery_code: String,
    helper_socket: PathBuf,
    _dir: TempDir,
}

async fn fixture() -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let helper_socket = dir.path().join("helper.sock");
    let cfg = AppConfig {
        name: "client-test".into(),
        bind: "127.0.0.1:0".into(),
        health_bind: "127.0.0.1:0".into(),
        data_dir: dir.path().join("data"),
        log_dir: dir.path().join("logs"),
        helper_socket: helper_socket.clone(),
        auth: AuthConfig::for_tests(),
        tls: TlsConfig {
            enabled: true,
            san_ips: vec!["127.0.0.1".into()],
            ..Default::default()
        },
        updates: UpdateSettings::default(),
        files: FilesSettings {
            roots: vec![std::env::temp_dir()],
        },
        ..Default::default()
    };
    let recovery_code = {
        let (auth, _m, _p, _a) = trihelm_agent::server::open_auth_offline(&cfg)
            .await
            .unwrap();
        let init = auth.init_admin("trihelm-e2e-passphrase").await.unwrap();
        init.recovery_codes
            .into_iter()
            .next()
            .expect("recovery code")
    };
    let handle = start_agent(cfg).await.unwrap();
    let base = format!("https://{}", handle.addr);
    let pin = handle.tls_fingerprint.clone().unwrap();
    Fixture {
        handle,
        base,
        pin,
        recovery_code,
        helper_socket,
        _dir: dir,
    }
}

/// Minimal Unix-socket helper that acknowledges every `HelperRequest` so step-up protected
/// firewall/service commands can complete in-process without root.
#[cfg(unix)]
async fn start_fake_helper(socket: &Path) -> (tokio::task::JoinHandle<()>, Arc<AtomicUsize>) {
    use tokio::io::{AsyncBufReadExt, BufReader};
    let listener = tokio::net::UnixListener::bind(socket).expect("bind fake helper");
    let calls = Arc::new(AtomicUsize::new(0));
    let counter = calls.clone();
    let task = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let counter = counter.clone();
            tokio::spawn(async move {
                let mut reader = BufReader::new(stream);
                let mut line = String::new();
                if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                    return;
                }
                let Ok(envelope) = serde_json::from_str::<trihelm_protocol::HelperEnvelope>(&line)
                else {
                    return;
                };
                counter.fetch_add(1, Ordering::SeqCst);
                let response = trihelm_protocol::HelperResponse {
                    v: envelope.v,
                    id: envelope.id,
                    ok: true,
                    result: Some(serde_json::json!({})),
                    error: None,
                };
                let mut out = serde_json::to_string(&response).unwrap();
                out.push('\n');
                let _ = reader.get_mut().write_all(out.as_bytes()).await;
            });
        }
    });
    (task, calls)
}

async fn run_cli(config_dir: &Path, args: &[&str], stdin: Option<&str>) -> std::process::Output {
    let mut cmd = tokio::process::Command::new(env!("CARGO_BIN_EXE_trihelmctl"));
    cmd.env("TRIHELMCTL_CONFIG_DIR", config_dir);
    cmd.args(args);
    cmd.stdin(if stdin.is_some() {
        Stdio::piped()
    } else {
        Stdio::null()
    });
    cmd.stdout(Stdio::piped());
    cmd.stderr(Stdio::piped());
    let mut child = cmd.spawn().expect("spawn trihelmctl");
    if let Some(input) = stdin {
        let mut pipe = child.stdin.take().unwrap();
        pipe.write_all(input.as_bytes()).await.unwrap();
        drop(pipe);
    }
    child.wait_with_output().await.unwrap()
}

fn stdout_text(out: &std::process::Output) -> String {
    String::from_utf8_lossy(&out.stdout).to_string()
}

fn stderr_text(out: &std::process::Output) -> String {
    String::from_utf8_lossy(&out.stderr).to_string()
}

fn assert_json_ok(out: &std::process::Output, args: &[&str]) -> Value {
    assert!(
        out.status.success(),
        "args {args:?}\nstdout: {}\nstderr: {}",
        stdout_text(out),
        stderr_text(out)
    );
    let text = stdout_text(out);
    serde_json::from_str(&text)
        .unwrap_or_else(|e| panic!("invalid JSON for {args:?}: {e}\nstdout: {text}"))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cli_against_in_process_agent() {
    let f = fixture().await;
    let config_dir = tempfile::tempdir().unwrap();
    let cfg_dir = config_dir.path();

    // A missing profile is a runtime error on stderr with exit code 1.
    let out = run_cli(cfg_dir, &["--json", "--profile", "e2e", "status"], None).await;
    assert_eq!(out.status.code(), Some(1));
    assert!(
        stderr_text(&out).contains("профиль"),
        "{}",
        stderr_text(&out)
    );
    assert!(
        out.stdout.is_empty(),
        "JSON mode must not print errors to stdout"
    );

    // Login reads two secret lines exclusively from stdin.
    let code = f.handle.state.auth.local_totp_code().await.unwrap();
    let stdin = format!("trihelm-e2e-passphrase\n{code}\n");
    let login_args = [
        "--profile",
        "e2e",
        "--json",
        "login",
        "--url",
        &f.base,
        "--pin",
        &f.pin,
        "--device-name",
        "CLI E2E",
        "--password-stdin",
    ];
    let out = run_cli(cfg_dir, &login_args, Some(&stdin)).await;
    let login_json = assert_json_ok(&out, &login_args);
    assert_eq!(login_json["ok"], true);
    assert_eq!(login_json["profile"], "e2e");
    assert_eq!(login_json["username"], "admin");
    let login_stdout = stdout_text(&out);
    assert!(!login_stdout.contains(&code));
    assert!(!login_stdout.contains("trihelm-e2e-passphrase"));
    assert!(!login_stdout.contains(&f.pin));

    let cfg_path = cfg_dir.join("config.json");
    assert!(cfg_path.exists());
    let cfg_json: Value =
        serde_json::from_str(&std::fs::read_to_string(&cfg_path).unwrap()).unwrap();
    assert_eq!(cfg_json["profiles"]["e2e"]["base_url"], f.base);
    assert_eq!(cfg_json["profiles"]["e2e"]["pin"], f.pin);
    assert_eq!(cfg_json["profiles"]["e2e"]["device_name"], "CLI E2E");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&cfg_path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let tokens = cfg_dir.join("tokens-e2e.json");
        assert!(tokens.exists());
        assert!(!cfg_dir.join("tokens.json").exists());
        assert_eq!(
            std::fs::metadata(&tokens).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    // info: public server metadata over pinned TLS.
    let out = run_cli(cfg_dir, &["--profile", "e2e", "--json", "info"], None).await;
    let info = assert_json_ok(&out, &["info"]);
    assert_eq!(info["name"], "client-test");
    assert!(info["version"].is_string());
    assert!(
        info["modules"]
            .as_array()
            .unwrap()
            .iter()
            .any(|m| m["id"] == "system")
    );
    assert_eq!(info["capabilities"]["monitor"], true);

    // status: monitor.snapshot.get summary.
    let out = run_cli(cfg_dir, &["--profile", "e2e", "--json", "status"], None).await;
    let status = assert_json_ok(&out, &["status"]);
    assert!(status["hostname"].is_string());
    assert!(status["mem"]["total"].as_u64().unwrap() > 0);
    let out = run_cli(cfg_dir, &["--profile", "e2e", "status"], None).await;
    assert!(out.status.success(), "{}", stderr_text(&out));
    assert!(stdout_text(&out).contains("Хост:"));

    // doctor checks info, session and WS.
    let out = run_cli(cfg_dir, &["--profile", "e2e", "--json", "doctor"], None).await;
    let doctor = assert_json_ok(&out, &["doctor"]);
    assert_eq!(doctor["ok"], true);
    let checks = doctor["checks"].as_array().unwrap();
    assert!(checks.len() >= 4);
    assert!(checks.iter().all(|c| c["ok"] == true), "{doctor}");

    // services list works without requiring systemd (error is reported gracefully).
    let out = run_cli(
        cfg_dir,
        &[
            "--profile",
            "e2e",
            "--json",
            "services",
            "list",
            "--scope",
            "user",
        ],
        None,
    )
    .await;
    let services = assert_json_ok(&out, &["services", "list"]);
    assert_eq!(services["scope"], "user");
    assert!(services["services"].is_array());

    // files: ls/read/mkdir/rename/move against an isolated OS temp dir owned by this test.
    let fs_root = tempfile::Builder::new()
        .prefix("trihelmctl-fs-")
        .tempdir()
        .unwrap();
    let hello = fs_root.path().join("hello.txt");
    std::fs::write(&hello, "привет").unwrap();
    let dir_str = fs_root.path().to_string_lossy().to_string();

    let out = run_cli(
        cfg_dir,
        &["--profile", "e2e", "--json", "files", "ls", &dir_str],
        None,
    )
    .await;
    let listed = assert_json_ok(&out, &["files", "ls"]);
    let entries = listed["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0]["name"], "hello.txt");

    let hello_str = hello.to_string_lossy().to_string();
    let out = run_cli(
        cfg_dir,
        &["--profile", "e2e", "--json", "files", "read", &hello_str],
        None,
    )
    .await;
    let read = assert_json_ok(&out, &["files", "read"]);
    assert_eq!(read["content"], "привет");
    let out = run_cli(
        cfg_dir,
        &["--profile", "e2e", "files", "read", &hello_str],
        None,
    )
    .await;
    assert!(out.status.success(), "{}", stderr_text(&out));
    assert!(stdout_text(&out).contains("привет"));

    // files upload/download: chunked round-trip, overwrite guard, overwrite with step-up.
    let source_bytes: Vec<u8> = (0..70_000u32).map(|i| (i % 251) as u8).collect();
    let upload_local = fs_root.path().join("upload-source.bin");
    std::fs::write(&upload_local, &source_bytes).unwrap();
    let upload_local_str = upload_local.to_string_lossy().to_string();
    let remote = fs_root.path().join("uploaded.bin");
    let remote_str = remote.to_string_lossy().to_string();
    let out = run_cli(
        cfg_dir,
        &[
            "--profile",
            "e2e",
            "--json",
            "files",
            "upload",
            &upload_local_str,
            &remote_str,
        ],
        None,
    )
    .await;
    let uploaded = assert_json_ok(&out, &["files", "upload"]);
    assert_eq!(uploaded["entry"]["size"], 70_000);
    assert_eq!(uploaded["entry"]["name"], "uploaded.bin");
    assert_eq!(std::fs::read(&remote).unwrap(), source_bytes);

    let download_out = fs_root.path().join("downloaded.bin");
    let download_out_str = download_out.to_string_lossy().to_string();
    let out = run_cli(
        cfg_dir,
        &[
            "--profile",
            "e2e",
            "--json",
            "files",
            "download",
            &remote_str,
            "--output",
            &download_out_str,
        ],
        None,
    )
    .await;
    let downloaded = assert_json_ok(&out, &["files", "download"]);
    assert_eq!(downloaded["bytes"], 70_000);
    assert_eq!(std::fs::read(&download_out).unwrap(), source_bytes);
    // Existing local output is not overwritten without --overwrite.
    let out = run_cli(
        cfg_dir,
        &[
            "--profile",
            "e2e",
            "files",
            "download",
            &remote_str,
            "--output",
            &download_out_str,
        ],
        None,
    )
    .await;
    assert_eq!(out.status.code(), Some(2), "{}", stderr_text(&out));
    assert!(stderr_text(&out).contains("--overwrite"));
    // Raw stdout download ("-") returns exact bytes.
    let out = run_cli(
        cfg_dir,
        &[
            "--profile",
            "e2e",
            "files",
            "download",
            &remote_str,
            "--output",
            "-",
        ],
        None,
    )
    .await;
    assert!(out.status.success(), "{}", stderr_text(&out));
    assert_eq!(out.stdout, source_bytes);

    // Upload without overwrite refuses to clobber an existing remote file.
    let out = run_cli(
        cfg_dir,
        &[
            "--profile",
            "e2e",
            "files",
            "upload",
            &upload_local_str,
            &remote_str,
        ],
        None,
    )
    .await;
    assert_eq!(out.status.code(), Some(1), "{}", stderr_text(&out));
    assert!(
        stderr_text(&out).contains("уже существует"),
        "{}",
        stderr_text(&out)
    );
    // Overwrite without --yes is blocked in non-interactive mode before any RPC.
    let out = run_cli(
        cfg_dir,
        &[
            "--profile",
            "e2e",
            "files",
            "upload",
            &upload_local_str,
            &remote_str,
            "--overwrite",
        ],
        None,
    )
    .await;
    assert_eq!(out.status.code(), Some(2), "{}", stderr_text(&out));
    assert!(stdout_text(&out).is_empty());

    let created = fs_root.path().join("created");
    let created_str = created.to_string_lossy().to_string();
    let out = run_cli(
        cfg_dir,
        &[
            "--profile",
            "e2e",
            "--json",
            "files",
            "mkdir",
            &dir_str,
            "created",
        ],
        None,
    )
    .await;
    assert_json_ok(&out, &["files", "mkdir"]);
    assert!(created.is_dir(), "fs.mkdir should create the directory");
    let listed_out = run_cli(
        cfg_dir,
        &["--profile", "e2e", "--json", "files", "ls", &dir_str],
        None,
    )
    .await;
    let listed = assert_json_ok(&listed_out, &["files", "ls after mkdir"]);
    assert!(
        listed["entries"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["name"] == "created")
    );

    let renamed = fs_root.path().join("renamed");
    let renamed_str = renamed.to_string_lossy().to_string();
    let out = run_cli(
        cfg_dir,
        &[
            "--profile",
            "e2e",
            "--json",
            "files",
            "rename",
            &created_str,
            "renamed",
        ],
        None,
    )
    .await;
    assert_json_ok(&out, &["files", "rename"]);
    assert!(renamed.is_dir());
    assert!(!created.exists());

    let dest = fs_root.path().join("dest");
    std::fs::create_dir_all(&dest).unwrap();
    let dest_str = dest.to_string_lossy().to_string();
    let out = run_cli(
        cfg_dir,
        &[
            "--profile",
            "e2e",
            "--json",
            "files",
            "move",
            &renamed_str,
            "--dest",
            &dest_str,
            "--on-conflict",
            "fail",
        ],
        None,
    )
    .await;
    let moved = assert_json_ok(&out, &["files", "move"]);
    assert_eq!(moved["ok"], true);
    assert!(dest.join("renamed").is_dir());
    assert!(!renamed.exists());

    // Destructive confirmation: non-interactive without --yes exits 2 before touching files.
    let protected = fs_root.path().join("do-not-rm.txt");
    std::fs::write(&protected, "keep").unwrap();
    let protected_str = protected.to_string_lossy().to_string();
    let out = run_cli(
        cfg_dir,
        &["--profile", "e2e", "files", "rm", &protected_str],
        None,
    )
    .await;
    assert_eq!(out.status.code(), Some(2), "{}", stderr_text(&out));
    assert!(stderr_text(&out).contains("--yes"), "{}", stderr_text(&out));
    assert!(protected.exists(), "declined/blocked rm must not delete");
    let out = run_cli(
        cfg_dir,
        &[
            "--profile",
            "e2e",
            "files",
            "move",
            &protected_str,
            "--dest",
            &dest_str,
            "--on-conflict",
            "overwrite",
        ],
        None,
    )
    .await;
    assert_eq!(out.status.code(), Some(2), "{}", stderr_text(&out));
    assert!(stderr_text(&out).contains("--yes"), "{}", stderr_text(&out));
    assert!(protected.exists(), "blocked overwrite must not move");

    // docker ps must not fail when Docker is unavailable.
    let out = run_cli(
        cfg_dir,
        &["--profile", "e2e", "--json", "docker", "ps"],
        None,
    )
    .await;
    let docker = assert_json_ok(&out, &["docker", "ps"]);
    assert!(docker["containers"].is_array());
    assert!(docker["available"].is_boolean());
    let out = run_cli(cfg_dir, &["--profile", "e2e", "docker", "ps"], None).await;
    assert!(out.status.success(), "{}", stderr_text(&out));

    // docker compose list.
    let out = run_cli(
        cfg_dir,
        &["--profile", "e2e", "--json", "docker", "compose", "list"],
        None,
    )
    .await;
    let compose = assert_json_ok(&out, &["docker", "compose", "list"]);
    assert!(compose["projects"].is_array(), "{compose}");

    // net interfaces and routes.
    let out = run_cli(
        cfg_dir,
        &["--profile", "e2e", "--json", "net", "interfaces"],
        None,
    )
    .await;
    let interfaces = assert_json_ok(&out, &["net", "interfaces"]);
    assert!(!interfaces["interfaces"].as_array().unwrap().is_empty());

    let out = run_cli(
        cfg_dir,
        &["--profile", "e2e", "--json", "net", "routes"],
        None,
    )
    .await;
    let routes = assert_json_ok(&out, &["net", "routes"]);
    assert!(routes["routes"].is_array(), "{routes}");
    assert!(routes["dns"].is_object(), "{routes}");

    // audit.list.
    let out = run_cli(
        cfg_dir,
        &["--profile", "e2e", "--json", "audit", "--limit", "20"],
        None,
    )
    .await;
    let audit = assert_json_ok(&out, &["audit"]);
    assert!(audit["events"].is_array());
    let out = run_cli(
        cfg_dir,
        &["--profile", "e2e", "audit", "--limit", "5"],
        None,
    )
    .await;
    assert!(out.status.success(), "{}", stderr_text(&out));

    // ssh profiles: CRUD against the real terminal module.
    let out = run_cli(
        cfg_dir,
        &["--profile", "e2e", "--json", "ssh", "list"],
        None,
    )
    .await;
    let ssh_list = assert_json_ok(&out, &["ssh", "list"]);
    assert!(ssh_list["profiles"].is_array());

    let out = run_cli(
        cfg_dir,
        &[
            "--profile",
            "e2e",
            "--json",
            "ssh",
            "add",
            "--name",
            "E2E SSH",
            "--host",
            "192.0.2.10",
            "--port",
            "2222",
            "--user",
            "admin",
        ],
        None,
    )
    .await;
    let profile = assert_json_ok(&out, &["ssh", "add"]);
    let profile_id = profile["id"].as_str().unwrap().to_string();
    assert_eq!(profile["name"], "E2E SSH");
    assert_eq!(profile["host"], "192.0.2.10");
    assert_eq!(profile["port"], 2222);
    assert_eq!(profile["user"], "admin");
    assert!(profile["key_path"].is_null());

    let out = run_cli(cfg_dir, &["--profile", "e2e", "ssh", "list"], None).await;
    assert!(out.status.success(), "{}", stderr_text(&out));
    assert!(stdout_text(&out).contains(&profile_id));
    assert!(stdout_text(&out).contains("E2E SSH"));

    let out = run_cli(
        cfg_dir,
        &[
            "--profile",
            "e2e",
            "--json",
            "ssh",
            "add",
            "--name",
            "Bad key",
            "--host",
            "192.0.2.10",
            "--port",
            "22",
            "--user",
            "admin",
            "--key-path",
            "/nonexistent-panel-key",
        ],
        None,
    )
    .await;
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    assert!(
        stderr_text(&out).to_lowercase().contains("ключ"),
        "{}",
        stderr_text(&out)
    );

    let out = run_cli(
        cfg_dir,
        &["--profile", "e2e", "--json", "ssh", "rm", &profile_id],
        None,
    )
    .await;
    let removed = assert_json_ok(&out, &["ssh", "rm"]);
    assert_eq!(removed["deleted"], true);

    // firewall: status/preview work read-only; apply requires step-up TOTP.
    let out = run_cli(
        cfg_dir,
        &["--profile", "e2e", "--json", "firewall", "status"],
        None,
    )
    .await;
    let firewall_status = assert_json_ok(&out, &["firewall", "status"]);
    assert!(firewall_status["enabled"].is_boolean());
    assert!(firewall_status["rules"].is_array());
    assert!(firewall_status["revision"].is_u64());
    let out = run_cli(cfg_dir, &["--profile", "e2e", "firewall", "status"], None).await;
    assert!(out.status.success(), "{}", stderr_text(&out));
    assert!(stdout_text(&out).contains("Ревизия:"));
    assert!(stdout_text(&out).contains("Ожидает подтверждения:"));

    let rules_path = fs_root.path().join("firewall-rules.json");
    std::fs::write(
        &rules_path,
        r#"[{"id":"web","action":"restrict","proto":"tcp","port":8080,"sources":["192.0.2.0/24"]}]"#,
    )
    .unwrap();
    let rules_str = rules_path.to_string_lossy().to_string();
    let out = run_cli(
        cfg_dir,
        &[
            "--profile",
            "e2e",
            "--json",
            "firewall",
            "preview",
            "--rules",
            &rules_str,
        ],
        None,
    )
    .await;
    let preview = assert_json_ok(&out, &["firewall", "preview"]);
    assert_eq!(preview["protected_ok"], true);
    assert!(
        preview["ruleset"]
            .as_str()
            .unwrap()
            .contains("table inet trihelm")
    );
    assert!(preview["warnings"].is_array());
    let out = run_cli(
        cfg_dir,
        &[
            "--profile",
            "e2e",
            "firewall",
            "preview",
            "--rules",
            &rules_str,
        ],
        None,
    )
    .await;
    assert!(out.status.success(), "{}", stderr_text(&out));
    assert!(stdout_text(&out).contains("table inet trihelm"));

    let out = run_cli(
        cfg_dir,
        &["--profile", "e2e", "--json", "firewall", "preview"],
        None,
    )
    .await;
    let preview_current = assert_json_ok(&out, &["firewall", "preview"]);
    assert_eq!(preview_current["protected_ok"], true);

    let out = run_cli(
        cfg_dir,
        &[
            "--profile",
            "e2e",
            "--json",
            "firewall",
            "preview",
            "--rules",
            "-",
        ],
        Some(r#"{"rules":[]}"#),
    )
    .await;
    let preview_stdin = assert_json_ok(&out, &["firewall", "preview stdin"]);
    assert_eq!(preview_stdin["protected_ok"], true);
    assert!(!preview_stdin["warnings"].as_array().unwrap().is_empty());

    let out = run_cli(
        cfg_dir,
        &[
            "--profile",
            "e2e",
            "--json",
            "firewall",
            "apply",
            "--rules",
            &rules_str,
        ],
        None,
    )
    .await;
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    let err = stderr_text(&out).to_lowercase();
    assert!(err.contains("требуется подтверждение totp"), "{err}");
    assert!(err.contains("firewall.apply"), "{err}");
    assert!(err.contains("1003"), "{err}");
    assert!(err.contains("--step-up-stdin"), "{err}");

    let bad_rules_path = fs_root.path().join("bad-firewall-rules.json");
    std::fs::write(
        &bad_rules_path,
        r#"[{"id":"web","action":"block","proto":"tcp","port":8080,"sources":["10.0.0.1"]}]"#,
    )
    .unwrap();
    let bad_rules_str = bad_rules_path.to_string_lossy().to_string();
    let out = run_cli(
        cfg_dir,
        &[
            "--profile",
            "e2e",
            "--json",
            "firewall",
            "apply",
            "--rules",
            &bad_rules_str,
        ],
        None,
    )
    .await;
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    assert!(
        stderr_text(&out).contains("block не принимает sources"),
        "{}",
        stderr_text(&out)
    );

    // logout revokes the session, clears tokens and keeps the profile config.
    let out = run_cli(cfg_dir, &["--profile", "e2e", "--json", "logout"], None).await;
    let logout = assert_json_ok(&out, &["logout"]);
    assert_eq!(logout["ok"], true);
    assert_eq!(logout["local_cleared"], true);
    assert!(cfg_path.exists());
    #[cfg(unix)]
    assert!(!cfg_dir.join("tokens-e2e.json").exists());

    let out = run_cli(cfg_dir, &["--profile", "e2e", "--json", "status"], None).await;
    assert_eq!(out.status.code(), Some(1));
    assert!(
        stderr_text(&out).contains("сессия не найдена"),
        "{}",
        stderr_text(&out)
    );
    assert!(out.stdout.is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn upload_overwrite_with_step_up_totp() {
    let f = fixture().await;
    let config_dir = tempfile::tempdir().unwrap();
    let cfg_dir = config_dir.path();

    // Recovery-code login leaves the TOTP code unused for the step-up below.
    let stdin = format!("trihelm-e2e-passphrase\n{}\n", f.recovery_code);
    let login_args = [
        "--profile",
        "up",
        "--json",
        "login",
        "--url",
        &f.base,
        "--pin",
        &f.pin,
        "--device-name",
        "Upload PC",
        "--method",
        "recovery",
        "--password-stdin",
    ];
    let out = run_cli(cfg_dir, &login_args, Some(&stdin)).await;
    assert_json_ok(&out, &login_args);

    let root = tempfile::tempdir().unwrap();
    let local = root.path().join("local.bin");
    let remote = root.path().join("remote.bin");
    let local_str = local.to_string_lossy().to_string();
    let remote_str = remote.to_string_lossy().to_string();
    std::fs::write(&local, b"first version").unwrap();

    let out = run_cli(
        cfg_dir,
        &[
            "--profile",
            "up",
            "--json",
            "files",
            "upload",
            &local_str,
            &remote_str,
        ],
        None,
    )
    .await;
    assert_json_ok(&out, &["files upload first"]);
    assert_eq!(std::fs::read(&remote).unwrap(), b"first version");

    // Re-uploading to the same path without --overwrite fails with already exists.
    let out = run_cli(
        cfg_dir,
        &[
            "--profile",
            "up",
            "--json",
            "files",
            "upload",
            &local_str,
            &remote_str,
        ],
        None,
    )
    .await;
    assert_eq!(out.status.code(), Some(1));
    assert!(
        stderr_text(&out).contains("уже существует"),
        "{}",
        stderr_text(&out)
    );

    // Overwrite needs step-up; without stdin TOTP it fails with a 1003 hint.
    std::fs::write(&local, b"updated content").unwrap();
    let out = run_cli(
        cfg_dir,
        &[
            "--profile",
            "up",
            "--json",
            "--yes",
            "files",
            "upload",
            &local_str,
            &remote_str,
            "--overwrite",
        ],
        None,
    )
    .await;
    assert_eq!(out.status.code(), Some(1));
    let err = stderr_text(&out).to_lowercase();
    assert!(err.contains("totp") || err.contains("1003"), "{err}");
    assert_eq!(std::fs::read(&remote).unwrap(), b"first version");

    // With TOTP on stdin the begin/chunk/finish sequence completes and replaces content.
    let code = f.handle.state.auth.local_totp_code().await.unwrap();
    let out = run_cli(
        cfg_dir,
        &[
            "--profile",
            "up",
            "--json",
            "--yes",
            "--step-up-stdin",
            "files",
            "upload",
            &local_str,
            &remote_str,
            "--overwrite",
        ],
        Some(&format!("{code}\n")),
    )
    .await;
    let overwritten = assert_json_ok(&out, &["files upload overwrite"]);
    assert_eq!(overwritten["entry"]["size"], 15);
    assert_eq!(std::fs::read(&remote).unwrap(), b"updated content");
}

#[tokio::test]
async fn local_argument_and_missing_config_errors() {
    let config_dir = tempfile::tempdir().unwrap();
    let cfg_dir = config_dir.path();

    let out = run_cli(cfg_dir, &["--help"], None).await;
    assert!(out.status.success());
    assert!(stdout_text(&out).contains("trihelmctl"));

    let out = run_cli(
        cfg_dir,
        &[
            "login",
            "--url",
            "https://127.0.0.1:9443",
            "--pin",
            &"a".repeat(64),
        ],
        None,
    )
    .await;
    assert_eq!(out.status.code(), Some(2));
    assert!(
        stderr_text(&out).contains("password-stdin"),
        "{}",
        stderr_text(&out)
    );

    let out = run_cli(
        cfg_dir,
        &[
            "login",
            "--url",
            "https://127.0.0.1:9443",
            "--pin",
            "bad",
            "--password-stdin",
        ],
        None,
    )
    .await;
    assert_eq!(out.status.code(), Some(2));

    let out = run_cli(cfg_dir, &["--profile", "e2e", "status"], None).await;
    assert_eq!(out.status.code(), Some(1));
    assert!(
        stderr_text(&out).contains("профиль"),
        "{}",
        stderr_text(&out)
    );

    let out = run_cli(cfg_dir, &["unknown-command"], None).await;
    assert_eq!(out.status.code(), Some(2));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_profiles_have_isolated_tokens_and_sessions() {
    let f = fixture().await;
    let config_dir = tempfile::tempdir().unwrap();
    let cfg_dir = config_dir.path();

    // Profile alpha logs in with TOTP.
    let code = f.handle.state.auth.local_totp_code().await.unwrap();
    let alpha_stdin = format!("trihelm-e2e-passphrase\n{code}\n");
    let alpha_args = [
        "--profile",
        "alpha",
        "--json",
        "login",
        "--url",
        &f.base,
        "--pin",
        &f.pin,
        "--device-name",
        "Alpha PC",
        "--password-stdin",
    ];
    let out = run_cli(cfg_dir, &alpha_args, Some(&alpha_stdin)).await;
    let logged = assert_json_ok(&out, &alpha_args);
    assert_eq!(logged["profile"], "alpha");

    // Profile beta logs in on the same server via a recovery code (TOTP step already used).
    let beta_stdin = format!("trihelm-e2e-passphrase\n{}\n", f.recovery_code);
    let beta_args = [
        "--profile",
        "beta",
        "--json",
        "login",
        "--url",
        &f.base,
        "--pin",
        &f.pin,
        "--device-name",
        "Beta PC",
        "--method",
        "recovery",
        "--password-stdin",
    ];
    let out = run_cli(cfg_dir, &beta_args, Some(&beta_stdin)).await;
    let logged = assert_json_ok(&out, &beta_args);
    assert_eq!(logged["profile"], "beta");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for name in ["alpha", "beta"] {
            let path = cfg_dir.join(format!("tokens-{name}.json"));
            assert!(path.exists(), "missing {}", path.display());
            assert_eq!(
                std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        assert!(!cfg_dir.join("tokens.json").exists());
    }

    for profile in ["alpha", "beta"] {
        let out = run_cli(cfg_dir, &["--profile", profile, "--json", "status"], None).await;
        let status = assert_json_ok(&out, &["status", profile]);
        assert!(status["hostname"].is_string());
    }

    // Logging out one profile keeps the other profile's tokens and session intact.
    let out = run_cli(cfg_dir, &["--profile", "alpha", "--json", "logout"], None).await;
    let logout = assert_json_ok(&out, &["logout", "alpha"]);
    assert_eq!(logout["local_cleared"], true);
    #[cfg(unix)]
    {
        assert!(!cfg_dir.join("tokens-alpha.json").exists());
        assert!(cfg_dir.join("tokens-beta.json").exists());
    }

    let out = run_cli(cfg_dir, &["--profile", "beta", "--json", "status"], None).await;
    let status = assert_json_ok(&out, &["status beta after alpha logout"]);
    assert!(status["hostname"].is_string());

    let out = run_cli(cfg_dir, &["--profile", "alpha", "--json", "status"], None).await;
    assert_eq!(out.status.code(), Some(1));
    assert!(
        stderr_text(&out).contains("сессия не найдена"),
        "{}",
        stderr_text(&out)
    );

    let cfg_json: Value =
        serde_json::from_str(&std::fs::read_to_string(cfg_dir.join("config.json")).unwrap())
            .unwrap();
    assert_eq!(cfg_json["profiles"]["alpha"]["device_name"], "Alpha PC");
    assert_eq!(cfg_json["profiles"]["beta"]["device_name"], "Beta PC");
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn step_up_stdin_elevates_firewall_apply() {
    let f = fixture().await;
    let (helper_task, helper_calls) = start_fake_helper(&f.helper_socket).await;
    let config_dir = tempfile::tempdir().unwrap();
    let cfg_dir = config_dir.path();

    // Login via recovery code so the current TOTP step is still unused for step-up.
    let stdin = format!("trihelm-e2e-passphrase\n{}\n", f.recovery_code);
    let login_args = [
        "--profile",
        "stepup",
        "--json",
        "login",
        "--url",
        &f.base,
        "--pin",
        &f.pin,
        "--device-name",
        "StepUp PC",
        "--method",
        "recovery",
        "--password-stdin",
    ];
    let out = run_cli(cfg_dir, &login_args, Some(&stdin)).await;
    assert_json_ok(&out, &login_args);

    let rules_path = cfg_dir.join("rules.json");
    std::fs::write(&rules_path, "[]").unwrap();
    let rules_str = rules_path.to_string_lossy().to_string();

    // Non-interactive without --step-up-stdin: clear error with RPC code 1003 and flag hint.
    let out = run_cli(
        cfg_dir,
        &[
            "--profile",
            "stepup",
            "--json",
            "firewall",
            "apply",
            "--rules",
            &rules_str,
        ],
        None,
    )
    .await;
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    let err = stderr_text(&out).to_lowercase();
    assert!(err.contains("требуется подтверждение totp"), "{err}");
    assert!(err.contains("1003"), "{err}");
    assert!(err.contains("--step-up-stdin"), "{err}");
    assert_eq!(helper_calls.load(Ordering::SeqCst), 0);

    // With a fresh TOTP on stdin, step-up runs once and the apply is retried successfully.
    let code = f.handle.state.auth.local_totp_code().await.unwrap();
    let out = run_cli(
        cfg_dir,
        &[
            "--profile",
            "stepup",
            "--json",
            "--step-up-stdin",
            "firewall",
            "apply",
            "--rules",
            &rules_str,
        ],
        Some(&format!("{code}\n")),
    )
    .await;
    let applied = assert_json_ok(&out, &["step-up firewall apply"]);
    assert!(
        applied["tx_id"].as_str().is_some_and(|tx| !tx.is_empty()),
        "{applied}"
    );
    assert!(helper_calls.load(Ordering::SeqCst) >= 1);
    assert!(!stdout_text(&out).contains(&code));
    assert!(!stderr_text(&out).contains(&code));
    helper_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn non_interactive_token_rpc_and_fleet_nodes() {
    let f = fixture().await;
    let config_dir = tempfile::tempdir().unwrap();
    let cfg_dir = config_dir.path();

    let stdin = format!("trihelm-e2e-passphrase\n{}\n", f.recovery_code);
    let login_args = [
        "--profile",
        "auto",
        "--json",
        "login",
        "--url",
        &f.base,
        "--pin",
        &f.pin,
        "--device-name",
        "Automation PC",
        "--method",
        "recovery",
        "--password-stdin",
    ];
    let out = run_cli(cfg_dir, &login_args, Some(&stdin)).await;
    assert_json_ok(&out, &login_args);

    // Create a read-scoped token; the secret is printed once and step-up uses stdin TOTP.
    let code = f.handle.state.auth.local_totp_code().await.unwrap();
    let create_args = [
        "--profile",
        "auto",
        "--json",
        "--step-up-stdin",
        "token",
        "create",
        "ci-read",
        "--scopes",
        "read",
    ];
    let out = run_cli(cfg_dir, &create_args, Some(&format!("{code}\n"))).await;
    let created = assert_json_ok(&out, &create_args);
    let token = created["token"].as_str().unwrap().to_string();
    assert!(token.starts_with("trihelm_pat_"));
    let token_id = created["info"]["id"].as_str().unwrap().to_string();
    assert!(!stderr_text(&out).contains(&code));

    let out = run_cli(
        cfg_dir,
        &["--profile", "auto", "--json", "token", "list"],
        None,
    )
    .await;
    let list = assert_json_ok(&out, &["token", "list"]);
    assert_eq!(list["tokens"].as_array().unwrap().len(), 1);
    assert!(!stdout_text(&out).contains(&token));

    // Fully non-interactive RPC with explicit URL/pin/token and no saved profile.
    let empty_dir = tempfile::tempdir().unwrap();
    let rpc_args = [
        "--json",
        "--url",
        &f.base,
        "--pin",
        &f.pin,
        "--token",
        &token,
        "rpc",
        "monitor.snapshot.get",
        "--params",
        "{}",
    ];
    let out = run_cli(empty_dir.path(), &rpc_args, None).await;
    let snap = assert_json_ok(&out, &rpc_args);
    assert!(snap["mem"]["total"].as_u64().unwrap() > 0);

    let nodes_args = [
        "--json", "--url", &f.base, "--pin", &f.pin, "--token", &token, "fleet", "nodes",
    ];
    let out = run_cli(empty_dir.path(), &nodes_args, None).await;
    let nodes = assert_json_ok(&out, &nodes_args);
    let local = nodes["nodes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|n| n["id"] == "local")
        .expect("local node listed");
    assert_eq!(local["online"], true);

    // Read token cannot call mutating RPC over HTTP.
    let denied_args = [
        "--json",
        "--url",
        &f.base,
        "--pin",
        &f.pin,
        "--token",
        &token,
        "rpc",
        "docker.compose.action",
        "--params",
        r#"{"project":"x","action":"up"}"#,
    ];
    let out = run_cli(empty_dir.path(), &denied_args, None).await;
    assert_eq!(out.status.code(), Some(1));
    assert!(stderr_text(&out).contains("1002"), "{}", stderr_text(&out));

    // Revoke via saved profile and confirm the token stops working.
    let revoke_args = ["--profile", "auto", "--json", "token", "revoke", &token_id];
    let out = run_cli(cfg_dir, &revoke_args, None).await;
    let revoked = assert_json_ok(&out, &revoke_args);
    assert_eq!(revoked["revoked"], true);
    let out = run_cli(empty_dir.path(), &rpc_args, None).await;
    assert_eq!(out.status.code(), Some(1));
}

#[tokio::test]
async fn policy_cli_create_evaluate_update_delete() {
    let f = fixture().await;
    let config_dir = tempfile::tempdir().unwrap();
    let cfg_dir = config_dir.path();
    let stdin = format!("trihelm-e2e-passphrase\n{}\n", f.recovery_code);
    let login_args = [
        "--profile",
        "pol",
        "--json",
        "login",
        "--url",
        &f.base,
        "--pin",
        &f.pin,
        "--device-name",
        "Policy PC",
        "--method",
        "recovery",
        "--password-stdin",
    ];
    let out = run_cli(cfg_dir, &login_args, Some(&stdin)).await;
    assert_json_ok(&out, &login_args);

    let create_args = [
        "--profile",
        "pol",
        "--json",
        "policy",
        "create",
        "Root exists",
        "user_exists",
        "root",
    ];
    let out = run_cli(cfg_dir, &create_args, None).await;
    let created = assert_json_ok(&out, &create_args);
    let root_id = created["id"].as_str().unwrap().to_string();
    assert!(root_id.starts_with("pol_"));

    let ok_args = ["--profile", "pol", "--json", "policy", "evaluate", &root_id];
    let out = run_cli(cfg_dir, &ok_args, None).await;
    let report = assert_json_ok(&out, &ok_args);
    assert_eq!(report["total"], 1);
    assert_eq!(report["ok"], 1);

    let drift_args = [
        "--profile",
        "pol",
        "--json",
        "policy",
        "create",
        "Missing user",
        "user_exists",
        "missing_policy_user",
    ];
    let out = run_cli(cfg_dir, &drift_args, None).await;
    let drift = assert_json_ok(&out, &drift_args);
    let drift_id = drift["id"].as_str().unwrap().to_string();

    // Drift produces exit code 1 even with --json, while JSON remains machine-readable.
    let eval_args = ["--profile", "pol", "--json", "policy", "evaluate"];
    let out = run_cli(cfg_dir, &eval_args, None).await;
    assert_eq!(out.status.code(), Some(1));
    let report: Value = serde_json::from_str(&stdout_text(&out)).unwrap();
    assert_eq!(report["total"], 2);
    assert_eq!(report["ok"], 1);
    assert_eq!(report["drift"], 1);

    let update_args = [
        "--profile",
        "pol",
        "--json",
        "policy",
        "update",
        &drift_id,
        "--disable",
        "--name",
        "Disabled missing user",
    ];
    let out = run_cli(cfg_dir, &update_args, None).await;
    let updated = assert_json_ok(&out, &update_args);
    assert_eq!(updated["enabled"], false);
    assert_eq!(updated["name"], "Disabled missing user");

    let eval_args = ["--profile", "pol", "--json", "policy", "evaluate"];
    let out = run_cli(cfg_dir, &eval_args, None).await;
    let report = assert_json_ok(&out, &eval_args);
    assert_eq!(report["skipped"], 1);
    assert_eq!(report["drift"], 0);

    let delete_args = ["--profile", "pol", "--json", "policy", "delete", &drift_id];
    let out = run_cli(cfg_dir, &delete_args, None).await;
    let deleted = assert_json_ok(&out, &delete_args);
    assert_eq!(deleted["deleted"], true);

    let list_args = ["--profile", "pol", "--json", "policy", "list"];
    let out = run_cli(cfg_dir, &list_args, None).await;
    let list = assert_json_ok(&out, &list_args);
    assert_eq!(list["policies"].as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn storage_cli_raid_actions_with_fake_helper() {
    let f = fixture().await;
    let (_helper_task, calls) = start_fake_helper(&f.helper_socket).await;
    let config_dir = tempfile::tempdir().unwrap();
    let cfg_dir = config_dir.path();
    let stdin = format!("trihelm-e2e-passphrase\n{}\n", f.recovery_code);
    let login_args = [
        "--profile",
        "stor",
        "--json",
        "login",
        "--url",
        &f.base,
        "--pin",
        &f.pin,
        "--device-name",
        "Storage PC",
        "--method",
        "recovery",
        "--password-stdin",
    ];
    let out = run_cli(cfg_dir, &login_args, Some(&stdin)).await;
    assert_json_ok(&out, &login_args);

    // RAID create requires confirmation + TOTP step-up and goes through the typed helper.
    let code = f.handle.state.auth.local_totp_code().await.unwrap();
    let create_args = [
        "--profile",
        "stor",
        "--json",
        "--yes",
        "--step-up-stdin",
        "storage",
        "raid-create",
        "data",
        "raid1",
        "/dev/sda1",
        "/dev/sdb1",
    ];
    let out = run_cli(cfg_dir, &create_args, Some(&format!("{code}\n"))).await;
    let created = assert_json_ok(&out, &create_args);
    assert_eq!(created["ok"], true);
    assert!(
        created["message"]
            .as_str()
            .unwrap()
            .contains("/dev/md/data")
    );
    assert!(!stderr_text(&out).contains(&code));

    // Elevation persists; raid stop works without another TOTP prompt.
    let stop_args = [
        "--profile",
        "stor",
        "--json",
        "--yes",
        "storage",
        "raid-stop",
        "data",
    ];
    let out = run_cli(cfg_dir, &stop_args, None).await;
    let stopped = assert_json_ok(&out, &stop_args);
    assert!(stopped["message"].as_str().unwrap().contains("остановлен"));
    assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 2);

    // Invalid level is rejected by the agent before calling the helper.
    let bad_args = [
        "--profile",
        "stor",
        "--json",
        "--yes",
        "storage",
        "raid-create",
        "data",
        "raid9",
        "/dev/sda1",
        "/dev/sdb1",
    ];
    let out = run_cli(cfg_dir, &bad_args, None).await;
    assert_eq!(out.status.code(), Some(1));
    assert!(stderr_text(&out).contains("RAID"), "{}", stderr_text(&out));
    assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 2);

    // LUKS passphrase must be explicitly read from stdin.
    let pass_args = [
        "--profile",
        "stor",
        "--json",
        "--yes",
        "storage",
        "luks-format",
        "/dev/sdb1",
    ];
    let out = run_cli(cfg_dir, &pass_args, Some("trihelm-e2e-passphrase\n")).await;
    assert_eq!(out.status.code(), Some(2));
    assert!(stderr_text(&out).contains("--passphrase-stdin"));
}

#[tokio::test]
async fn policy_cli_remediate_reports_unsupported_and_requires_step_up() {
    let f = fixture().await;
    let config_dir = tempfile::tempdir().unwrap();
    let cfg_dir = config_dir.path();
    let stdin = format!("trihelm-e2e-passphrase\n{}\n", f.recovery_code);
    let login_args = [
        "--profile",
        "rem",
        "--json",
        "login",
        "--url",
        &f.base,
        "--pin",
        &f.pin,
        "--device-name",
        "Remediate PC",
        "--method",
        "recovery",
        "--password-stdin",
    ];
    let out = run_cli(cfg_dir, &login_args, Some(&stdin)).await;
    assert_json_ok(&out, &login_args);

    let missing = "/tmp/trihelm-cli-policy-missing-remediate-file";
    let _ = std::fs::remove_file(missing);
    let create_args = [
        "--profile",
        "rem",
        "--json",
        "policy",
        "create",
        "Missing file",
        "file_exists",
        missing,
    ];
    let out = run_cli(cfg_dir, &create_args, None).await;
    let created = assert_json_ok(&out, &create_args);
    let id = created["id"].as_str().unwrap().to_string();

    let code = f.handle.state.auth.local_totp_code().await.unwrap();
    let remediate_args = [
        "--profile",
        "rem",
        "--json",
        "--yes",
        "--step-up-stdin",
        "policy",
        "remediate",
        &id,
    ];
    let out = run_cli(cfg_dir, &remediate_args, Some(&format!("{code}\n"))).await;
    assert_eq!(out.status.code(), Some(1));
    let report: Value = serde_json::from_str(&stdout_text(&out)).unwrap();
    assert_eq!(report["total"], 1);
    assert_eq!(report["unsupported"], 1);
    assert_eq!(report["results"][0]["state"], "unsupported");
    assert!(!stderr_text(&out).contains(&code));
}
