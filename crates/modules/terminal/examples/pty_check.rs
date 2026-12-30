//! Manual diagnostic: open a PTY like the Terminal module does and check that the
//! login environment (XDG_RUNTIME_DIR, user systemd bus, sudo availability) works.
//! Run on the server: `cargo run -p trihelm-module-terminal --example pty_check`.

use std::time::Duration;
use tokio::time::timeout;
use trihelm_module_terminal::{SessionEvent, TerminalConfig, TerminalModule};
use trihelm_protocol::TerminalCreateRequest;

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let module = TerminalModule::new(TerminalConfig {
        shell: Some("/bin/bash".into()),
        cwd: "/home/admin".into(),
        ..TerminalConfig::default()
    });
    let resp = module
        .create_session(
            "diagnostic",
            &TerminalCreateRequest {
                cols: 120,
                rows: 30,
                ssh_profile: None,
            },
        )
        .expect("create session");
    let mut att = module
        .attach(&resp.session_id, "diagnostic", None)
        .expect("attach");
    att.write_input(b"echo XDG=$XDG_RUNTIME_DIR; echo DBUS=$DBUS_SESSION_BUS_ADDRESS; systemctl --user is-active demo-web; echo SYSTEMCTL_RC=$?; sudo -n true 2>&1; echo SUDO_RC=$?; exit\n").unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(8);
    let mut out = String::new();
    while tokio::time::Instant::now() < deadline {
        match timeout(Duration::from_millis(300), att.events.recv()).await {
            Ok(Ok(SessionEvent::Data { data, .. })) => {
                out.push_str(&String::from_utf8_lossy(&data))
            }
            Ok(Ok(SessionEvent::Exited { .. })) | Ok(Err(_)) => break,
            Err(_) => {}
        }
    }
    println!("{out}");
    let _ = module.close_session(&resp.session_id, "diagnostic", true);
    assert!(
        out.contains("SYSTEMCTL_RC=0"),
        "systemctl --user must work in PTY; output: {out}"
    );
    assert!(
        out.contains("SUDO_RC=1") || out.contains("SUDO_RC=0"),
        "sudo must be usable (password prompt, not NNP failure); output: {out}"
    );
    assert!(
        !out.contains("no new privileges"),
        "NoNewPrivileges must not block sudo"
    );
    println!("PTY_CHECK_OK");
}
