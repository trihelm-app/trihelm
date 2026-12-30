#![forbid(unsafe_code)]
// Release builds are a GUI app: no console window on Windows. Debug/test builds keep
// the console so `cargo test` and diagnostics work normally.
#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

use rune::AppSpec;
use trihelm_client::{app, view};

const GOLOS_TEXT: &[u8] = include_bytes!("../assets/fonts/GolosText-Variable.ttf");
const JETBRAINS_MONO: &[u8] = include_bytes!("../assets/fonts/JetBrainsMono-Variable.ttf");

fn main() {
    // Auto-update helper mode: `panel --apply-update <new> <target> <pid>`.
    let args: Vec<String> = std::env::args().collect();
    if let Some(code) = trihelm_client_core::updater::maybe_run_apply_helper(&args) {
        std::process::exit(code);
    }

    // Single-instance lock for desktop launches; headless snapshot runs skip it.
    let headless = args
        .iter()
        .skip(1)
        .any(|a| matches!(a.as_str(), "--snap" | "--scene" | "--html" | "--size"));
    let _instance_lock = if headless {
        None
    } else {
        acquire_instance_lock()
    };

    rune::run(AppSpec::<app::AppState> {
        scenes: &[
            ("onboarding", app::scene_onboarding),
            ("login", app::scene_login),
            ("overview", app::scene_overview),
            ("overview-dark", app::scene_overview_dark),
            ("monitor", app::scene_monitor),
            ("terminal", app::scene_terminal),
            ("terminal-profiles", app::scene_terminal_profiles),
            ("terminal-tty", app::scene_terminal_tty),
            ("security", app::scene_security),
            ("settings", app::scene_settings),
            ("docker", app::scene_docker),
            ("network", app::scene_network),
            ("network-interfaces", app::scene_network_interfaces),
            ("network-ports", app::scene_network_ports),
            ("network-firewall", app::scene_network_firewall),
            ("files", app::scene_files),
            ("files-upload", app::scene_files_upload),
            ("files-disks", app::scene_files_disks),
            ("files-trash", app::scene_files_trash),
            ("files-search", app::scene_files_search),
            ("services", app::scene_services),
            ("logs", app::scene_logs),
            ("packages", app::scene_packages),
            ("host-users", app::scene_host_users),
            ("policies", app::scene_policies),
            ("resources", app::scene_resources),
            ("servers", app::scene_servers),
            ("remote", app::scene_remote),
            ("confirm", app::scene_confirm),
            ("stepup", app::scene_stepup),
            ("palette", app::scene_palette),
            ("collapsed", app::scene_collapsed),
        ],
        fonts: &[GOLOS_TEXT, JETBRAINS_MONO],
        families: ("Golos Text", "JetBrains Mono"),
        setup: Some(app::setup),
        poll: Some(app::poll),
        on_key: Some(app::on_key),
        min_size: Some((1080.0, 720.0)),
        ..AppSpec::new("Trihelm", (1280.0, 800.0), app::AppState::new, view::view)
    });
}

/// Keep one live UI instance per user. A second launch exits quietly instead of duplicating
/// background workers and token writes.
fn acquire_instance_lock() -> Option<std::fs::File> {
    let dir = app::config_dir();
    let _ = std::fs::create_dir_all(&dir);
    let path = dir.join("panel.lock");
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&path)
        .ok()?;
    match file.try_lock() {
        Ok(()) => Some(file),
        Err(std::fs::TryLockError::WouldBlock) => std::process::exit(0),
        Err(std::fs::TryLockError::Error(_)) => None,
    }
}
