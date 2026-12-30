use std::collections::HashMap;
use std::path::PathBuf;

use trihelmctl::config::{Config, ProfileConfig, resolve_config_dir_from};

fn profile(url: &str) -> ProfileConfig {
    ProfileConfig {
        base_url: url.into(),
        pin: "a".repeat(64),
        device_name: "Test PC".into(),
    }
}

#[test]
fn config_dir_precedence() {
    let env = |pairs: &[(&str, &str)]| {
        let map: HashMap<String, String> = pairs
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect();
        move |key: &str| map.get(key).cloned()
    };

    let dir = resolve_config_dir_from(env(&[
        ("TRIHELMCTL_CONFIG_DIR", "/custom/trihelmctl"),
        ("XDG_CONFIG_HOME", "/xdg"),
        ("HOME", "/home/user"),
    ]))
    .unwrap();
    assert_eq!(dir, PathBuf::from("/custom/trihelmctl"));

    let dir = resolve_config_dir_from(env(&[
        ("TRIHELMCTL_CONFIG_DIR", ""),
        ("XDG_CONFIG_HOME", "/xdg"),
        ("HOME", "/home/user"),
    ]))
    .unwrap();
    assert_eq!(dir, PathBuf::from("/xdg/trihelmctl"));

    let dir = resolve_config_dir_from(env(&[("HOME", "/home/user")])).unwrap();
    assert_eq!(dir, PathBuf::from("/home/user/.config/trihelmctl"));

    // Legacy env variable is honored when the new one is absent.
    let dir = resolve_config_dir_from(env(&[
        ("PANELCTL_CONFIG_DIR", "/legacy/panelctl"),
        ("HOME", "/home/user"),
    ]))
    .unwrap();
    assert_eq!(dir, PathBuf::from("/legacy/panelctl"));

    let err = resolve_config_dir_from(env(&[])).unwrap_err();
    assert_eq!(err.code, 1);
}

#[test]
fn config_roundtrip_saves_private_file_and_profiles() {
    let base = tempfile::tempdir().unwrap();
    let dir = base.path().join("nested");
    let mut cfg = Config::default();
    cfg.set_profile("default", profile("https://192.0.2.10:9443"));
    cfg.set_profile("work", profile("https://work.example:9443"));
    cfg.save(&dir).unwrap();

    let path = Config::path(&dir);
    assert!(path.exists());
    let loaded = Config::load(&dir).unwrap();
    assert_eq!(loaded, cfg);
    assert_eq!(
        loaded.profile("work").unwrap().device_name,
        "Test PC".to_string()
    );
    assert!(loaded.profile("missing").is_none());

    let raw: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    assert_eq!(
        raw["profiles"]["default"]["base_url"],
        "https://192.0.2.10:9443"
    );
    assert_eq!(raw["profiles"]["default"]["pin"], "a".repeat(64));

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let dir_mode = std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(dir_mode, 0o700);
    }
}

#[test]
fn config_overwrite_keeps_mode_and_leaves_no_temp_files() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = Config::default();
    cfg.set_profile("default", profile("https://one.example:9443"));
    cfg.save(dir.path()).unwrap();
    cfg.set_profile("default", profile("https://two.example:9443"));
    cfg.save(dir.path()).unwrap();

    let names: Vec<String> = std::fs::read_dir(dir.path())
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().to_string())
        .collect();
    assert_eq!(names, vec!["config.json".to_string()]);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(Config::path(dir.path()))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }
    assert_eq!(
        Config::load(dir.path())
            .unwrap()
            .profile("default")
            .unwrap()
            .base_url,
        "https://two.example:9443"
    );
}

#[test]
fn config_load_missing_and_invalid() {
    let dir = tempfile::tempdir().unwrap();
    assert_eq!(Config::load(dir.path()).unwrap(), Config::default());

    std::fs::write(Config::path(dir.path()), "{not json").unwrap();
    let err = Config::load(dir.path()).unwrap_err();
    assert_eq!(err.code, 1);
    assert!(err.message.contains("конфиг"), "{}", err.message);
}
