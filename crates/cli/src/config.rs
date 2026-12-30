//! Profile configuration stored in `config.json` with 0600 permissions.

use std::collections::BTreeMap;
use std::fs::OpenOptions;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::CliError;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileConfig {
    pub base_url: String,
    pub pin: String,
    pub device_name: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Config {
    #[serde(default)]
    pub profiles: BTreeMap<String, ProfileConfig>,
}

impl Config {
    pub fn path(dir: &Path) -> PathBuf {
        dir.join("config.json")
    }

    pub fn load(dir: &Path) -> Result<Self, CliError> {
        let path = Self::path(dir);
        if !path.exists() {
            return Ok(Self::default());
        }
        let text = std::fs::read_to_string(&path).map_err(|e| {
            CliError::config(format!(
                "не удалось прочитать конфиг {}: {e}",
                path.display()
            ))
        })?;
        serde_json::from_str(&text).map_err(|e| {
            CliError::config(format!(
                "не удалось разобрать конфиг {}: {e}",
                path.display()
            ))
        })
    }

    pub fn save(&self, dir: &Path) -> Result<(), CliError> {
        ensure_config_dir(dir)?;
        let json = serde_json::to_string_pretty(self)
            .map_err(|e| CliError::config(format!("не удалось сериализовать конфиг: {e}")))?;
        let path = Self::path(dir);
        let mut nonce = [0u8; 8];
        getrandom::fill(&mut nonce)
            .map_err(|e| CliError::config(format!("не удалось создать временный файл: {e}")))?;
        let nonce_hex: String = nonce.iter().map(|b| format!("{b:02x}")).collect();
        let tmp = dir.join(format!("config.tmp-{}-{nonce_hex}", std::process::id()));
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let write_result = (|| -> std::io::Result<()> {
            let mut file = opts.open(&tmp)?;
            file.write_all(json.as_bytes())?;
            file.write_all(b"\n")?;
            file.sync_all()?;
            Ok(())
        })();
        if let Err(e) = write_result {
            let _ = std::fs::remove_file(&tmp);
            return Err(CliError::io("не удалось записать конфиг", e));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
        }
        if let Err(e) = std::fs::rename(&tmp, &path) {
            let _ = std::fs::remove_file(&tmp);
            return Err(CliError::io("не удалось сохранить конфиг", e));
        }
        Ok(())
    }

    pub fn profile(&self, name: &str) -> Option<&ProfileConfig> {
        self.profiles.get(name)
    }

    pub fn set_profile(&mut self, name: &str, profile: ProfileConfig) {
        self.profiles.insert(name.to_string(), profile);
    }
}

/// Create the config directory (0700 on Unix when created here).
pub fn ensure_config_dir(dir: &Path) -> Result<(), CliError> {
    let existed = dir.exists();
    std::fs::create_dir_all(dir)
        .map_err(|e| CliError::io("не удалось создать каталог конфигурации", e))?;
    #[cfg(unix)]
    if !existed {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
    }
    let _ = existed;
    Ok(())
}

/// Resolve the config directory from the process environment, migrating the legacy
/// `panelctl` directory on first use when no directory override is set.
pub fn resolve_config_dir() -> Result<PathBuf, CliError> {
    let dir = resolve_config_dir_from(|key| std::env::var(key).ok())?;
    let get = |key: &str| std::env::var(key).ok();
    let has_override = ["TRIHELMCTL_CONFIG_DIR", "PANELCTL_CONFIG_DIR"]
        .iter()
        .any(|k| get(k).is_some_and(|v| !v.trim().is_empty()));
    if !has_override
        && let Some(legacy) = legacy_config_dir_from(&get)
        && legacy != dir
        && !dir.exists()
        && legacy.exists()
    {
        if let Some(parent) = dir.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let _ = std::fs::rename(&legacy, &dir);
    }
    Ok(dir)
}

fn legacy_config_dir_from(get: &impl Fn(&str) -> Option<String>) -> Option<PathBuf> {
    let nonempty = |key: &str| {
        get(key)
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
    };
    #[cfg(windows)]
    if let Some(appdata) = nonempty("APPDATA") {
        return Some(PathBuf::from(appdata).join("panelctl"));
    }
    if let Some(xdg) = nonempty("XDG_CONFIG_HOME") {
        return Some(PathBuf::from(xdg).join("panelctl"));
    }
    nonempty("HOME")
        .or_else(|| nonempty("USERPROFILE"))
        .map(|home| PathBuf::from(home).join(".config").join("panelctl"))
}

/// Resolution rules: `$TRIHELMCTL_CONFIG_DIR` (legacy `$PANELCTL_CONFIG_DIR`), then platform
/// config dir, then `~/.config/trihelmctl`.
pub fn resolve_config_dir_from(get: impl Fn(&str) -> Option<String>) -> Result<PathBuf, CliError> {
    let nonempty = |key: &str| {
        get(key)
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
    };
    if let Some(path) =
        nonempty("TRIHELMCTL_CONFIG_DIR").or_else(|| nonempty("PANELCTL_CONFIG_DIR"))
    {
        return Ok(PathBuf::from(path));
    }
    #[cfg(windows)]
    if let Some(appdata) = nonempty("APPDATA") {
        return Ok(PathBuf::from(appdata).join("trihelmctl"));
    }
    if let Some(xdg) = nonempty("XDG_CONFIG_HOME") {
        return Ok(PathBuf::from(xdg).join("trihelmctl"));
    }
    let home = nonempty("HOME")
        .or_else(|| nonempty("USERPROFILE"))
        .ok_or_else(|| {
            CliError::config("не удалось определить каталог конфигурации: HOME не задан")
        })?;
    Ok(PathBuf::from(home).join(".config").join("trihelmctl"))
}
