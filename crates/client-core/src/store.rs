//! Token persistence: Windows Credential Manager on Windows, files/memory elsewhere.

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use serde::{Deserialize, Serialize};

use crate::error::ClientError;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StoredTokens {
    pub base_url: String,
    pub pin: String,
    pub profile: String,
    pub refresh_token: String,
    pub device_id: String,
    pub device_name: String,
    pub username: String,
}

pub trait TokenStore: Send + Sync {
    fn save(&self, tokens: &StoredTokens) -> Result<(), ClientError>;
    fn load(&self, profile: &str) -> Result<Option<StoredTokens>, ClientError>;
    fn clear(&self, profile: &str) -> Result<(), ClientError>;
}

/// In-memory store for tests.
#[derive(Default)]
pub struct MemoryStore {
    inner: Mutex<HashMap<String, StoredTokens>>,
}

impl TokenStore for MemoryStore {
    fn save(&self, tokens: &StoredTokens) -> Result<(), ClientError> {
        self.inner
            .lock()
            .unwrap()
            .insert(tokens.profile.clone(), tokens.clone());
        Ok(())
    }

    fn load(&self, profile: &str) -> Result<Option<StoredTokens>, ClientError> {
        Ok(self
            .inner
            .lock()
            .unwrap()
            .get(profile)
            .filter(|t| t.profile == profile)
            .cloned())
    }

    fn clear(&self, profile: &str) -> Result<(), ClientError> {
        self.inner.lock().unwrap().remove(profile);
        Ok(())
    }
}

/// File-backed store with 0600 permissions (used on Linux and as a fallback).
pub struct FileStore {
    path: PathBuf,
}

impl FileStore {
    pub fn new(path: PathBuf) -> Self {
        Self { path }
    }
}

const TOKEN_FILE_VERSION: u32 = 1;

#[derive(Debug, Serialize, Deserialize)]
struct TokenFileV2 {
    version: u32,
    profiles: BTreeMap<String, StoredTokens>,
}

/// Read all saved profiles from a tokens file. Legacy single-profile files (one `StoredTokens`
/// JSON object) are accepted and returned as a one-entry map.
fn read_token_file(path: &Path) -> Result<BTreeMap<String, StoredTokens>, ClientError> {
    if !path.exists() {
        return Ok(BTreeMap::new());
    }
    let text = std::fs::read_to_string(path).map_err(|e| ClientError::Store(e.to_string()))?;
    if text.trim().is_empty() {
        return Ok(BTreeMap::new());
    }
    let value: serde_json::Value =
        serde_json::from_str(&text).map_err(|e| ClientError::Store(e.to_string()))?;
    if value.get("profiles").is_some() || value.get("version").is_some() {
        let file: TokenFileV2 =
            serde_json::from_value(value).map_err(|e| ClientError::Store(e.to_string()))?;
        if file.version != TOKEN_FILE_VERSION {
            return Err(ClientError::Store(format!(
                "неподдерживаемая версия файла токенов: {}",
                file.version
            )));
        }
        let mut map = BTreeMap::new();
        for (key, tokens) in file.profiles {
            if tokens.profile != key {
                return Err(ClientError::Store(
                    "профиль в сохранённом токене не совпадает".into(),
                ));
            }
            map.insert(key, tokens);
        }
        Ok(map)
    } else {
        let tokens: StoredTokens =
            serde_json::from_value(value).map_err(|e| ClientError::Store(e.to_string()))?;
        Ok(BTreeMap::from([(tokens.profile.clone(), tokens)]))
    }
}

fn write_token_file(
    path: &Path,
    profiles: &BTreeMap<String, StoredTokens>,
) -> Result<(), ClientError> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| ClientError::Store(e.to_string()))?;
    }
    let json = serde_json::to_string_pretty(&TokenFileV2 {
        version: TOKEN_FILE_VERSION,
        profiles: profiles.clone(),
    })
    .map_err(|e| ClientError::Store(e.to_string()))?;
    // Write an exclusively created private temp file (0600 from creation) and atomically rename it.
    let mut nonce = [0u8; 8];
    getrandom::fill(&mut nonce).map_err(|e| ClientError::Store(e.to_string()))?;
    let tmp = path.with_extension(format!("tmp-{}-{}", std::process::id(), hex::encode(nonce)));
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let write_result = (|| -> std::io::Result<()> {
        use std::io::Write as _;
        let mut f = opts.open(&tmp)?;
        f.write_all(json.as_bytes())?;
        f.sync_all()?;
        Ok(())
    })();
    if let Err(e) = write_result {
        let _ = std::fs::remove_file(&tmp);
        return Err(ClientError::Store(e.to_string()));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
    }
    if let Err(e) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(ClientError::Store(e.to_string()));
    }
    Ok(())
}

impl TokenStore for FileStore {
    fn save(&self, tokens: &StoredTokens) -> Result<(), ClientError> {
        let mut profiles = read_token_file(&self.path)?;
        profiles.insert(tokens.profile.clone(), tokens.clone());
        write_token_file(&self.path, &profiles)
    }

    fn load(&self, profile: &str) -> Result<Option<StoredTokens>, ClientError> {
        let profiles = read_token_file(&self.path)?;
        Ok(profiles
            .get(profile)
            .filter(|tokens| tokens.profile == profile)
            .cloned())
    }

    fn clear(&self, profile: &str) -> Result<(), ClientError> {
        let mut profiles = read_token_file(&self.path)?;
        if profiles.remove(profile).is_none() {
            return Ok(());
        }
        if profiles.is_empty() {
            match std::fs::remove_file(&self.path) {
                Ok(()) => Ok(()),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(e) => Err(ClientError::Store(e.to_string())),
            }
        } else {
            write_token_file(&self.path, &profiles)
        }
    }
}

/// Windows Credential Manager store (uses the `keyring` crate).
#[cfg(windows)]
pub struct KeyringStore {
    service: String,
    legacy_service: String,
}

#[cfg(windows)]
impl KeyringStore {
    pub fn new() -> Self {
        Self {
            service: "Trihelm".into(),
            legacy_service: "Panel".into(),
        }
    }

    fn load_from(service: &str, profile: &str) -> Result<Option<StoredTokens>, ClientError> {
        let entry =
            keyring::Entry::new(service, profile).map_err(|e| ClientError::Store(e.to_string()))?;
        match entry.get_password() {
            Ok(json) => {
                let tokens: StoredTokens =
                    serde_json::from_str(&json).map_err(|e| ClientError::Store(e.to_string()))?;
                if tokens.profile != profile {
                    return Err(ClientError::Store(
                        "профиль в сохранённом токене не совпадает".into(),
                    ));
                }
                Ok(Some(tokens))
            }
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(e) => Err(ClientError::Store(e.to_string())),
        }
    }
}

#[cfg(windows)]
impl TokenStore for KeyringStore {
    fn save(&self, tokens: &StoredTokens) -> Result<(), ClientError> {
        let json = serde_json::to_string(tokens).map_err(|e| ClientError::Store(e.to_string()))?;
        let entry = keyring::Entry::new(&self.service, &tokens.profile)
            .map_err(|e| ClientError::Store(e.to_string()))?;
        entry
            .set_password(&json)
            .map_err(|e| ClientError::Store(e.to_string()))
    }

    fn load(&self, profile: &str) -> Result<Option<StoredTokens>, ClientError> {
        if let Some(tokens) = Self::load_from(&self.service, profile)? {
            return Ok(Some(tokens));
        }
        // Migrate credentials saved by the pre-rename Panel client.
        let Some(tokens) = Self::load_from(&self.legacy_service, profile)? else {
            return Ok(None);
        };
        self.save(&tokens)?;
        if let Ok(entry) = keyring::Entry::new(&self.legacy_service, profile) {
            let _ = entry.delete_credential();
        }
        Ok(Some(tokens))
    }

    fn clear(&self, profile: &str) -> Result<(), ClientError> {
        for service in [&self.service, &self.legacy_service] {
            let entry = keyring::Entry::new(service, profile)
                .map_err(|e| ClientError::Store(e.to_string()))?;
            match entry.delete_credential() {
                Ok(()) | Err(keyring::Error::NoEntry) => {}
                Err(e) => return Err(ClientError::Store(e.to_string())),
            }
        }
        Ok(())
    }
}

/// Default store for the current platform.
pub fn default_store(app_data_dir: &std::path::Path) -> std::sync::Arc<dyn TokenStore> {
    #[cfg(windows)]
    {
        let _ = app_data_dir;
        std::sync::Arc::new(KeyringStore::new())
    }
    #[cfg(not(windows))]
    {
        std::sync::Arc::new(FileStore::new(app_data_dir.join("tokens.json")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> StoredTokens {
        StoredTokens {
            base_url: "https://127.0.0.1:9443".into(),
            pin: "a".repeat(64),
            profile: "default".into(),
            refresh_token: "r".into(),
            device_id: "d".into(),
            device_name: "PC".into(),
            username: "admin".into(),
        }
    }

    #[test]
    fn memory_store_roundtrip_and_profile_filter() {
        let s = MemoryStore::default();
        assert!(s.load("default").unwrap().is_none());
        s.save(&sample()).unwrap();
        assert_eq!(s.load("default").unwrap().unwrap(), sample());
        assert!(s.load("other").unwrap().is_none());
        // Another profile is isolated by key.
        let mut other = sample();
        other.profile = "other".into();
        other.refresh_token = "r2".into();
        s.save(&other).unwrap();
        assert_eq!(s.load("other").unwrap().unwrap().refresh_token, "r2");
        assert_eq!(s.load("default").unwrap().unwrap().refresh_token, "r");
        s.clear("default").unwrap();
        assert!(s.load("default").unwrap().is_none());
        assert!(s.load("other").unwrap().is_some());
    }

    #[test]
    fn file_store_keeps_profiles_isolated_and_clears_one_by_one() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("tokens.json");
        let s = FileStore::new(path.clone());
        s.save(&sample()).unwrap();
        let mut other = sample();
        other.profile = "srv_other".into();
        other.base_url = "https://192.0.2.50:9443".into();
        other.refresh_token = "r2".into();
        s.save(&other).unwrap();
        s.clear("missing").unwrap();
        assert_eq!(s.load("default").unwrap().unwrap(), sample());
        assert_eq!(s.load("srv_other").unwrap().unwrap(), other);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        s.clear("default").unwrap();
        assert!(path.exists());
        assert!(s.load("default").unwrap().is_none());
        assert_eq!(s.load("srv_other").unwrap().unwrap(), other);
        s.clear("srv_other").unwrap();
        assert!(!path.exists());
    }

    #[test]
    fn file_store_reads_legacy_single_profile_and_migrates_on_save() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("tokens.json");
        let legacy = serde_json::to_string_pretty(&sample()).unwrap();
        std::fs::write(&path, legacy).unwrap();
        let s = FileStore::new(path.clone());
        assert_eq!(s.load("default").unwrap().unwrap(), sample());
        assert!(s.load("other").unwrap().is_none());
        let mut other = sample();
        other.profile = "other".into();
        other.refresh_token = "r2".into();
        s.save(&other).unwrap();
        let value: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(value["version"], 1);
        assert_eq!(s.load("default").unwrap().unwrap().refresh_token, "r");
        assert_eq!(s.load("other").unwrap().unwrap().refresh_token, "r2");
        s.clear("default").unwrap();
        assert!(s.load("default").unwrap().is_none());
        assert!(s.load("other").unwrap().is_some());
    }

    #[test]
    fn file_store_does_not_clobber_unknown_or_corrupt_files() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("tokens.json");
        std::fs::write(&path, "not json").unwrap();
        let s = FileStore::new(path.clone());
        assert!(s.load("default").is_err());
        assert!(s.clear("default").is_err());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "not json");
        std::fs::write(&path, r#"{"version":99,"profiles":{}}"#).unwrap();
        assert!(s.load("default").is_err());
        assert!(s.save(&sample()).is_err());
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            r#"{"version":99,"profiles":{}}"#
        );
    }

    #[test]
    fn file_store_roundtrip_clear_and_permissions() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nested/tokens.json");
        let s = FileStore::new(path.clone());
        assert!(s.load("default").unwrap().is_none());
        s.save(&sample()).unwrap();
        assert_eq!(s.load("default").unwrap().unwrap(), sample());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        s.clear("default").unwrap();
        assert!(!path.exists());
    }
}
