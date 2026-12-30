//! Self-update wire types, version rules and signed-manifest verification.

use std::cmp::Ordering;

use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};

/// Build version. Release builds set `TRIHELM_BUILD_VERSION` from the git tag; local builds
/// fall back to the workspace package version.
pub const VERSION: &str = match option_env!("TRIHELM_BUILD_VERSION") {
    Some(version) => version,
    None => env!("CARGO_PKG_VERSION"),
};

/// Public half of the Ed25519 key that signs release checksums and update manifests.
pub const UPDATE_PUBLIC_KEY: &str =
    "14056e5de55f7cde36bb1742180b302813fbd5446c3a267e05616d000c771a28";

/// Signed client update manifest served by the agent at `/updates/latest.json`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UpdateManifest {
    pub version: String,
    /// Absolute URL or a path relative to the Trihelm server (e.g. `/updates/trihelm-0.2.0.exe`).
    pub url: String,
    pub sha256: String,
    pub size: u64,
    #[serde(default)]
    pub notes: String,
    /// Hex-encoded Ed25519 signature over [`canonical_manifest_bytes`].
    pub signature: String,
}

/// Deterministic bytes covered by the manifest signature.
pub fn canonical_manifest_bytes(manifest: &UpdateManifest) -> Vec<u8> {
    format!(
        "panel-update-v1\n{}\n{}\n{}\n{}\n{}",
        manifest.version, manifest.url, manifest.sha256, manifest.size, manifest.notes
    )
    .into_bytes()
}

pub fn parse_verifying_key(public_key_hex: &str) -> Result<VerifyingKey, String> {
    let bytes = hex::decode(public_key_hex.trim()).map_err(|e| format!("ключ: {e}"))?;
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| "ключ должен быть 32 байта".to_string())?;
    VerifyingKey::from_bytes(&arr).map_err(|e| format!("ключ: {e}"))
}

pub fn verify_ed25519_hex(
    message: &[u8],
    signature_hex: &str,
    public_key_hex: &str,
) -> Result<(), String> {
    let key = parse_verifying_key(public_key_hex)?;
    let sig_bytes = hex::decode(signature_hex.trim()).map_err(|e| format!("подпись: {e}"))?;
    let arr: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| "подпись должна быть 64 байта".to_string())?;
    let sig = Signature::from_bytes(&arr);
    key.verify(message, &sig)
        .map_err(|_| "подпись Ed25519 недействительна".to_string())
}

pub fn verify_manifest_signature(
    manifest: &UpdateManifest,
    public_key_hex: &str,
) -> Result<(), String> {
    verify_ed25519_hex(
        &canonical_manifest_bytes(manifest),
        &manifest.signature,
        public_key_hex,
    )
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum PreId {
    Num(u64),
    Alpha(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SemVer {
    major: u64,
    minor: u64,
    patch: u64,
    pre: Vec<PreId>,
}

fn parse_semver(input: &str) -> Option<SemVer> {
    let s = input.trim();
    let s = s.strip_prefix('v').unwrap_or(s);
    let (core_and_pre, build) = match s.split_once('+') {
        Some((a, b)) => (a, Some(b)),
        None => (s, None),
    };
    if let Some(build) = build
        && (build.is_empty()
            || build
                .split('.')
                .any(|p| p.is_empty() || !valid_ident_chars(p)))
    {
        return None;
    }
    let (core, pre_raw) = match core_and_pre.split_once('-') {
        Some((a, b)) => (a, Some(b)),
        None => (core_and_pre, None),
    };
    let mut nums = core.split('.');
    let major = parse_semver_num(nums.next()?)?;
    let minor = parse_semver_num(nums.next()?)?;
    let patch = parse_semver_num(nums.next()?)?;
    if nums.next().is_some() {
        return None;
    }
    let mut pre = Vec::new();
    if let Some(raw) = pre_raw {
        if raw.is_empty() {
            return None;
        }
        for ident in raw.split('.') {
            if ident.is_empty() || !valid_ident_chars(ident) {
                return None;
            }
            if ident.chars().all(|c| c.is_ascii_digit()) {
                if ident.len() > 1 && ident.starts_with('0') {
                    return None;
                }
                pre.push(PreId::Num(ident.parse().ok()?));
            } else {
                pre.push(PreId::Alpha(ident.to_string()));
            }
        }
    }
    Some(SemVer {
        major,
        minor,
        patch,
        pre,
    })
}

fn valid_ident_chars(s: &str) -> bool {
    s.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
}

fn parse_semver_num(s: &str) -> Option<u64> {
    if s.is_empty() || !s.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    if s.len() > 1 && s.starts_with('0') {
        return None;
    }
    s.parse().ok()
}

impl Ord for SemVer {
    fn cmp(&self, other: &Self) -> Ordering {
        self.major
            .cmp(&other.major)
            .then(self.minor.cmp(&other.minor))
            .then(self.patch.cmp(&other.patch))
            .then_with(|| match (self.pre.is_empty(), other.pre.is_empty()) {
                (true, true) => Ordering::Equal,
                (true, false) => Ordering::Greater,
                (false, true) => Ordering::Less,
                (false, false) => compare_pre(&self.pre, &other.pre),
            })
    }
}

impl PartialOrd for SemVer {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

fn compare_pre(a: &[PreId], b: &[PreId]) -> Ordering {
    for (x, y) in a.iter().zip(b.iter()) {
        let ord = match (x, y) {
            (PreId::Num(x), PreId::Num(y)) => x.cmp(y),
            (PreId::Num(_), PreId::Alpha(_)) => Ordering::Less,
            (PreId::Alpha(_), PreId::Num(_)) => Ordering::Greater,
            (PreId::Alpha(x), PreId::Alpha(y)) => x.cmp(y),
        };
        if ord != Ordering::Equal {
            return ord;
        }
    }
    a.len().cmp(&b.len())
}

/// Compare SemVer 2.0 versions; returns true only when `candidate` is strictly newer than `current`.
/// Invalid versions are never considered newer.
pub fn version_is_newer(candidate: &str, current: &str) -> bool {
    let (Some(a), Some(b)) = (parse_semver(candidate), parse_semver(current)) else {
        return false;
    };
    a > b
}

/// Valid release version (without leading `v`), safe for GitHub tag and asset paths.
pub fn valid_version(version: &str) -> bool {
    version.len() <= 64
        && version == version.trim()
        && !version.starts_with('v')
        && parse_semver(version).is_some()
        && version
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '+'))
}

/// Valid GitHub `owner/repo` identifier.
pub fn valid_github_repo(repo: &str) -> bool {
    if repo.is_empty() || repo.len() > 200 {
        return false;
    }
    let Some((owner, name)) = repo.split_once('/') else {
        return false;
    };
    if owner.is_empty() || name.is_empty() || name.contains('/') {
        return false;
    }
    [owner, name].iter().all(|part| {
        part.len() <= 100
            && !part.starts_with('.')
            && !part.ends_with('.')
            && part
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    })
}

/// Safe update asset filename (no path components).
pub fn valid_update_asset(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && !name.contains("..")
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

/// Status returned by `updates.status` and `updates.check`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UpdateStatusResponse {
    pub current_version: String,
    pub repo: String,
    pub feed_enabled: bool,
    #[serde(default)]
    pub latest_version: Option<String>,
    #[serde(default)]
    pub server_update_available: bool,
    #[serde(default)]
    pub client_package_ready: bool,
    #[serde(default)]
    pub notes: String,
    #[serde(default)]
    pub checked_at_ms: Option<u64>,
    #[serde(default)]
    pub last_error: Option<String>,
    #[serde(default)]
    pub busy: bool,
}

/// Response of `updates.apply`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UpdateApplyResponse {
    pub status: UpdateStatusResponse,
    pub restarting: bool,
    pub message: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_version_matches_compile_env() {
        assert!(!VERSION.is_empty());
        if let Some(v) = option_env!("TRIHELM_BUILD_VERSION") {
            assert_eq!(VERSION, v);
        }
    }

    #[test]
    fn semver_comparison_and_validation() {
        assert!(version_is_newer("0.2.0", "0.1.0"));
        assert!(!version_is_newer("0.1.0", "0.1.0"));
        assert!(!version_is_newer("0.2.0-rc.1", "0.2.0"));
        assert!(version_is_newer("0.2.0-rc.2", "0.2.0-rc.1"));
        assert!(!version_is_newer("garbage", "0.1.0"));
        assert!(valid_version("1.2.3"));
        assert!(valid_version("1.2.3-rc.1+build.7"));
        assert!(!valid_version("../1.2.3"));
        assert!(!valid_version("v1.2.3"));
        assert!(valid_github_repo("trihelm-app/trihelm"));
        assert!(!valid_github_repo("a/b/c"));
        assert!(!valid_github_repo("../repo"));
        assert!(valid_update_asset("trihelm-0.2.0.exe"));
        assert!(!valid_update_asset("../x"));
    }
}
