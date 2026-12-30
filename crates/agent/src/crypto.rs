//! Cryptographic primitives: master key, HMAC token hashing, AEAD sealing, TOTP and base32.

use argon2::{Algorithm, Argon2, Params, Version};
use base64::Engine as _;
use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hmac::{Hmac, Mac};
use sha1::Sha1;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

type HmacSha256 = Hmac<Sha256>;

pub const MASTER_KEY_LEN: usize = 32;

/// Base64url without padding (used for tokens and ticket ids).
pub fn b64_encode(data: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(data)
}

pub fn b64_decode(s: &str) -> Result<Vec<u8>, String> {
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(s)
        .map_err(|e| e.to_string())
}

/// Atomically write a secret file with mode 0600 from creation (temp file + rename).
pub fn write_private_file(path: &std::path::Path, data: &[u8]) -> std::io::Result<()> {
    use std::io::Write as _;
    let parent = path.parent().unwrap_or_else(|| std::path::Path::new("."));
    std::fs::create_dir_all(parent)?;
    let tmp = parent.join(format!(
        ".{}.tmp-{}",
        path.file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("secret"),
        random_token(6)
    ));
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(&tmp)?;
    file.write_all(data)?;
    file.sync_all()?;
    drop(file);
    std::fs::rename(&tmp, path)?;
    Ok(())
}

/// Random bytes from the OS CSPRNG.
pub fn random_bytes(len: usize) -> Vec<u8> {
    let mut buf = vec![0u8; len];
    getrandom::fill(&mut buf).expect("OS RNG must be available");
    buf
}

/// Random URL-safe token with `len` bytes of entropy.
pub fn random_token(len: usize) -> String {
    b64_encode(&random_bytes(len))
}

/// RFC 4648 base32 (no padding, uppercase).
pub fn base32_encode(data: &[u8]) -> String {
    const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut out = String::with_capacity(data.len().div_ceil(5) * 8);
    let mut buffer: u32 = 0;
    let mut bits = 0u32;
    for &b in data {
        buffer = (buffer << 8) | b as u32;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(ALPHABET[((buffer >> bits) & 0x1f) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(ALPHABET[((buffer << (5 - bits)) & 0x1f) as usize] as char);
    }
    out
}

/// Decode RFC 4648 base32 (case-insensitive, ignores spaces and dashes).
pub fn base32_decode(s: &str) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(s.len() * 5 / 8);
    let mut buffer: u32 = 0;
    let mut bits = 0u32;
    for ch in s.chars() {
        if ch == ' ' || ch == '-' || ch == '=' {
            continue;
        }
        let v = match ch.to_ascii_uppercase() {
            'A'..='Z' => ch.to_ascii_uppercase() as u32 - 'A' as u32,
            '2'..='7' => ch.to_ascii_uppercase() as u32 - '2' as u32 + 26,
            _ => return Err(format!("invalid base32 character: {ch}")),
        };
        buffer = (buffer << 5) | v;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(((buffer >> bits) & 0xff) as u8);
        }
    }
    Ok(out)
}

/// HMAC-SHA256 with domain separation.
pub fn hmac_sha256(key: &[u8], domain: &str, data: &[u8]) -> [u8; 32] {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts any key size");
    mac.update(domain.as_bytes());
    mac.update(&[0]);
    mac.update(data);
    mac.finalize().into_bytes().into()
}

pub fn hmac_hex(key: &[u8], domain: &str, data: &[u8]) -> String {
    hex::encode(hmac_sha256(key, domain, data))
}

pub fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

/// Constant-time string comparison.
pub fn ct_eq(a: &str, b: &str) -> bool {
    a.as_bytes().ct_eq(b.as_bytes()).into()
}

/// The agent master key. It peppers token hashes and encrypts TOTP secrets.
pub struct MasterKey {
    bytes: [u8; MASTER_KEY_LEN],
}

impl MasterKey {
    pub fn generate() -> Self {
        let raw = random_bytes(MASTER_KEY_LEN);
        let mut bytes = [0u8; MASTER_KEY_LEN];
        bytes.copy_from_slice(&raw);
        Self { bytes }
    }

    pub fn from_bytes(bytes: [u8; MASTER_KEY_LEN]) -> Self {
        Self { bytes }
    }

    pub fn from_slice(slice: &[u8]) -> Result<Self, String> {
        if slice.len() != MASTER_KEY_LEN {
            return Err(format!(
                "master key must be {MASTER_KEY_LEN} bytes, got {}",
                slice.len()
            ));
        }
        let mut bytes = [0u8; MASTER_KEY_LEN];
        bytes.copy_from_slice(slice);
        Ok(Self { bytes })
    }

    pub fn as_bytes(&self) -> &[u8; MASTER_KEY_LEN] {
        &self.bytes
    }

    /// Hash a bearer secret (access/refresh/ticket/code) for storage.
    pub fn hash_secret(&self, domain: &str, secret: &str) -> String {
        hmac_hex(&self.bytes, domain, secret.as_bytes())
    }

    /// Encrypt a secret at rest with XChaCha20-Poly1305. Output: nonce (24) || ciphertext.
    pub fn seal(&self, plaintext: &[u8]) -> Vec<u8> {
        let cipher = XChaCha20Poly1305::new_from_slice(&self.bytes).expect("32-byte key");
        let nonce_bytes = random_bytes(24);
        let nonce = XNonce::from_slice(&nonce_bytes);
        let ciphertext = cipher.encrypt(nonce, plaintext).expect("AEAD encryption");
        let mut out = nonce_bytes;
        out.extend_from_slice(&ciphertext);
        out
    }

    pub fn open(&self, sealed: &[u8]) -> Result<Vec<u8>, String> {
        if sealed.len() < 24 {
            return Err("sealed value too short".into());
        }
        let cipher = XChaCha20Poly1305::new_from_slice(&self.bytes).expect("32-byte key");
        let (nonce_bytes, ciphertext) = sealed.split_at(24);
        cipher
            .decrypt(XNonce::from_slice(nonce_bytes), ciphertext)
            .map_err(|_| "failed to decrypt sealed value".to_string())
    }
}

/// Argon2id password hashing with a self-describing PHC-like string.
pub fn hash_password(
    password: &str,
    m_cost_kib: u32,
    t_cost: u32,
    p_cost: u32,
) -> Result<String, String> {
    let salt = random_bytes(16);
    let hash = argon2_raw(password, &salt, m_cost_kib, t_cost, p_cost)?;
    Ok(format!(
        "argon2id$v=19$m={m_cost_kib},t={t_cost},p={p_cost}${}${}",
        b64_encode(&salt),
        b64_encode(&hash)
    ))
}

fn argon2_raw(
    password: &str,
    salt: &[u8],
    m_cost_kib: u32,
    t_cost: u32,
    p_cost: u32,
) -> Result<[u8; 32], String> {
    let params = Params::new(m_cost_kib, t_cost, p_cost, Some(32))
        .map_err(|e| format!("argon2 params: {e}"))?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut out = [0u8; 32];
    argon
        .hash_password_into(password.as_bytes(), salt, &mut out)
        .map_err(|e| format!("argon2 hash: {e}"))?;
    Ok(out)
}

/// Verify a password against a stored PHC-like string in constant time.
pub fn verify_password(password: &str, stored: &str) -> bool {
    let parts: Vec<&str> = stored.split('$').collect();
    if parts.len() != 5 || parts[0] != "argon2id" || parts[1] != "v=19" {
        return false;
    }
    let mut m = 0u32;
    let mut t = 0u32;
    let mut p = 0u32;
    for kv in parts[2].split(',') {
        match kv.split_once('=') {
            Some(("m", v)) => m = v.parse().unwrap_or(0),
            Some(("t", v)) => t = v.parse().unwrap_or(0),
            Some(("p", v)) => p = v.parse().unwrap_or(0),
            _ => return false,
        }
    }
    let Ok(salt) = b64_decode(parts[3]) else {
        return false;
    };
    let Ok(expected) = b64_decode(parts[4]) else {
        return false;
    };
    let Ok(actual) = argon2_raw(password, &salt, m, t, p) else {
        return false;
    };
    actual.as_slice().ct_eq(expected.as_slice()).into()
}

/// TOTP parameters: SHA-1, 6 digits, 30 s period (RFC 6238 defaults).
pub const TOTP_PERIOD_S: u64 = 30;
pub const TOTP_DIGITS: u32 = 6;

/// Compute the TOTP code for a given time step.
pub fn totp_code(secret: &[u8], step: u64) -> String {
    let mut mac = Hmac::<Sha1>::new_from_slice(secret).expect("HMAC accepts any key");
    mac.update(&step.to_be_bytes());
    let digest = mac.finalize().into_bytes();
    let offset = (digest[digest.len() - 1] & 0x0f) as usize;
    let binary = ((digest[offset] as u32 & 0x7f) << 24)
        | ((digest[offset + 1] as u32) << 16)
        | ((digest[offset + 2] as u32) << 8)
        | (digest[offset + 3] as u32);
    let code = binary % 10u32.pow(TOTP_DIGITS);
    format!("{code:0width$}", width = TOTP_DIGITS as usize)
}

/// Verify a TOTP code with ±1 step skew. Returns the matched step.
pub fn verify_totp(secret: &[u8], code: &str, now_s: u64) -> Option<u64> {
    let code = code.trim().replace(' ', "");
    if code.len() != TOTP_DIGITS as usize || !code.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let current = now_s / TOTP_PERIOD_S;
    for step in current.saturating_sub(1)..=current + 1 {
        let expected = totp_code(secret, step);
        if ct_eq(&expected, &code) {
            return Some(step);
        }
    }
    None
}

/// Build the `otpauth://` provisioning URI.
pub fn otpauth_uri(secret: &[u8], account: &str, issuer: &str) -> String {
    format!(
        "otpauth://totp/{issuer}:{account}?secret={}&issuer={issuer}&algorithm=SHA1&digits={TOTP_DIGITS}&period={TOTP_PERIOD_S}",
        base32_encode(secret)
    )
}

/// Normalize a recovery code (uppercase, strip separators).
pub fn normalize_code(code: &str) -> String {
    code.chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_uppercase())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base32_matches_rfc4648_vectors() {
        assert_eq!(base32_encode(b"foobar"), "MZXW6YTBOI");
        assert_eq!(base32_decode("MZXW6YTBOI").unwrap(), b"foobar");
        assert_eq!(base32_decode("mzxw 6ytb oi").unwrap(), b"foobar");
    }

    #[test]
    fn totp_matches_rfc6238_sha1_vector() {
        // RFC 6238 Appendix B uses the ASCII secret "12345678901234567890" and 8 digits.
        // For 6 digits the expected values are the last 6 digits of the 8-digit vectors.
        let secret = b"12345678901234567890";
        assert_eq!(totp_code(secret, 59 / 30), "287082");
        assert_eq!(totp_code(secret, 1111111109 / 30), "081804");
        assert_eq!(totp_code(secret, 1234567890 / 30), "005924");
    }

    #[test]
    fn verify_totp_allows_skew_and_rejects_garbage() {
        let secret = b"12345678901234567890";
        let now = 1_111_111_109u64;
        let step = now / 30;
        assert_eq!(
            verify_totp(secret, &totp_code(secret, step), now),
            Some(step)
        );
        assert_eq!(
            verify_totp(secret, &totp_code(secret, step - 1), now),
            Some(step - 1)
        );
        assert_eq!(
            verify_totp(secret, &totp_code(secret, step + 1), now),
            Some(step + 1)
        );
        assert_eq!(verify_totp(secret, &totp_code(secret, step + 2), now), None);
        assert_eq!(verify_totp(secret, "abcdef", now), None);
        assert_eq!(verify_totp(secret, "12345", now), None);
    }

    #[test]
    fn password_hash_roundtrip_and_rejects_wrong() {
        let stored = hash_password("trihelm-e2e-passphrase staple", 4096, 1, 1).unwrap();
        assert!(stored.starts_with("argon2id$v=19$m=4096,t=1,p=1$"));
        assert!(verify_password("trihelm-e2e-passphrase staple", &stored));
        assert!(!verify_password("wrong", &stored));
        assert!(!verify_password("x", "garbage"));
    }

    #[test]
    fn master_key_seal_open_roundtrip_and_tamper_fails() {
        let key = MasterKey::generate();
        let sealed = key.seal(b"totp-secret");
        assert_eq!(key.open(&sealed).unwrap(), b"totp-secret");
        let mut tampered = sealed.clone();
        tampered[30] ^= 0xff;
        assert!(key.open(&tampered).is_err());
        let other = MasterKey::generate();
        assert!(other.open(&sealed).is_err());
    }

    #[test]
    fn master_key_from_slice_checks_length() {
        assert!(MasterKey::from_slice(&[0u8; 31]).is_err());
        assert!(MasterKey::from_slice(&[0u8; 32]).is_ok());
    }

    #[test]
    fn recovery_code_normalization() {
        assert_eq!(normalize_code("abcd-efgh ijkl"), "ABCDEFGHIJKL");
    }
}
