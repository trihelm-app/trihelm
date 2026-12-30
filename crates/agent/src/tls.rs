//! Self-signed LAN TLS certificate generation/loading and fingerprinting.

use std::net::IpAddr;
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

pub struct TlsIdentity {
    pub cert_pem: String,
    pub key_pem: String,
    /// SHA-256 of the DER certificate, hex. Clients pin this value.
    pub fingerprint: String,
    pub cert_path: PathBuf,
    pub key_path: PathBuf,
}

fn local_ip() -> Option<IpAddr> {
    let sock = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
    sock.connect("192.0.2.1:80").ok()?;
    sock.local_addr().ok().map(|a| a.ip())
}

fn hostname() -> String {
    std::fs::read_to_string("/etc/hostname")
        .map(|s| s.trim().to_string())
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "trihelm".into())
}

/// SHA-256 hex of DER bytes (used as certificate pin).
pub fn fingerprint_der(der: &[u8]) -> String {
    hex::encode(Sha256::digest(der))
}

/// Decode a single PEM certificate/key block to DER.
pub fn pem_to_der(pem: &str) -> Option<Vec<u8>> {
    let mut in_block = false;
    let mut b64 = String::new();
    for line in pem.lines() {
        let line = line.trim();
        if line.starts_with("-----BEGIN") {
            in_block = true;
            continue;
        }
        if line.starts_with("-----END") {
            break;
        }
        if in_block {
            b64.push_str(line);
        }
    }
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.decode(b64).ok()
}

/// Build a rustls client config that trusts exactly one certificate fingerprint
/// (used by the fleet connector when dialing a hub with a self-signed certificate).
pub fn pinned_client_config(pin_hex: &str) -> Result<rustls::ClientConfig, String> {
    use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
    use rustls::{DigitallySignedStruct, SignatureScheme};
    use std::sync::Arc;

    #[derive(Debug)]
    struct PinnedVerifier {
        expected: String,
        provider: Arc<rustls::crypto::CryptoProvider>,
    }
    impl ServerCertVerifier for PinnedVerifier {
        fn verify_server_cert(
            &self,
            end_entity: &rustls::pki_types::CertificateDer<'_>,
            _intermediates: &[rustls::pki_types::CertificateDer<'_>],
            _server_name: &rustls::pki_types::ServerName<'_>,
            _ocsp_response: &[u8],
            _now: rustls::pki_types::UnixTime,
        ) -> Result<ServerCertVerified, rustls::Error> {
            if fingerprint_der(end_entity.as_ref()).eq_ignore_ascii_case(&self.expected) {
                Ok(ServerCertVerified::assertion())
            } else {
                Err(rustls::Error::General(
                    "TLS certificate fingerprint mismatch".into(),
                ))
            }
        }
        fn verify_tls12_signature(
            &self,
            message: &[u8],
            cert: &rustls::pki_types::CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            rustls::crypto::verify_tls12_signature(
                message,
                cert,
                dss,
                &self.provider.signature_verification_algorithms,
            )
        }
        fn verify_tls13_signature(
            &self,
            message: &[u8],
            cert: &rustls::pki_types::CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            rustls::crypto::verify_tls13_signature(
                message,
                cert,
                dss,
                &self.provider.signature_verification_algorithms,
            )
        }
        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            self.provider
                .signature_verification_algorithms
                .supported_schemes()
        }
    }

    let pin = pin_hex.trim().to_ascii_lowercase();
    if pin.len() != 64 || !pin.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err("отпечаток сертификата хаба должен быть 64 hex-символами".into());
    }
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(PinnedVerifier {
            expected: pin,
            provider,
        }))
        .with_no_client_auth();
    Ok(config)
}

/// Load existing certificate/key or generate a new self-signed certificate.
pub fn ensure_identity(
    cert_path: &Path,
    key_path: &Path,
    extra_ips: &[String],
    extra_dns: &[String],
) -> anyhow::Result<TlsIdentity> {
    if cert_path.exists() && key_path.exists() {
        let cert_pem = std::fs::read_to_string(cert_path)?;
        let key_pem = std::fs::read_to_string(key_path)?;
        let der = pem_to_der(&cert_pem).ok_or_else(|| {
            anyhow::anyhow!("не удалось декодировать сертификат {}", cert_path.display())
        })?;
        return Ok(TlsIdentity {
            fingerprint: fingerprint_der(&der),
            cert_pem,
            key_pem,
            cert_path: cert_path.to_path_buf(),
            key_path: key_path.to_path_buf(),
        });
    }
    if let Some(parent) = cert_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let mut sans: Vec<String> = vec!["localhost".into(), hostname()];
    let mut add_ip = |ip: IpAddr| {
        let s = ip.to_string();
        if !sans.contains(&s) {
            sans.push(s);
        }
    };
    add_ip(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST));
    if let Some(ip) = local_ip() {
        add_ip(ip);
    }
    for s in extra_ips {
        if let Ok(ip) = s.parse::<IpAddr>() {
            add_ip(ip);
        }
    }
    for s in extra_dns {
        if !sans.contains(s) {
            sans.push(s.clone());
        }
    }
    let certified = rcgen::generate_simple_self_signed(sans)?;
    let cert_pem = certified.cert.pem();
    let key_pem = certified.signing_key.serialize_pem();
    let der = certified.cert.der().to_vec();
    std::fs::write(cert_path, &cert_pem)?;
    crate::crypto::write_private_file(key_path, key_pem.as_bytes())?;
    Ok(TlsIdentity {
        fingerprint: fingerprint_der(&der),
        cert_pem,
        key_pem,
        cert_path: cert_path.to_path_buf(),
        key_path: key_path.to_path_buf(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_reuses_and_fingerprints_cert() {
        let dir = tempfile::tempdir().unwrap();
        let cert = dir.path().join("tls/cert.pem");
        let key = dir.path().join("tls/key.pem");
        let a = ensure_identity(&cert, &key, &["192.0.2.10".into()], &[]).unwrap();
        assert_eq!(a.fingerprint.len(), 64);
        assert!(a.cert_pem.contains("BEGIN CERTIFICATE"));
        assert!(a.key_pem.contains("PRIVATE KEY"));
        let b = ensure_identity(&cert, &key, &[], &[]).unwrap();
        assert_eq!(
            a.fingerprint, b.fingerprint,
            "existing identity must be reused"
        );
        let der = pem_to_der(&a.cert_pem).unwrap();
        assert_eq!(fingerprint_der(&der), a.fingerprint);
    }
}
