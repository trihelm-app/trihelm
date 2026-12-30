//! TLS configuration pinned to the agent certificate's SHA-256 fingerprint.

use std::sync::Arc;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::{DigitallySignedStruct, SignatureScheme};
use sha2::{Digest, Sha256};

/// Verify that `cert_der` hashes to `pin_hex` (lowercase hex SHA-256).
pub fn fingerprint_matches(cert_der: &[u8], pin_hex: &str) -> bool {
    let digest = hex::encode(Sha256::digest(cert_der));
    digest.eq_ignore_ascii_case(pin_hex)
}

/// SHA-256 hex of a DER certificate (helper for tests and pairing).
pub fn fingerprint_der(cert_der: &[u8]) -> String {
    hex::encode(Sha256::digest(cert_der))
}

#[derive(Debug)]
struct PinnedVerifier {
    expected: String,
    provider: Arc<CryptoProvider>,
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
        if fingerprint_matches(end_entity.as_ref(), &self.expected) {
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

/// Build a rustls client config that trusts exactly one certificate fingerprint.
pub fn pinned_tls_config(pin_hex: &str) -> Result<rustls::ClientConfig, String> {
    let pin = pin_hex.trim().to_ascii_lowercase();
    if pin.len() != 64 || !pin.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err("отпечаток сертификата должен быть 64 hex-символами".into());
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pin_validation_rejects_garbage() {
        assert!(pinned_tls_config("abc").is_err());
        assert!(pinned_tls_config(&"z".repeat(64)).is_err());
        assert!(pinned_tls_config(&"a".repeat(64)).is_ok());
    }

    #[test]
    fn fingerprint_matches_is_case_insensitive() {
        let fp = fingerprint_der(b"hello");
        assert!(fingerprint_matches(b"hello", &fp));
        assert!(fingerprint_matches(b"hello", &fp.to_uppercase()));
        assert!(!fingerprint_matches(b"other", &fp));
    }
}
