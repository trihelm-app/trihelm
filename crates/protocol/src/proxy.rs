//! Built-in TLS reverse proxy + ACME certificate management wire types.

use serde::{Deserialize, Serialize};

pub const PROXY_TLS_MODES: &[&str] = &["acme", "self_signed"];

/// Normalized DNS hostname (lowercase labels, no wildcard, no trailing dot).
pub fn valid_proxy_domain(domain: &str) -> bool {
    if domain.is_empty() || domain.len() > 253 || domain.ends_with('.') {
        return false;
    }
    let labels: Vec<&str> = domain.split('.').collect();
    if labels.len() < 2 {
        return false;
    }
    labels.iter().all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    })
}

/// Upstream is a plain HTTP origin `http://host[:port]` (no path, query, credentials or
/// fragment). HTTPS origins are intentionally not accepted yet.
pub fn valid_proxy_upstream(upstream: &str) -> bool {
    let Some(rest) = upstream.strip_prefix("http://") else {
        return false;
    };
    if rest.is_empty()
        || rest.len() > 255
        || rest.contains(['/', '?', '#', '@', ' ', '\t', '\r', '\n'])
    {
        return false;
    }
    let host_part;
    let port_part;
    if let Some(after) = rest.strip_prefix('[') {
        let Some((host, tail)) = after.split_once(']') else {
            return false;
        };
        if host.is_empty() || host.parse::<std::net::Ipv6Addr>().is_err() {
            return false;
        }
        host_part = host;
        port_part = match tail.strip_prefix(':') {
            Some(p) => Some(p),
            None if tail.is_empty() => None,
            None => return false,
        };
    } else if let Some((host, port)) = rest.rsplit_once(':') {
        host_part = host;
        port_part = Some(port);
    } else {
        host_part = rest;
        port_part = None;
    }
    let host_ok = !host_part.is_empty()
        && host_part.len() <= 253
        && host_part
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':'));
    if !host_ok {
        return false;
    }
    match port_part {
        None => true,
        Some(port) => port.parse::<u16>().is_ok_and(|p| p >= 1),
    }
}

pub fn normalize_proxy_domain(domain: &str) -> String {
    domain.trim().trim_end_matches('.').to_ascii_lowercase()
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProxyRoute {
    pub domain: String,
    pub upstream: String,
    pub tls_mode: String,
    #[serde(default)]
    pub certificate: bool,
    #[serde(default)]
    pub updated_at_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProxyRouteSetRequest {
    pub domain: String,
    pub upstream: String,
    #[serde(default)]
    pub tls_mode: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProxyRouteResponse {
    pub route: ProxyRoute,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProxyDeleteRequest {
    pub domain: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProxyDeleteResponse {
    pub deleted: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProxyIssueRequest {
    pub domain: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProxyIssueResponse {
    pub domain: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProxyStatusResponse {
    pub running: bool,
    /// Desired (persisted) enabled state; may differ from `running` after a bind error.
    pub enabled: bool,
    pub https_bind: String,
    pub http_bind: String,
    pub https_addr: Option<String>,
    pub http_addr: Option<String>,
    pub acme_email_configured: bool,
    pub acme_directory_url: String,
    #[serde(default)]
    pub last_error: Option<String>,
    #[serde(default)]
    pub routes: Vec<ProxyRoute>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_domains_upstreams() {
        assert!(valid_proxy_domain("app.example.com"));
        assert!(valid_proxy_domain("a-b.example"));
        assert!(!valid_proxy_domain("*.example.com"));
        assert!(!valid_proxy_domain("Example.com"));
        assert!(!valid_proxy_domain("localhost"));
        assert!(!valid_proxy_domain("-bad.example"));
        assert!(!valid_proxy_domain("bad-.example"));
        assert!(!valid_proxy_domain("bad..example"));
        assert!(valid_proxy_upstream("http://127.0.0.1:8080"));
        assert!(valid_proxy_upstream("http://[::1]:8080"));
        assert!(valid_proxy_upstream("http://app:3000"));
        assert!(valid_proxy_upstream("http://app"));
        assert!(!valid_proxy_upstream("https://127.0.0.1:8080"));
        assert!(!valid_proxy_upstream("http://127.0.0.1:8080/path"));
        assert!(!valid_proxy_upstream("http://user@host:80"));
        assert!(!valid_proxy_upstream("http://host:0"));
        assert!(!valid_proxy_upstream("http://host:99999"));
        assert_eq!(
            normalize_proxy_domain(" App.Example.COM. "),
            "app.example.com"
        );
    }
}
