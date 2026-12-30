//! Built-in TLS reverse proxy with dynamic SNI certificates and ACME HTTP-01 issuance.
//! Routes map `domain -> http://upstream`; TLS certs live under `<data_dir>/proxy/certs`.

use std::collections::HashMap;
use std::fmt;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::extract::State;
use axum::http::{HeaderMap, Method, Request, Response, StatusCode, header};
use parking_lot::RwLock;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use serde::{Deserialize, Serialize};
use trihelm_protocol::{
    PROXY_TLS_MODES, ProxyDeleteRequest, ProxyDeleteResponse, ProxyIssueRequest,
    ProxyIssueResponse, ProxyRoute, ProxyRouteResponse, ProxyRouteSetRequest, ProxyStatusResponse,
    normalize_proxy_domain, now_ms, valid_proxy_domain, valid_proxy_upstream,
};

use crate::acme::AcmeClient;
use crate::config::{AppConfig, ProxySettings};

const MAX_BODY_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug)]
pub enum ProxyError {
    Invalid(String),
    NotFound(String),
    State(String),
    Internal(String),
}

impl fmt::Display for ProxyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ProxyError::Invalid(m)
            | ProxyError::NotFound(m)
            | ProxyError::State(m)
            | ProxyError::Internal(m) => f.write_str(m),
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
struct StoredRoute {
    domain: String,
    upstream: String,
    tls_mode: String,
    updated_at_ms: u64,
}

#[derive(Clone, Default, Serialize, Deserialize)]
struct PersistedProxy {
    #[serde(default)]
    enabled: bool,
    #[serde(default)]
    routes: Vec<StoredRoute>,
}

#[derive(Debug)]
struct CertResolver {
    certs: Arc<RwLock<HashMap<String, Arc<CertifiedKey>>>>,
    default: Arc<CertifiedKey>,
}

impl ResolvesServerCert for CertResolver {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let found = client_hello
            .server_name()
            .and_then(|name| self.certs.read().get(&name.to_ascii_lowercase()).cloned());
        if let Some(key) = found {
            return Some(key);
        }
        Some(self.default.clone())
    }
}

#[derive(Clone)]
struct HandlerState {
    routes: Arc<RwLock<HashMap<String, String>>>,
    challenges: Arc<RwLock<HashMap<String, String>>>,
    client: reqwest::Client,
}

struct Runtime {
    http_addr: SocketAddr,
    https_addr: SocketAddr,
    http_task: tokio::task::JoinHandle<()>,
    https_task: tokio::task::JoinHandle<()>,
    https_handle: axum_server::Handle<SocketAddr>,
}

struct Inner {
    persisted: PersistedProxy,
    runtime: Option<Runtime>,
    last_error: Option<String>,
}

pub struct ProxyManager {
    settings: ProxySettings,
    data_dir: PathBuf,
    state_path: PathBuf,
    certs_dir: PathBuf,
    challenges: Arc<RwLock<HashMap<String, String>>>,
    route_map: Arc<RwLock<HashMap<String, String>>>,
    cert_map: Arc<RwLock<HashMap<String, Arc<CertifiedKey>>>>,
    inner: tokio::sync::Mutex<Inner>,
}

pub fn proxy_dir(data_dir: &std::path::Path) -> std::path::PathBuf {
    data_dir.join("proxy")
}

fn save_state(path: &std::path::Path, state: &PersistedProxy) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("каталог proxy: {e}"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
        }
    }
    let json = serde_json::to_vec_pretty(state).map_err(|e| format!("proxy state: {e}"))?;
    let tmp = path.with_extension(format!("tmp-{}", std::process::id()));
    crate::crypto::write_private_file(&tmp, &json)
        .map_err(|e| format!("запись proxy state: {e}"))?;
    std::fs::rename(&tmp, path).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        format!("сохранение proxy state: {e}")
    })
}

fn cert_paths(
    certs_dir: &std::path::Path,
    domain: &str,
) -> (std::path::PathBuf, std::path::PathBuf) {
    (
        certs_dir.join(format!("{domain}.cert.pem")),
        certs_dir.join(format!("{domain}.key.pem")),
    )
}

fn has_certificate(certs_dir: &std::path::Path, domain: &str) -> bool {
    let (cert, key) = cert_paths(certs_dir, domain);
    cert.is_file() && key.is_file()
}

fn certified_key_from_pem(cert_pem: &str, key_pem: &str) -> Result<CertifiedKey, String> {
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(cert_pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("сертификат PEM: {e}"))?;
    if certs.is_empty() {
        return Err("в сертификате нет CERTIFICATE блоков".into());
    }
    let key =
        PrivateKeyDer::from_pem_slice(key_pem.as_bytes()).map_err(|e| format!("ключ PEM: {e}"))?;
    let provider = rustls::crypto::ring::default_provider();
    CertifiedKey::from_der(certs, key, &provider).map_err(|e| format!("сертификат/ключ: {e}"))
}

fn self_signed_cert(domain: &str) -> Result<(String, String), String> {
    let certified = rcgen::generate_simple_self_signed(vec![domain.to_string()])
        .map_err(|e| format!("генерация самоподписанного сертификата: {e}"))?;
    Ok((certified.cert.pem(), certified.signing_key.serialize_pem()))
}

fn load_certs(
    certs_dir: &std::path::Path,
    routes: &[StoredRoute],
) -> HashMap<String, Arc<CertifiedKey>> {
    let mut map = HashMap::new();
    for route in routes {
        let (cert_path, key_path) = cert_paths(certs_dir, &route.domain);
        let (Ok(cert), Ok(key)) = (
            std::fs::read_to_string(&cert_path),
            std::fs::read_to_string(&key_path),
        ) else {
            continue;
        };
        match certified_key_from_pem(&cert, &key) {
            Ok(ck) => {
                map.insert(route.domain.clone(), Arc::new(ck));
            }
            Err(e) => {
                tracing::warn!(domain = %route.domain, error = %e, "proxy: сертификат не загружен")
            }
        }
    }
    map
}

fn build_default_cert() -> Result<Arc<CertifiedKey>, String> {
    let (cert, key) = self_signed_cert("trihelm-proxy")?;
    Ok(Arc::new(certified_key_from_pem(&cert, &key)?))
}

fn text_response(status: StatusCode, text: impl Into<String>) -> Response<Body> {
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .body(Body::from(text.into()))
        .unwrap_or_else(|_| Response::new(Body::empty()))
}

fn valid_challenge_token(token: &str) -> bool {
    !token.is_empty()
        && token.len() <= 256
        && token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

async fn http_handler(State(st): State<HandlerState>, req: Request<Body>) -> Response<Body> {
    if req.method() == Method::GET
        && let Some(token) = req
            .uri()
            .path()
            .strip_prefix("/.well-known/acme-challenge/")
    {
        if valid_challenge_token(token)
            && let Some(value) = st.challenges.read().get(token)
        {
            return text_response(StatusCode::OK, value.clone());
        }
        return text_response(StatusCode::NOT_FOUND, "challenge not found");
    }
    text_response(StatusCode::NOT_FOUND, "ACME HTTP-01 listener")
}

fn hop_by_hop(name: &str) -> bool {
    matches!(
        name,
        "connection"
            | "keep-alive"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "te"
            | "trailers"
            | "transfer-encoding"
            | "upgrade"
            | "content-length"
    )
}

async fn https_handler(State(st): State<HandlerState>, req: Request<Body>) -> Response<Body> {
    let host_head = req
        .headers()
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string)
        .or_else(|| req.uri().authority().map(|a| a.to_string()))
        .unwrap_or_default();
    let host = host_head
        .split(':')
        .next()
        .unwrap_or("")
        .trim_end_matches('.')
        .to_ascii_lowercase();
    let Some(upstream) = st.routes.read().get(&host).cloned() else {
        return text_response(StatusCode::NOT_FOUND, "unknown host");
    };
    let path_q = req
        .uri()
        .path_and_query()
        .map(|p| p.as_str())
        .unwrap_or("/");
    let url = format!("{}{}", upstream.trim_end_matches('/'), path_q);
    let method = reqwest::Method::from_bytes(req.method().as_str().as_bytes())
        .unwrap_or(reqwest::Method::GET);
    let mut headers = req.headers().clone();
    for name in [
        "host",
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailers",
        "transfer-encoding",
        "upgrade",
        "content-length",
        "x-forwarded-for",
        "x-forwarded-proto",
        "x-forwarded-host",
    ] {
        headers.remove(name);
    }
    let body = match axum::body::to_bytes(req.into_body(), MAX_BODY_BYTES).await {
        Ok(b) => b,
        Err(_) => return text_response(StatusCode::PAYLOAD_TOO_LARGE, "request body too large"),
    };
    let mut builder = st
        .client
        .request(method, &url)
        .headers(headers)
        .header("x-forwarded-proto", "https")
        .header("x-forwarded-host", host);
    if !body.is_empty() {
        builder = builder.body(body);
    }
    let resp = match builder.send().await {
        Ok(r) => r,
        Err(e) => return text_response(StatusCode::BAD_GATEWAY, format!("upstream error: {e}")),
    };
    let status = StatusCode::from_u16(resp.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
    let mut out_headers = HeaderMap::new();
    for (name, value) in resp.headers() {
        if hop_by_hop(name.as_str()) {
            continue;
        }
        out_headers.append(name.clone(), value.clone());
    }
    let bytes = match resp.bytes().await {
        Ok(b) => b,
        Err(e) => return text_response(StatusCode::BAD_GATEWAY, format!("upstream body: {e}")),
    };
    let mut response = Response::new(Body::from(bytes));
    *response.status_mut() = status;
    *response.headers_mut() = out_headers;
    response
}

fn upstream_client() -> Result<reqwest::Client, String> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(30))
        .connect_timeout(Duration::from_secs(5))
        .build()
        .map_err(|e| format!("HTTP-клиент reverse proxy: {e}"))
}

impl ProxyManager {
    pub fn new(config: &AppConfig) -> Arc<Self> {
        let data_dir = config.data_dir.clone();
        let state_path = proxy_dir(&data_dir).join("state.json");
        let persisted = std::fs::read_to_string(&state_path)
            .ok()
            .and_then(|t| serde_json::from_str::<PersistedProxy>(&t).ok())
            .unwrap_or(PersistedProxy {
                enabled: config.proxy.enabled,
                routes: Vec::new(),
            });
        let route_map = persisted
            .routes
            .iter()
            .map(|r| (r.domain.clone(), r.upstream.clone()))
            .collect();
        Arc::new(Self {
            settings: config.proxy.clone(),
            certs_dir: proxy_dir(&data_dir).join("certs"),
            data_dir,
            state_path,
            challenges: Arc::new(RwLock::new(HashMap::new())),
            route_map: Arc::new(RwLock::new(route_map)),
            cert_map: Arc::new(RwLock::new(HashMap::new())),
            inner: tokio::sync::Mutex::new(Inner {
                persisted,
                runtime: None,
                last_error: None,
            }),
        })
    }

    pub async fn should_autostart(&self) -> bool {
        self.inner.lock().await.persisted.enabled
    }

    async fn build_status(&self, inner: &Inner) -> ProxyStatusResponse {
        let routes = inner
            .persisted
            .routes
            .iter()
            .map(|r| ProxyRoute {
                domain: r.domain.clone(),
                upstream: r.upstream.clone(),
                tls_mode: r.tls_mode.clone(),
                certificate: has_certificate(&self.certs_dir, &r.domain),
                updated_at_ms: r.updated_at_ms,
            })
            .collect();
        ProxyStatusResponse {
            running: inner.runtime.is_some(),
            enabled: inner.persisted.enabled,
            https_bind: self.settings.https_bind.clone(),
            http_bind: self.settings.http_bind.clone(),
            https_addr: inner.runtime.as_ref().map(|r| r.https_addr.to_string()),
            http_addr: inner.runtime.as_ref().map(|r| r.http_addr.to_string()),
            acme_email_configured: !self.settings.acme_email.trim().is_empty(),
            acme_directory_url: self.settings.acme_directory_url.clone(),
            last_error: inner.last_error.clone(),
            routes,
        }
    }

    pub async fn status(&self) -> ProxyStatusResponse {
        let inner = self.inner.lock().await;
        self.build_status(&inner).await
    }

    pub async fn enable(&self) -> Result<ProxyStatusResponse, ProxyError> {
        let mut inner = self.inner.lock().await;
        if inner.runtime.is_some() {
            return Ok(self.build_status(&inner).await);
        }
        let result = self.start_locked(&mut inner).await;
        match result {
            Ok(()) => {
                inner.persisted.enabled = true;
                inner.last_error = None;
                save_state(&self.state_path, &inner.persisted).map_err(ProxyError::Internal)?;
                Ok(self.build_status(&inner).await)
            }
            Err(e) => {
                inner.last_error = Some(e.clone());
                Err(ProxyError::State(e))
            }
        }
    }

    async fn start_locked(&self, inner: &mut Inner) -> Result<(), String> {
        let https_sa: SocketAddr = self
            .settings
            .https_bind
            .parse()
            .map_err(|e| format!("некорректный proxy.https_bind: {e}"))?;
        let http_sa: SocketAddr = self
            .settings
            .http_bind
            .parse()
            .map_err(|e| format!("некорректный proxy.http_bind: {e}"))?;
        let default = build_default_cert()?;
        let loaded = load_certs(&self.certs_dir, &inner.persisted.routes);
        {
            let mut certs = self.cert_map.write();
            certs.clear();
            certs.extend(loaded);
        }
        let resolver = Arc::new(CertResolver {
            certs: self.cert_map.clone(),
            default,
        });
        {
            let mut routes = self.route_map.write();
            routes.clear();
            for r in &inner.persisted.routes {
                routes.insert(r.domain.clone(), r.upstream.clone());
            }
        }
        let client = upstream_client()?;
        let state = HandlerState {
            routes: self.route_map.clone(),
            challenges: self.challenges.clone(),
            client,
        };
        let http_listener = tokio::net::TcpListener::bind(http_sa)
            .await
            .map_err(|e| format!("proxy.http_bind {http_sa}: {e}"))?;
        let http_addr = http_listener
            .local_addr()
            .map_err(|e| format!("proxy.http_bind: {e}"))?;
        let http_app = Router::new()
            .fallback(http_handler)
            .with_state(state.clone());
        let http_task = tokio::spawn(async move {
            let _ = axum::serve(http_listener, http_app).await;
        });

        let std_listener = match std::net::TcpListener::bind(https_sa) {
            Ok(l) => l,
            Err(e) => {
                http_task.abort();
                return Err(format!("proxy.https_bind {https_sa}: {e}"));
            }
        };
        std_listener
            .set_nonblocking(true)
            .map_err(|e| format!("proxy.https_bind: {e}"))?;
        let https_addr = std_listener
            .local_addr()
            .map_err(|e| format!("proxy.https_bind: {e}"))?;
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let server_config = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| format!("TLS config: {e}"))?
            .with_no_client_auth()
            .with_cert_resolver(resolver);
        let rustls_cfg =
            axum_server::tls_rustls::RustlsConfig::from_config(Arc::new(server_config));
        let https_app = Router::new().fallback(https_handler).with_state(state);
        let handle = axum_server::Handle::<SocketAddr>::new();
        let server = match axum_server::from_tcp_rustls(std_listener, rustls_cfg) {
            Ok(s) => s,
            Err(e) => {
                http_task.abort();
                return Err(format!("TLS server: {e}"));
            }
        };
        let h = handle.clone();
        let https_task = tokio::spawn(async move {
            let _ = server.handle(h).serve(https_app.into_make_service()).await;
        });
        inner.runtime = Some(Runtime {
            http_addr,
            https_addr,
            http_task,
            https_task,
            https_handle: handle,
        });
        Ok(())
    }

    pub async fn disable(&self) -> Result<ProxyStatusResponse, ProxyError> {
        let mut inner = self.inner.lock().await;
        if let Some(rt) = inner.runtime.take() {
            rt.https_handle
                .graceful_shutdown(Some(Duration::from_millis(150)));
            rt.http_task.abort();
            rt.https_task.abort();
        }
        inner.persisted.enabled = false;
        inner.last_error = None;
        save_state(&self.state_path, &inner.persisted).map_err(ProxyError::Internal)?;
        Ok(self.build_status(&inner).await)
    }

    pub async fn shutdown(&self) {
        let mut inner = self.inner.lock().await;
        if let Some(rt) = inner.runtime.take() {
            rt.https_handle
                .graceful_shutdown(Some(Duration::from_millis(150)));
            rt.http_task.abort();
            rt.https_task.abort();
        }
    }

    pub async fn set_route(
        &self,
        req: &ProxyRouteSetRequest,
    ) -> Result<ProxyRouteResponse, ProxyError> {
        let domain = normalize_proxy_domain(&req.domain);
        if !valid_proxy_domain(&domain) {
            return Err(ProxyError::Invalid(
                "некорректный домен: нужны строчные DNS-метки, без wildcard и порта".into(),
            ));
        }
        let upstream = req.upstream.trim().trim_end_matches('/').to_string();
        if !valid_proxy_upstream(&upstream) {
            return Err(ProxyError::Invalid(
                "upstream должен быть http://host[:port] без пути и учётных данных".into(),
            ));
        }
        let tls_mode = req.tls_mode.as_deref().unwrap_or("acme").trim().to_string();
        if !PROXY_TLS_MODES.contains(&tls_mode.as_str()) {
            return Err(ProxyError::Invalid(
                "tls_mode должен быть acme или self_signed".into(),
            ));
        }
        let mut inner = self.inner.lock().await;
        if inner.persisted.routes.len() >= 100
            && !inner.persisted.routes.iter().any(|r| r.domain == domain)
        {
            return Err(ProxyError::Invalid("достигнут лимит 100 маршрутов".into()));
        }
        if tls_mode == "self_signed" && !has_certificate(&self.certs_dir, &domain) {
            let (cert, key) = self_signed_cert(&domain).map_err(ProxyError::Internal)?;
            std::fs::create_dir_all(&self.certs_dir)
                .map_err(|e| ProxyError::Internal(e.to_string()))?;
            let (cert_path, key_path) = cert_paths(&self.certs_dir, &domain);
            crate::crypto::write_private_file(&cert_path, cert.as_bytes())
                .map_err(|e| ProxyError::Internal(e.to_string()))?;
            crate::crypto::write_private_file(&key_path, key.as_bytes())
                .map_err(|e| ProxyError::Internal(e.to_string()))?;
        }
        let now = now_ms();
        let stored = StoredRoute {
            domain: domain.clone(),
            upstream: upstream.clone(),
            tls_mode: tls_mode.clone(),
            updated_at_ms: now,
        };
        if let Some(existing) = inner
            .persisted
            .routes
            .iter_mut()
            .find(|r| r.domain == domain)
        {
            *existing = stored;
        } else {
            inner.persisted.routes.push(stored);
        }
        inner
            .persisted
            .routes
            .sort_by(|a, b| a.domain.cmp(&b.domain));
        save_state(&self.state_path, &inner.persisted).map_err(ProxyError::Internal)?;
        self.route_map
            .write()
            .insert(domain.clone(), upstream.clone());
        self.reload_cert_map(&inner.persisted.routes);
        Ok(ProxyRouteResponse {
            route: ProxyRoute {
                domain: domain.clone(),
                upstream,
                tls_mode: tls_mode.clone(),
                certificate: has_certificate(&self.certs_dir, &domain),
                updated_at_ms: now,
            },
            message: if tls_mode == "acme" {
                format!("Маршрут {domain} сохранён; выпустите сертификат через proxy.cert.issue")
            } else {
                format!("Маршрут {domain} сохранён с самоподписанным сертификатом")
            },
        })
    }

    fn reload_cert_map(&self, routes: &[StoredRoute]) {
        let loaded = load_certs(&self.certs_dir, routes);
        let mut certs = self.cert_map.write();
        certs.clear();
        certs.extend(loaded);
    }

    pub async fn delete_route(
        &self,
        req: &ProxyDeleteRequest,
    ) -> Result<ProxyDeleteResponse, ProxyError> {
        let domain = normalize_proxy_domain(&req.domain);
        if !valid_proxy_domain(&domain) {
            return Err(ProxyError::Invalid("некорректный домен".into()));
        }
        let mut inner = self.inner.lock().await;
        let before = inner.persisted.routes.len();
        inner.persisted.routes.retain(|r| r.domain != domain);
        let deleted = inner.persisted.routes.len() != before;
        if deleted {
            save_state(&self.state_path, &inner.persisted).map_err(ProxyError::Internal)?;
            self.route_map.write().remove(&domain);
            let (cert, key) = cert_paths(&self.certs_dir, &domain);
            let _ = std::fs::remove_file(cert);
            let _ = std::fs::remove_file(key);
            self.reload_cert_map(&inner.persisted.routes);
        }
        Ok(ProxyDeleteResponse { deleted })
    }

    pub async fn issue(&self, req: &ProxyIssueRequest) -> Result<ProxyIssueResponse, ProxyError> {
        let domain = normalize_proxy_domain(&req.domain);
        if !valid_proxy_domain(&domain) {
            return Err(ProxyError::Invalid("некорректный домен".into()));
        }
        {
            let inner = self.inner.lock().await;
            if inner.runtime.is_none() {
                return Err(ProxyError::State(
                    "reverse proxy выключен: включите его (proxy.enable) перед выпуском сертификата"
                        .into(),
                ));
            }
            let Some(route) = inner.persisted.routes.iter().find(|r| r.domain == domain) else {
                return Err(ProxyError::NotFound(format!(
                    "маршрут для {domain} не найден; сначала добавьте его"
                )));
            };
            if route.tls_mode != "acme" {
                return Err(ProxyError::State(
                    "для этого маршрута выбран режим self_signed".into(),
                ));
            }
        }
        let account_key = proxy_dir(&self.data_dir).join("acme_account.key");
        let mut client = AcmeClient::new(
            &account_key,
            &self.settings.acme_email,
            &self.settings.acme_directory_url,
        )
        .map_err(ProxyError::Invalid)?;
        let challenges = self.challenges.clone();
        let mut set_challenge = move |token: &str, value: Option<String>| -> Result<(), String> {
            let mut map = challenges.write();
            match value {
                Some(v) => {
                    map.insert(token.to_string(), v);
                }
                None => {
                    map.remove(token);
                }
            }
            Ok(())
        };
        let issued = client
            .issue(&domain, &mut set_challenge)
            .await
            .map_err(ProxyError::Internal)?;
        std::fs::create_dir_all(&self.certs_dir)
            .map_err(|e| ProxyError::Internal(e.to_string()))?;
        let (cert_path, key_path) = cert_paths(&self.certs_dir, &domain);
        crate::crypto::write_private_file(&cert_path, issued.cert_pem.as_bytes())
            .map_err(|e| ProxyError::Internal(e.to_string()))?;
        crate::crypto::write_private_file(&key_path, issued.key_pem.as_bytes())
            .map_err(|e| ProxyError::Internal(e.to_string()))?;
        let mut inner = self.inner.lock().await;
        self.reload_cert_map(&inner.persisted.routes);
        inner.last_error = None;
        Ok(ProxyIssueResponse {
            domain: domain.clone(),
            message: format!("Сертификат для {domain} выпущен и установлен"),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::routing::get;
    use trihelm_protocol::ProxyDeleteRequest;

    fn test_config(dir: &std::path::Path) -> AppConfig {
        AppConfig {
            data_dir: dir.join("data"),
            proxy: ProxySettings {
                enabled: false,
                https_bind: "127.0.0.1:0".into(),
                http_bind: "127.0.0.1:0".into(),
                acme_email: "admin@example.com".into(),
                acme_directory_url: "http://127.0.0.1:9/directory".into(),
            },
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn proxy_self_signed_route_https_forwarding_and_challenge_listener() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = test_config(dir.path());
        let mgr = ProxyManager::new(&cfg);
        let status = mgr.enable().await.unwrap();
        assert!(status.running && status.enabled);
        let https_addr: SocketAddr = status.https_addr.clone().unwrap().parse().unwrap();
        let http_addr: SocketAddr = status.http_addr.clone().unwrap().parse().unwrap();

        // Set a route with a generated self-signed certificate.
        let route = mgr
            .set_route(&ProxyRouteSetRequest {
                domain: "App.Test".into(),
                upstream: "http://127.0.0.1:1".into(),
                tls_mode: Some("self_signed".into()),
            })
            .await
            .unwrap();
        assert_eq!(route.route.domain, "app.test");
        assert!(route.route.certificate);

        // Start a tiny upstream and point the route at it.
        let upstream_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream_listener.local_addr().unwrap();
        let upstream = Router::new().route(
            "/hello",
            get(|headers: HeaderMap| async move {
                let proto = headers
                    .get("x-forwarded-proto")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                (StatusCode::OK, format!("upstream ok proto={proto}"))
            }),
        );
        tokio::spawn(async move {
            let _ = axum::serve(upstream_listener, upstream).await;
        });
        mgr.set_route(&ProxyRouteSetRequest {
            domain: "app.test".into(),
            upstream: format!("http://{upstream_addr}"),
            tls_mode: Some("self_signed".into()),
        })
        .await
        .unwrap();

        let cert_pem = std::fs::read_to_string(cert_paths(&mgr.certs_dir, "app.test").0).unwrap();
        let mut roots = rustls::RootCertStore::empty();
        let cert_der = CertificateDer::from_pem_slice(cert_pem.as_bytes()).unwrap();
        roots.add(cert_der).unwrap();
        let tls = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .use_preconfigured_tls(tls)
            .resolve("app.test", https_addr)
            .build()
            .unwrap();
        let resp = client
            .get(format!("https://app.test:{}/hello?x=1", https_addr.port()))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
        assert_eq!(resp.text().await.unwrap(), "upstream ok proto=https");

        // HTTP challenge listener serves published tokens and 404 otherwise.
        mgr.challenges
            .write()
            .insert("tok123".into(), "tok123.thumbprint".into());
        let ch = reqwest::get(format!(
            "http://{http_addr}/.well-known/acme-challenge/tok123"
        ))
        .await
        .unwrap();
        assert_eq!(ch.status(), 200);
        assert_eq!(ch.text().await.unwrap(), "tok123.thumbprint");
        let missing = reqwest::get(format!(
            "http://{http_addr}/.well-known/acme-challenge/other"
        ))
        .await
        .unwrap();
        assert_eq!(missing.status(), 404);

        // Validation errors, deletion and disabled issue errors.
        assert!(
            mgr.set_route(&ProxyRouteSetRequest {
                domain: "*.bad".into(),
                upstream: "http://127.0.0.1:80".into(),
                tls_mode: None,
            })
            .await
            .is_err()
        );
        assert!(
            mgr.set_route(&ProxyRouteSetRequest {
                domain: "ok.test".into(),
                upstream: "https://127.0.0.1:443".into(),
                tls_mode: None,
            })
            .await
            .is_err()
        );
        assert!(
            mgr.issue(&ProxyIssueRequest {
                domain: "missing.test".into(),
            })
            .await
            .is_err()
        );

        let deleted = mgr
            .delete_route(&ProxyDeleteRequest {
                domain: "app.test".into(),
            })
            .await
            .unwrap();
        assert!(deleted.deleted);
        assert!(!has_certificate(&mgr.certs_dir, "app.test"));
        assert!(
            !mgr.delete_route(&ProxyDeleteRequest {
                domain: "app.test".into()
            })
            .await
            .unwrap()
            .deleted
        );

        let disabled = mgr.disable().await.unwrap();
        assert!(!disabled.running && !disabled.enabled);
        assert!(matches!(
            mgr.issue(&ProxyIssueRequest {
                domain: "app.test".into()
            })
            .await,
            Err(ProxyError::State(_))
        ));
        mgr.shutdown().await;
    }
}
