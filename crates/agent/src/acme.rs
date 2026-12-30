//! Minimal ACME (RFC 8555) client with HTTP-01 challenges and ES256 JWS.
//! Used by the built-in reverse proxy to issue/renew Let's Encrypt certificates.

use std::path::Path;
use std::time::Duration;

use base64::Engine as _;
use ring::rand::SystemRandom;
use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair as _};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const B64URL: base64::engine::general_purpose::GeneralPurpose =
    base64::engine::general_purpose::URL_SAFE_NO_PAD;
const POLL_ATTEMPTS: usize = 30;
const POLL_DELAY: Duration = Duration::from_millis(500);

#[derive(Debug, Clone, Deserialize)]
struct Directory {
    #[serde(rename = "newNonce")]
    new_nonce: String,
    #[serde(rename = "newAccount")]
    new_account: String,
    #[serde(rename = "newOrder")]
    new_order: String,
}

#[derive(Debug, Clone, Deserialize)]
struct Order {
    status: String,
    #[serde(default)]
    authorizations: Vec<String>,
    #[serde(default)]
    finalize: String,
    #[serde(default)]
    certificate: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct Authorization {
    status: String,
    #[serde(default)]
    challenges: Vec<Challenge>,
}

#[derive(Debug, Clone, Deserialize)]
struct Challenge {
    #[serde(rename = "type")]
    kind: String,
    url: String,
    token: String,
    #[serde(default)]
    error: Option<Value>,
}

pub struct IssuedCert {
    pub cert_pem: String,
    pub key_pem: String,
}

pub struct AcmeClient {
    http: reqwest::Client,
    directory_url: String,
    email: String,
    key: EcdsaKeyPair,
    jwk: Value,
    thumbprint: String,
    nonce: Option<String>,
    kid: Option<String>,
}

fn b64url(bytes: &[u8]) -> String {
    B64URL.encode(bytes)
}

fn is_loopback_url(url: &reqwest::Url) -> bool {
    let Some(host) = url.host_str() else {
        return false;
    };
    let host = host.trim_start_matches('[').trim_end_matches(']');
    host.eq_ignore_ascii_case("localhost")
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

pub fn validate_acme_directory_url(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    let url = reqwest::Url::parse(trimmed)
        .map_err(|e| format!("некорректный ACME directory URL: {e}"))?;
    match url.scheme() {
        "https" => Ok(trimmed.to_string()),
        "http" if is_loopback_url(&url) => Ok(trimmed.to_string()),
        _ => Err(
            "ACME directory URL должен быть https:// (http допустим только для loopback)".into(),
        ),
    }
}

fn build_http_client() -> Result<reqwest::Client, String> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let mut roots = rustls::RootCertStore::empty();
    let native = rustls_native_certs::load_native_certs();
    roots.add_parsable_certificates(native.certs);
    let tls = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(25))
        .connect_timeout(Duration::from_secs(8))
        .use_preconfigured_tls(tls)
        .user_agent(format!("trihelm-agent/{}", trihelm_protocol::VERSION))
        .build()
        .map_err(|e| format!("ACME HTTP-клиент: {e}"))
}

fn load_or_create_account_key(path: &Path) -> Result<EcdsaKeyPair, String> {
    let rng = SystemRandom::new();
    let bytes = if path.is_file() {
        let data = std::fs::read(path).map_err(|e| format!("чтение ключа ACME: {e}"))?;
        if data.is_empty() || data.len() > 4096 {
            return Err("повреждён ключ ACME-аккаунта".into());
        }
        data
    } else {
        let doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
            .map_err(|_| "не удалось сгенерировать ключ ACME-аккаунта".to_string())?;
        let data = doc.as_ref().to_vec();
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| format!("каталог ACME: {e}"))?;
        }
        crate::crypto::write_private_file(path, &data)
            .map_err(|e| format!("запись ключа ACME: {e}"))?;
        data
    };
    EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &bytes, &rng)
        .map_err(|_| "некорректный ключ ACME-аккаунта".into())
}

impl AcmeClient {
    pub fn new(account_key_path: &Path, email: &str, directory_url: &str) -> Result<Self, String> {
        let email = email.trim();
        if email.is_empty()
            || !email.contains('@')
            || email.chars().any(|c| c.is_control() || c.is_whitespace())
        {
            return Err("для ACME нужен корректный acme_email".into());
        }
        let directory_url = validate_acme_directory_url(directory_url)?;
        let key = load_or_create_account_key(account_key_path)?;
        let public = key.public_key().as_ref();
        if public.len() != 65 || public[0] != 0x04 {
            return Err("неожиданный формат публичного ключа ACME".into());
        }
        let x = b64url(&public[1..33]);
        let y = b64url(&public[33..65]);
        let jwk = json!({"crv": "P-256", "kty": "EC", "x": x, "y": y});
        let canonical = format!(r#"{{"crv":"P-256","kty":"EC","x":"{x}","y":"{y}"}}"#);
        let thumbprint = b64url(&Sha256::digest(canonical.as_bytes()));
        Ok(Self {
            http: build_http_client()?,
            directory_url,
            email: email.to_string(),
            key,
            jwk,
            thumbprint,
            nonce: None,
            kid: None,
        })
    }

    async fn get_json(url: &str, context: &str) -> Result<(Value, Option<String>), String> {
        let client = build_http_client()?;
        let resp = client
            .get(url)
            .send()
            .await
            .map_err(|e| format!("{context}: {e}"))?;
        let status = resp.status();
        let location = resp
            .headers()
            .get("location")
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        let text = resp.text().await.unwrap_or_default();
        if !status.is_success() {
            return Err(format!(
                "{context}: HTTP {}: {}",
                status.as_u16(),
                problem_detail(&text)
            ));
        }
        let value = serde_json::from_str(&text)
            .map_err(|e| format!("{context}: некорректный JSON: {e}"))?;
        Ok((value, location))
    }

    async fn refresh_nonce(&mut self, new_nonce_url: &str) -> Result<String, String> {
        let resp = self
            .http
            .get(new_nonce_url)
            .send()
            .await
            .map_err(|e| format!("ACME nonce: {e}"))?;
        let nonce = resp
            .headers()
            .get("replay-nonce")
            .and_then(|v| v.to_str().ok())
            .map(str::to_string)
            .ok_or_else(|| "ACME: сервер не вернул Replay-Nonce".to_string())?;
        self.nonce = Some(nonce.clone());
        Ok(nonce)
    }

    async fn post_jws(
        &mut self,
        url: &str,
        payload: Option<&Value>,
        new_nonce_url: &str,
        use_jwk: bool,
    ) -> Result<(reqwest::StatusCode, Option<String>, String), String> {
        for attempt in 0..2 {
            let nonce = match self.nonce.take() {
                Some(n) => n,
                None => self.refresh_nonce(new_nonce_url).await?,
            };
            let mut protected = serde_json::Map::new();
            protected.insert("alg".into(), json!("ES256"));
            protected.insert("nonce".into(), json!(nonce));
            protected.insert("url".into(), json!(url));
            if use_jwk {
                protected.insert("jwk".into(), self.jwk.clone());
            } else {
                let kid = self
                    .kid
                    .clone()
                    .ok_or_else(|| "ACME: отсутствует account kid".to_string())?;
                protected.insert("kid".into(), json!(kid));
            }
            let protected_b64 =
                b64url(&serde_json::to_vec(&protected).map_err(|e| format!("ACME JWS: {e}"))?);
            let payload_b64 = match payload {
                Some(v) => {
                    b64url(&serde_json::to_vec(v).map_err(|e| format!("ACME payload: {e}"))?)
                }
                None => String::new(),
            };
            let signing_input = format!("{protected_b64}.{payload_b64}");
            let rng = SystemRandom::new();
            let sig = self
                .key
                .sign(&rng, signing_input.as_bytes())
                .map_err(|_| "ACME: ошибка подписи JWS".to_string())?;
            let body = json!({
                "protected": protected_b64,
                "payload": payload_b64,
                "signature": b64url(sig.as_ref()),
            });
            let resp = self
                .http
                .post(url)
                .header("content-type", "application/jose+json")
                .body(serde_json::to_vec(&body).map_err(|e| format!("ACME JWS body: {e}"))?)
                .send()
                .await
                .map_err(|e| format!("ACME запрос {url}: {e}"))?;
            let status = resp.status();
            if let Some(nonce) = resp
                .headers()
                .get("replay-nonce")
                .and_then(|v| v.to_str().ok())
            {
                self.nonce = Some(nonce.to_string());
            }
            let location = resp
                .headers()
                .get("location")
                .and_then(|v| v.to_str().ok())
                .map(str::to_string);
            let text = resp.text().await.unwrap_or_default();
            if status.as_u16() == 400 && text.contains("badNonce") && attempt == 0 {
                self.nonce = None;
                continue;
            }
            if !status.is_success() {
                return Err(format!(
                    "ACME {url}: HTTP {}: {}",
                    status.as_u16(),
                    problem_detail(&text)
                ));
            }
            return Ok((status, location, text));
        }
        Err("ACME: не удалось обновить nonce".into())
    }

    async fn ensure_account(&mut self, directory: &Directory) -> Result<(), String> {
        if self.kid.is_some() {
            return Ok(());
        }
        let payload = json!({
            "termsOfServiceAgreed": true,
            "contact": [format!("mailto:{}", self.email)],
        });
        let (_, location, _) = self
            .post_jws(
                &directory.new_account,
                Some(&payload),
                &directory.new_nonce,
                true,
            )
            .await?;
        self.kid = Some(location.ok_or_else(|| "ACME: newAccount не вернул Location".to_string())?);
        Ok(())
    }

    async fn poll_authorization(
        &mut self,
        authz_url: &str,
        new_nonce_url: &str,
    ) -> Result<Authorization, String> {
        for attempt in 0..POLL_ATTEMPTS {
            let (_, _, text) = self.post_jws(authz_url, None, new_nonce_url, false).await?;
            let authz: Authorization =
                serde_json::from_str(&text).map_err(|e| format!("ACME authz: {e}"))?;
            match authz.status.as_str() {
                "valid" => return Ok(authz),
                "invalid" => {
                    let detail = authz
                        .challenges
                        .iter()
                        .find_map(|c| c.error.as_ref())
                        .map(problem_detail_value)
                        .unwrap_or_else(|| "authorization invalid".into());
                    return Err(format!("ACME HTTP-01 не пройден: {detail}"));
                }
                "pending" | "processing" => {
                    if attempt + 1 == POLL_ATTEMPTS {
                        break;
                    }
                    tokio::time::sleep(POLL_DELAY).await;
                }
                other => return Err(format!("ACME: неожиданный статус авторизации {other}")),
            }
        }
        Err("ACME: таймаут ожидания проверки HTTP-01".into())
    }

    async fn poll_order(&mut self, order_url: &str, new_nonce_url: &str) -> Result<Order, String> {
        for attempt in 0..POLL_ATTEMPTS {
            let (_, _, text) = self.post_jws(order_url, None, new_nonce_url, false).await?;
            let order: Order =
                serde_json::from_str(&text).map_err(|e| format!("ACME order: {e}"))?;
            match order.status.as_str() {
                "valid" => return Ok(order),
                "invalid" => return Err("ACME: заказ отклонён".into()),
                "pending" | "ready" | "processing" => {
                    if attempt + 1 == POLL_ATTEMPTS {
                        break;
                    }
                    tokio::time::sleep(POLL_DELAY).await;
                }
                other => return Err(format!("ACME: неожиданный статус заказа {other}")),
            }
        }
        Err("ACME: таймаут ожидания выпуска сертификата".into())
    }

    /// Run a complete HTTP-01 order. `set_challenge(token, Some(key_authorization))` must
    /// publish the challenge on port 80; `set_challenge(token, None)` removes it (always
    /// called after the challenge step, even on error).
    pub async fn issue<F>(
        &mut self,
        domain: &str,
        set_challenge: &mut F,
    ) -> Result<IssuedCert, String>
    where
        F: FnMut(&str, Option<String>) -> Result<(), String> + Send,
    {
        let (dir_value, _) = Self::get_json(&self.directory_url, "ACME directory").await?;
        let directory: Directory =
            serde_json::from_value(dir_value).map_err(|e| format!("ACME directory: {e}"))?;
        self.ensure_account(&directory).await?;

        let order_payload = json!({"identifiers": [{"type": "dns", "value": domain}]});
        let (_, order_location, order_text) = self
            .post_jws(
                &directory.new_order,
                Some(&order_payload),
                &directory.new_nonce,
                false,
            )
            .await?;
        let order_url =
            order_location.ok_or_else(|| "ACME: newOrder не вернул Location".to_string())?;
        let order: Order =
            serde_json::from_str(&order_text).map_err(|e| format!("ACME order: {e}"))?;
        if order.authorizations.is_empty() || order.finalize.is_empty() {
            return Err("ACME: заказ без authorizations/finalize".into());
        }
        for authz_url in &order.authorizations {
            let (_, _, authz_text) = self
                .post_jws(authz_url, None, &directory.new_nonce, false)
                .await?;
            let authz: Authorization =
                serde_json::from_str(&authz_text).map_err(|e| format!("ACME authz: {e}"))?;
            if authz.status == "valid" {
                continue;
            }
            let challenge = authz
                .challenges
                .iter()
                .find(|c| c.kind == "http-01")
                .cloned()
                .ok_or_else(|| "ACME: сервер не предложил HTTP-01 challenge".to_string())?;
            if challenge.token.is_empty()
                || challenge.token.len() > 256
                || challenge
                    .token
                    .chars()
                    .any(|c| c.is_control() || c.is_whitespace() || !c.is_ascii())
            {
                return Err("ACME: некорректный токен HTTP-01".into());
            }
            let key_auth = format!("{}.{}", challenge.token, self.thumbprint);
            set_challenge(&challenge.token, Some(key_auth))?;
            let result: Result<(), String> = async {
                self.post_jws(
                    &challenge.url,
                    Some(&json!({})),
                    &directory.new_nonce,
                    false,
                )
                .await?;
                self.poll_authorization(authz_url, &directory.new_nonce)
                    .await?;
                Ok(())
            }
            .await;
            let _ = set_challenge(&challenge.token, None);
            result?;
        }

        let cert_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
            .map_err(|e| format!("ACME CSR key: {e}"))?;
        let mut params = rcgen::CertificateParams::new(vec![domain.to_string()])
            .map_err(|e| format!("ACME CSR params: {e}"))?;
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, domain);
        let csr = params
            .serialize_request(&cert_key)
            .map_err(|e| format!("ACME CSR: {e}"))?;
        let finalize_payload = json!({"csr": b64url(csr.der().as_ref())});
        let (_, _, finalize_text) = self
            .post_jws(
                &order.finalize,
                Some(&finalize_payload),
                &directory.new_nonce,
                false,
            )
            .await?;
        let finalized: Order =
            serde_json::from_str(&finalize_text).map_err(|e| format!("ACME finalize: {e}"))?;
        let certificate_url = match finalized.certificate {
            Some(url) if !url.is_empty() => url,
            _ => {
                let order = self.poll_order(&order_url, &directory.new_nonce).await?;
                order
                    .certificate
                    .filter(|u| !u.is_empty())
                    .ok_or_else(|| "ACME: заказ valid без certificate URL".to_string())?
            }
        };
        let (_, _, cert_pem) = self
            .post_jws(&certificate_url, None, &directory.new_nonce, false)
            .await?;
        if !cert_pem.contains("-----BEGIN CERTIFICATE-----") {
            return Err("ACME: ответ сертификата не похож на PEM".into());
        }
        Ok(IssuedCert {
            cert_pem,
            key_pem: cert_key.serialize_pem(),
        })
    }
}

fn problem_detail(text: &str) -> String {
    match serde_json::from_str::<Value>(text) {
        Ok(v) => problem_detail_value(&v),
        Err(_) => {
            let trimmed = text.trim();
            if trimmed.is_empty() {
                "пустой ответ".into()
            } else {
                trimmed.chars().take(240).collect()
            }
        }
    }
}

fn problem_detail_value(v: &Value) -> String {
    v.get("detail")
        .and_then(Value::as_str)
        .or_else(|| v.get("title").and_then(Value::as_str))
        .map(str::to_string)
        .unwrap_or_else(|| v.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::sync::Arc;

    use axum::Router;
    use axum::extract::State;
    use axum::http::{HeaderMap, HeaderValue, StatusCode};
    use axum::response::IntoResponse;
    use axum::routing::{get, post};

    #[derive(Default)]
    struct MockState {
        base: String,
        nonce: u64,
        public_key: Option<Vec<u8>>,
        domain: String,
        validated: bool,
        cert_pem: String,
        verified_sigs: u32,
        published: Arc<parking_lot::Mutex<HashMap<String, String>>>,
        challenge_http_base: Option<String>,
        account_created: bool,
    }

    fn nonce_headers(state: &mut MockState) -> HeaderMap {
        state.nonce += 1;
        let mut headers = HeaderMap::new();
        headers.insert(
            "replay-nonce",
            HeaderValue::from_str(&format!("nonce-{}", state.nonce)).unwrap(),
        );
        headers
    }

    fn json_resp(
        state: &mut MockState,
        status: StatusCode,
        value: Value,
    ) -> axum::response::Response {
        let mut headers = nonce_headers(state);
        headers.insert("content-type", HeaderValue::from_static("application/json"));
        (status, headers, value.to_string()).into_response()
    }

    fn verify_jws(
        state: &mut MockState,
        body: &Value,
        is_new_account: bool,
    ) -> Result<Value, String> {
        let protected_b64 = body
            .get("protected")
            .and_then(Value::as_str)
            .ok_or("no protected")?;
        let payload_b64 = body
            .get("payload")
            .and_then(Value::as_str)
            .ok_or("no payload")?;
        let sig_b64 = body
            .get("signature")
            .and_then(Value::as_str)
            .ok_or("no signature")?;
        let protected: Value = serde_json::from_slice(
            &B64URL
                .decode(protected_b64)
                .map_err(|_| "bad protected b64")?,
        )
        .map_err(|_| "bad protected json")?;
        if protected.get("alg").and_then(Value::as_str) != Some("ES256") {
            return Err("bad alg".into());
        }
        if protected
            .get("nonce")
            .and_then(Value::as_str)
            .unwrap_or("")
            .is_empty()
        {
            return Err("no nonce".into());
        }
        let public_key = if is_new_account {
            let jwk = protected.get("jwk").ok_or("no jwk")?;
            let x = B64URL
                .decode(jwk["x"].as_str().ok_or("x")?)
                .map_err(|_| "x")?;
            let y = B64URL
                .decode(jwk["y"].as_str().ok_or("y")?)
                .map_err(|_| "y")?;
            let mut pk = vec![0x04];
            pk.extend_from_slice(&x);
            pk.extend_from_slice(&y);
            state.public_key = Some(pk.clone());
            pk
        } else {
            if protected.get("kid").and_then(Value::as_str) != Some("/acct/1") {
                return Err("bad kid".into());
            }
            state
                .public_key
                .clone()
                .ok_or("account key not registered")?
        };
        let sig = B64URL.decode(sig_b64).map_err(|_| "bad sig b64")?;
        let signing_input = format!("{protected_b64}.{payload_b64}");
        ring::signature::UnparsedPublicKey::new(
            &ring::signature::ECDSA_P256_SHA256_FIXED,
            &public_key,
        )
        .verify(signing_input.as_bytes(), &sig)
        .map_err(|_| "bad signature")?;
        state.verified_sigs += 1;
        if payload_b64.is_empty() {
            Ok(Value::Null)
        } else {
            let payload = B64URL.decode(payload_b64).map_err(|_| "bad payload b64")?;
            serde_json::from_slice(&payload).map_err(|_| "bad payload json".into())
        }
    }

    async fn directory(
        State(state): State<Arc<parking_lot::Mutex<MockState>>>,
    ) -> impl IntoResponse {
        let base = state.lock().base.clone();
        json_resp(
            &mut state.lock(),
            StatusCode::OK,
            json!({
                "newNonce": format!("{base}/new-nonce"),
                "newAccount": format!("{base}/new-account"),
                "newOrder": format!("{base}/new-order"),
            }),
        )
    }

    async fn new_nonce(
        State(state): State<Arc<parking_lot::Mutex<MockState>>>,
    ) -> impl IntoResponse {
        let mut s = state.lock();
        let headers = nonce_headers(&mut s);
        (StatusCode::OK, headers, "")
    }

    async fn new_account(
        State(state): State<Arc<parking_lot::Mutex<MockState>>>,
        body: axum::body::Bytes,
    ) -> impl IntoResponse {
        let Ok(body) = serde_json::from_slice::<Value>(&body) else {
            return (StatusCode::BAD_REQUEST, "bad json").into_response();
        };
        let mut s = state.lock();
        if let Err(e) = verify_jws(&mut s, &body, true) {
            return json_resp(&mut s, StatusCode::BAD_REQUEST, json!({"detail": e}));
        }
        s.account_created = true;
        let mut resp = json_resp(&mut s, StatusCode::CREATED, json!({"status": "valid"}));
        resp.headers_mut()
            .insert("location", HeaderValue::from_static("/acct/1"));
        resp
    }

    async fn new_order(
        State(state): State<Arc<parking_lot::Mutex<MockState>>>,
        body: axum::body::Bytes,
    ) -> impl IntoResponse {
        let Ok(body) = serde_json::from_slice::<Value>(&body) else {
            return (StatusCode::BAD_REQUEST, "bad json").into_response();
        };
        let mut s = state.lock();
        let payload = match verify_jws(&mut s, &body, false) {
            Ok(p) => p,
            Err(e) => return json_resp(&mut s, StatusCode::BAD_REQUEST, json!({"detail": e})),
        };
        let domain = payload["identifiers"][0]["value"]
            .as_str()
            .unwrap_or("")
            .to_string();
        if domain.is_empty() {
            return json_resp(
                &mut s,
                StatusCode::BAD_REQUEST,
                json!({"detail": "no domain"}),
            );
        }
        s.domain = domain;
        let base = s.base.clone();
        let mut resp = json_resp(
            &mut s,
            StatusCode::CREATED,
            json!({
                "status": "pending",
                "authorizations": [format!("{base}/authz/1")],
                "finalize": format!("{base}/finalize/1"),
            }),
        );
        resp.headers_mut()
            .insert("location", HeaderValue::from_static("/order/1"));
        resp
    }

    async fn authz(
        State(state): State<Arc<parking_lot::Mutex<MockState>>>,
        body: axum::body::Bytes,
    ) -> impl IntoResponse {
        let Ok(body) = serde_json::from_slice::<Value>(&body) else {
            return (StatusCode::BAD_REQUEST, "bad json").into_response();
        };
        let mut s = state.lock();
        if let Err(e) = verify_jws(&mut s, &body, false) {
            return json_resp(&mut s, StatusCode::BAD_REQUEST, json!({"detail": e}));
        }
        let base = s.base.clone();
        let status = if s.validated { "valid" } else { "pending" };
        json_resp(
            &mut s,
            StatusCode::OK,
            json!({
                "status": status,
                "challenges": [{
                    "type": "http-01",
                    "url": format!("{base}/challenge/1"),
                    "token": "test-token-123",
                }],
            }),
        )
    }

    async fn challenge(
        State(state): State<Arc<parking_lot::Mutex<MockState>>>,
        body: axum::body::Bytes,
    ) -> impl IntoResponse {
        let Ok(body) = serde_json::from_slice::<Value>(&body) else {
            return (StatusCode::BAD_REQUEST, "bad json").into_response();
        };
        let token = "test-token-123";
        let (base, expected, challenge_http_base) = {
            let mut s = state.lock();
            if let Err(e) = verify_jws(&mut s, &body, false) {
                return json_resp(&mut s, StatusCode::BAD_REQUEST, json!({"detail": e}));
            }
            let expected = s.published.lock().get(token).cloned().unwrap_or_default();
            (s.base.clone(), expected, s.challenge_http_base.clone())
        };
        let matched = if let Some(base) = challenge_http_base {
            let url = format!("{base}/.well-known/acme-challenge/{token}");
            match reqwest::get(&url).await {
                Ok(resp) if resp.status().is_success() => {
                    resp.text().await.unwrap_or_default() == expected
                        && expected.starts_with("test-token-123.")
                }
                _ => false,
            }
        } else {
            expected.starts_with("test-token-123.")
        };
        let mut s = state.lock();
        if matched {
            s.validated = true;
        }
        json_resp(
            &mut s,
            StatusCode::OK,
            json!({"type": "http-01", "url": format!("{base}/challenge/1"), "token": token, "status": if matched {"valid"} else {"invalid"}}),
        )
    }

    async fn finalize(
        State(state): State<Arc<parking_lot::Mutex<MockState>>>,
        body: axum::body::Bytes,
    ) -> impl IntoResponse {
        let Ok(body) = serde_json::from_slice::<Value>(&body) else {
            return (StatusCode::BAD_REQUEST, "bad json").into_response();
        };
        let mut s = state.lock();
        let payload = match verify_jws(&mut s, &body, false) {
            Ok(p) => p,
            Err(e) => return json_resp(&mut s, StatusCode::BAD_REQUEST, json!({"detail": e})),
        };
        if payload
            .get("csr")
            .and_then(Value::as_str)
            .unwrap_or("")
            .is_empty()
        {
            return json_resp(&mut s, StatusCode::BAD_REQUEST, json!({"detail": "no csr"}));
        }
        let base = s.base.clone();
        json_resp(
            &mut s,
            StatusCode::OK,
            json!({"status": "valid", "certificate": format!("{base}/cert/1")}),
        )
    }

    async fn order(
        State(state): State<Arc<parking_lot::Mutex<MockState>>>,
        body: axum::body::Bytes,
    ) -> impl IntoResponse {
        let Ok(body) = serde_json::from_slice::<Value>(&body) else {
            return (StatusCode::BAD_REQUEST, "bad json").into_response();
        };
        let mut s = state.lock();
        if let Err(e) = verify_jws(&mut s, &body, false) {
            return json_resp(&mut s, StatusCode::BAD_REQUEST, json!({"detail": e}));
        }
        let base = s.base.clone();
        json_resp(
            &mut s,
            StatusCode::OK,
            json!({"status": "valid", "certificate": format!("{base}/cert/1")}),
        )
    }

    async fn cert(
        State(state): State<Arc<parking_lot::Mutex<MockState>>>,
        body: axum::body::Bytes,
    ) -> impl IntoResponse {
        let Ok(body) = serde_json::from_slice::<Value>(&body) else {
            return (StatusCode::BAD_REQUEST, "bad json").into_response();
        };
        let mut s = state.lock();
        if let Err(e) = verify_jws(&mut s, &body, false) {
            return json_resp(&mut s, StatusCode::BAD_REQUEST, json!({"detail": e}));
        }
        let domain = s.domain.clone();
        if s.cert_pem.is_empty() {
            let certified = rcgen::generate_simple_self_signed(vec![domain]).unwrap();
            s.cert_pem = certified.cert.pem();
        }
        let pem = s.cert_pem.clone();
        let mut headers = nonce_headers(&mut s);
        headers.insert(
            "content-type",
            HeaderValue::from_static("application/pem-certificate-chain"),
        );
        (StatusCode::OK, headers, pem).into_response()
    }

    async fn mock_acme() -> (Arc<parking_lot::Mutex<MockState>>, String) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let state = Arc::new(parking_lot::Mutex::new(MockState {
            base: format!("http://{addr}"),
            ..Default::default()
        }));
        let app = Router::new()
            .route("/directory", get(directory))
            .route("/new-nonce", get(new_nonce))
            .route("/new-account", post(new_account))
            .route("/new-order", post(new_order))
            .route("/authz/1", post(authz))
            .route("/challenge/1", post(challenge))
            .route("/finalize/1", post(finalize))
            .route("/order/1", post(order))
            .route("/cert/1", post(cert))
            .with_state(state.clone());
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (state, format!("http://{addr}/directory"))
    }

    #[tokio::test]
    async fn issues_certificate_with_verified_jws_and_http01_challenge() {
        let dir = tempfile::tempdir().unwrap();
        let key_path = dir.path().join("proxy/acme_account.key");
        let (state, directory) = mock_acme().await;
        let mut client = AcmeClient::new(&key_path, "admin@example.com", &directory).unwrap();
        let published = state.lock().published.clone();
        let pub_clone = published.clone();
        let mut set_challenge = move |token: &str, value: Option<String>| -> Result<(), String> {
            let mut map = pub_clone.lock();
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
        let issued = client.issue("app.test", &mut set_challenge).await.unwrap();
        assert!(issued.cert_pem.contains("-----BEGIN CERTIFICATE-----"));
        assert!(issued.key_pem.contains("PRIVATE KEY"));
        {
            let s = state.lock();
            assert!(s.verified_sigs >= 5, "sigs={}", s.verified_sigs);
            assert!(s.account_created);
            assert!(s.validated);
            assert!(
                s.published.lock().is_empty(),
                "challenge must be cleaned up"
            );
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&key_path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        // Reuse the same persisted account key for a second order.
        let mut again = AcmeClient::new(&key_path, "admin@example.com", &directory).unwrap();
        let issued2 = again.issue("app.test", &mut set_challenge).await.unwrap();
        assert!(issued2.cert_pem.contains("BEGIN CERTIFICATE"));
        assert!(AcmeClient::new(&key_path, "bad", &directory).is_err());
        assert!(AcmeClient::new(&key_path, "a@b.c", "http://example.com/dir").is_err());
    }
}
