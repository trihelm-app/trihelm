//! HTTPS REST client with certificate pinning.

use std::time::Duration;

use futures_util::StreamExt;

use crate::updater::UpdateManifest;
use serde::de::DeserializeOwned;
use trihelm_protocol::{
    ApiError, ApiTokenCreateRequest, ApiTokenCreated, ApiTokenListResponse, ChangePasswordRequest,
    DeviceInfo, DeviceListResponse, MfaMethod, MfaVerifyRequest, PairCompleteRequest,
    PairStartResponse, PasswordVerifyRequest, PasswordVerifyResponse, RecoveryCodesResponse,
    RefreshRequest, RpcRequest, RpcResponse, ServerInfo, StepUpRequest, StepUpResponse,
    TicketPurpose, TokenPair, TotpReenrollResponse, WsTicketRequest, WsTicketResponse,
};

use crate::error::ClientError;
use crate::tls::pinned_tls_config;

#[derive(Clone)]
pub struct ApiClient {
    base: String,
    pin: String,
    http: reqwest::Client,
}

impl ApiClient {
    /// Default REST timeout used by the desktop client and by callers that do not override it.
    pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(20);

    pub fn new(base_url: &str, pin_sha256_hex: &str) -> Result<Self, ClientError> {
        Self::new_with_timeout(base_url, pin_sha256_hex, Self::DEFAULT_TIMEOUT)
    }

    /// Like [`ApiClient::new`], but with a configurable per-request timeout (used by the CLI
    /// so `--timeout` also applies to REST login/info/restore calls).
    pub fn new_with_timeout(
        base_url: &str,
        pin_sha256_hex: &str,
        timeout: Duration,
    ) -> Result<Self, ClientError> {
        let parsed = reqwest::Url::parse(base_url)
            .map_err(|e| ClientError::Tls(format!("некорректный адрес: {e}")))?;
        if parsed.scheme() != "https"
            && !(parsed.scheme() == "http"
                && parsed
                    .host_str()
                    .is_some_and(crate::session::is_loopback_host))
        {
            return Err(ClientError::Tls(
                "по сети подключаемся только по https:// (http допустим только для localhost)"
                    .into(),
            ));
        }
        let pin = pin_sha256_hex.trim().to_ascii_lowercase();
        let tls = pinned_tls_config(&pin).map_err(ClientError::Tls)?;
        let http = reqwest::Client::builder()
            .use_preconfigured_tls(tls)
            // Redirects could escape the pinned origin/scheme; API and update URLs
            // must address the configured agent directly.
            .redirect(reqwest::redirect::Policy::none())
            .timeout(timeout)
            .connect_timeout(Duration::from_secs(8).min(timeout))
            .build()?;
        Ok(Self {
            base: base_url.trim_end_matches('/').to_string(),
            pin,
            http,
        })
    }

    pub fn base(&self) -> &str {
        &self.base
    }

    pub fn pin(&self) -> &str {
        &self.pin
    }

    pub fn ws_url(&self, path: &str) -> String {
        let ws = if let Some(rest) = self.base.strip_prefix("https://") {
            format!("wss://{rest}")
        } else if let Some(rest) = self.base.strip_prefix("http://") {
            format!("ws://{rest}")
        } else {
            self.base.clone()
        };
        format!("{ws}{path}")
    }

    fn url(&self, path: &str) -> String {
        format!("{}{}", self.base, path)
    }

    async fn parse<T: DeserializeOwned>(resp: reqwest::Response) -> Result<T, ClientError> {
        let status = resp.status();
        let bytes = resp.bytes().await.map_err(ClientError::from)?;
        if status.is_success() {
            serde_json::from_slice(&bytes)
                .map_err(|e| ClientError::Protocol(format!("некорректный ответ сервера: {e}")))
        } else {
            let error = serde_json::from_slice::<trihelm_protocol::ApiError>(&bytes)
                .unwrap_or_else(|_| {
                    trihelm_protocol::ApiError::new(
                        "http_error",
                        format!("HTTP {}", status.as_u16()),
                    )
                });
            Err(ClientError::Api {
                status: status.as_u16(),
                error,
            })
        }
    }

    /// Fetch the signed client update manifest served by the agent.
    pub async fn get_update_manifest(&self) -> Result<UpdateManifest, ClientError> {
        let resp = self
            .http
            .get(self.url("/updates/latest.json"))
            .send()
            .await?;
        Self::parse(resp).await
    }

    /// Download an update package from the same pinned origin (absolute URL or server-relative path).
    /// The body is streamed and aborted as soon as it exceeds `max_bytes`.
    pub async fn download_update(&self, url: &str, max_bytes: u64) -> Result<Vec<u8>, ClientError> {
        let full = if url.starts_with("http://") || url.starts_with("https://") {
            url.to_string()
        } else if url.starts_with('/') {
            self.url(url)
        } else {
            self.url(&format!("/{url}"))
        };
        let target =
            reqwest::Url::parse(&full).map_err(|e| ClientError::Protocol(e.to_string()))?;
        let base =
            reqwest::Url::parse(&self.base).map_err(|e| ClientError::Protocol(e.to_string()))?;
        if target.scheme() != base.scheme()
            || target.host_str() != base.host_str()
            || target.port_or_known_default() != base.port_or_known_default()
            || !target.username().is_empty()
            || target.password().is_some()
        {
            return Err(ClientError::Update(
                "URL обновления должен указывать на тот же сервер и схему".into(),
            ));
        }
        let resp = self.http.get(full).send().await?;
        let status = resp.status();
        if !status.is_success() {
            return Err(ClientError::Api {
                status: status.as_u16(),
                error: ApiError::new("update_download", format!("HTTP {status}")),
            });
        }
        if let Some(len) = resp.content_length()
            && len > max_bytes
        {
            return Err(ClientError::Update(
                "пакет обновления больше заявленного размера".into(),
            ));
        }
        let mut out = Vec::with_capacity((max_bytes.min(8 * 1024 * 1024)) as usize);
        let mut stream = resp.bytes_stream();
        while let Some(chunk) = stream.next().await {
            let chunk = chunk.map_err(ClientError::from)?;
            if out.len() as u64 + chunk.len() as u64 > max_bytes {
                return Err(ClientError::Update(
                    "пакет обновления больше заявленного размера".into(),
                ));
            }
            out.extend_from_slice(&chunk);
        }
        Ok(out)
    }

    pub async fn info(&self) -> Result<ServerInfo, ClientError> {
        let resp = self.http.get(self.url("/api/v1/info")).send().await?;
        Self::parse(resp).await
    }

    pub async fn password_verify(
        &self,
        password: &str,
    ) -> Result<PasswordVerifyResponse, ClientError> {
        let resp = self
            .http
            .post(self.url("/api/v1/auth/password/verify"))
            .json(&PasswordVerifyRequest {
                username: None,
                password: password.to_string(),
            })
            .send()
            .await?;
        Self::parse(resp).await
    }

    pub async fn mfa_verify(&self, req: &MfaVerifyRequest) -> Result<TokenPair, ClientError> {
        let resp = self
            .http
            .post(self.url("/api/v1/auth/mfa/verify"))
            .json(req)
            .send()
            .await?;
        Self::parse(resp).await
    }

    pub async fn refresh(&self, refresh_token: &str) -> Result<TokenPair, ClientError> {
        let resp = self
            .http
            .post(self.url("/api/v1/auth/refresh"))
            .json(&RefreshRequest {
                refresh_token: refresh_token.to_string(),
            })
            .send()
            .await?;
        Self::parse(resp).await
    }

    pub async fn pair_complete(
        &self,
        code: &str,
        device_name: &str,
    ) -> Result<TokenPair, ClientError> {
        let resp = self
            .http
            .post(self.url("/api/v1/auth/pair/complete"))
            .json(&PairCompleteRequest {
                code: code.to_string(),
                device_name: device_name.to_string(),
            })
            .send()
            .await?;
        Self::parse(resp).await
    }

    pub async fn ws_ticket(
        &self,
        access_token: &str,
        purpose: TicketPurpose,
        session_id: Option<&str>,
    ) -> Result<WsTicketResponse, ClientError> {
        let resp = self
            .http
            .post(self.url("/api/v1/auth/ws-ticket"))
            .bearer_auth(access_token)
            .json(&WsTicketRequest {
                purpose,
                session_id: session_id.map(|s| s.to_string()),
            })
            .send()
            .await?;
        Self::parse(resp).await
    }

    pub async fn step_up(
        &self,
        access_token: &str,
        method: MfaMethod,
        code: &str,
    ) -> Result<StepUpResponse, ClientError> {
        let resp = self
            .http
            .post(self.url("/api/v1/auth/step-up"))
            .bearer_auth(access_token)
            .json(&StepUpRequest {
                method,
                code: code.to_string(),
            })
            .send()
            .await?;
        Self::parse(resp).await
    }

    pub async fn logout(&self, access_token: &str) -> Result<(), ClientError> {
        let resp = self
            .http
            .post(self.url("/api/v1/auth/logout"))
            .bearer_auth(access_token)
            .send()
            .await?;
        let _: serde_json::Value = Self::parse(resp).await?;
        Ok(())
    }

    pub async fn devices(&self, access_token: &str) -> Result<Vec<DeviceInfo>, ClientError> {
        let resp = self
            .http
            .get(self.url("/api/v1/auth/devices"))
            .bearer_auth(access_token)
            .send()
            .await?;
        let list: DeviceListResponse = Self::parse(resp).await?;
        Ok(list.devices)
    }

    pub async fn revoke_device(
        &self,
        access_token: &str,
        device_id: &str,
    ) -> Result<bool, ClientError> {
        let resp = self
            .http
            .delete(self.url(&format!("/api/v1/auth/devices/{device_id}")))
            .bearer_auth(access_token)
            .send()
            .await?;
        let v: serde_json::Value = Self::parse(resp).await?;
        Ok(v["revoked"].as_bool().unwrap_or(false))
    }

    /// Execute one JSON-RPC method over stateless HTTP `/api/v1/rpc` using a session
    /// access token or a scoped API token. No WebSocket ticket/session is required.
    pub async fn rpc_bearer(
        &self,
        bearer: &str,
        method: &str,
        params: serde_json::Value,
    ) -> Result<serde_json::Value, ClientError> {
        let resp = self
            .http
            .post(self.url("/api/v1/rpc"))
            .bearer_auth(bearer)
            .json(&RpcRequest {
                jsonrpc: "2.0".into(),
                id: Some(serde_json::json!(1)),
                method: method.to_string(),
                params: Some(params),
            })
            .send()
            .await?;
        let status = resp.status();
        let bytes = resp.bytes().await.map_err(ClientError::from)?;
        if !status.is_success() {
            let error = serde_json::from_slice::<ApiError>(&bytes).unwrap_or_else(|_| {
                ApiError::new("http_error", format!("HTTP {}", status.as_u16()))
            });
            return Err(ClientError::Api {
                status: status.as_u16(),
                error,
            });
        }
        let parsed: RpcResponse = serde_json::from_slice(&bytes)
            .map_err(|e| ClientError::Protocol(format!("некорректный RPC-ответ: {e}")))?;
        match parsed.error {
            Some(e) => Err(ClientError::Rpc(e)),
            None => Ok(parsed.result.unwrap_or(serde_json::Value::Null)),
        }
    }

    pub async fn create_api_token(
        &self,
        access_token: &str,
        req: &ApiTokenCreateRequest,
    ) -> Result<ApiTokenCreated, ClientError> {
        let resp = self
            .http
            .post(self.url("/api/v1/auth/tokens"))
            .bearer_auth(access_token)
            .json(req)
            .send()
            .await?;
        Self::parse(resp).await
    }

    pub async fn list_api_tokens(
        &self,
        access_token: &str,
    ) -> Result<ApiTokenListResponse, ClientError> {
        let resp = self
            .http
            .get(self.url("/api/v1/auth/tokens"))
            .bearer_auth(access_token)
            .send()
            .await?;
        Self::parse(resp).await
    }

    pub async fn revoke_api_token(
        &self,
        access_token: &str,
        id: &str,
    ) -> Result<bool, ClientError> {
        let resp = self
            .http
            .delete(self.url(&format!("/api/v1/auth/tokens/{id}")))
            .bearer_auth(access_token)
            .send()
            .await?;
        let v: serde_json::Value = Self::parse(resp).await?;
        Ok(v["revoked"].as_bool().unwrap_or(false))
    }

    pub async fn pair_start(&self, access_token: &str) -> Result<PairStartResponse, ClientError> {
        let resp = self
            .http
            .post(self.url("/api/v1/auth/pair/start"))
            .bearer_auth(access_token)
            .send()
            .await?;
        Self::parse(resp).await
    }

    pub async fn change_password(
        &self,
        access_token: &str,
        current_password: &str,
        new_password: &str,
    ) -> Result<(), ClientError> {
        let resp = self
            .http
            .post(self.url("/api/v1/auth/password/change"))
            .bearer_auth(access_token)
            .json(&ChangePasswordRequest {
                current_password: current_password.to_string(),
                new_password: new_password.to_string(),
            })
            .send()
            .await?;
        let _: serde_json::Value = Self::parse(resp).await?;
        Ok(())
    }

    pub async fn regenerate_recovery_codes(
        &self,
        access_token: &str,
    ) -> Result<Vec<String>, ClientError> {
        let resp = self
            .http
            .post(self.url("/api/v1/auth/recovery-codes/regenerate"))
            .bearer_auth(access_token)
            .send()
            .await?;
        let r: RecoveryCodesResponse = Self::parse(resp).await?;
        Ok(r.codes)
    }

    pub async fn reenroll_totp(
        &self,
        access_token: &str,
        method: MfaMethod,
        code: &str,
    ) -> Result<TotpReenrollResponse, ClientError> {
        let resp = self
            .http
            .post(self.url("/api/v1/auth/totp/reenroll"))
            .bearer_auth(access_token)
            .json(&StepUpRequest {
                method,
                code: code.to_string(),
            })
            .send()
            .await?;
        Self::parse(resp).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ws_url_conversion() {
        let c = ApiClient::new("https://192.0.2.10:9443/", &"a".repeat(64)).unwrap();
        assert_eq!(c.ws_url("/api/v1/ws"), "wss://192.0.2.10:9443/api/v1/ws");
        let c = ApiClient::new("http://127.0.0.1:8787", &"a".repeat(64)).unwrap();
        assert_eq!(c.ws_url("/x"), "ws://127.0.0.1:8787/x");
        assert!(ApiClient::new("https://x", "short").is_err());
    }

    #[test]
    fn custom_timeout_constructor_accepts_loopback() {
        let c = ApiClient::new_with_timeout(
            "http://127.0.0.1:8787",
            &"a".repeat(64),
            Duration::from_secs(300),
        )
        .unwrap();
        assert_eq!(c.base(), "http://127.0.0.1:8787");
        assert_eq!(ApiClient::DEFAULT_TIMEOUT, Duration::from_secs(20));
    }
}
