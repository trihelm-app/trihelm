//! Client errors.

use trihelm_protocol::{ApiError, RpcError};

#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    #[error("ошибка API ({status}): {error}")]
    Api { status: u16, error: ApiError },
    #[error("сеть: {0}")]
    Transport(String),
    #[error("ошибка TLS: {0}")]
    Tls(String),
    #[error("протокол: {0}")]
    Protocol(String),
    #[error("соединение потеряно")]
    Disconnected,
    #[error("таймаут запроса")]
    Timeout,
    #[error("RPC: {0}")]
    Rpc(RpcError),
    #[error("обновление: {0}")]
    Update(String),
    #[error("хранилище токенов: {0}")]
    Store(String),
}

impl ClientError {
    pub fn status(&self) -> Option<u16> {
        match self {
            ClientError::Api { status, .. } => Some(*status),
            _ => None,
        }
    }

    pub fn api_code(&self) -> Option<&str> {
        match self {
            ClientError::Api { error, .. } => Some(error.code.as_str()),
            ClientError::Rpc(e) => Some(e.message.as_str()),
            _ => None,
        }
    }

    pub fn is_step_up_required(&self) -> bool {
        match self {
            ClientError::Api { error, .. } => error.code == "step_up_required",
            ClientError::Rpc(e) => e.code == trihelm_protocol::ERR_STEP_UP_REQUIRED,
            _ => false,
        }
    }

    pub fn is_unauthorized(&self) -> bool {
        matches!(self, ClientError::Api { status: 401, .. })
    }

    pub fn message(&self) -> String {
        match self {
            ClientError::Api { error, .. } => error.message.clone(),
            ClientError::Rpc(e) => e.message.clone(),
            other => other.to_string(),
        }
    }
}

impl From<reqwest::Error> for ClientError {
    fn from(e: reqwest::Error) -> Self {
        let mut chain = String::new();
        let mut src = std::error::Error::source(&e);
        while let Some(s) = src {
            chain.push_str(&s.to_string());
            chain.push(' ');
            src = s.source();
        }
        classify_network_error(&e.to_string(), &chain, e.is_timeout(), e.is_connect())
    }
}

fn classify_network_error(
    display: &str,
    source_chain: &str,
    is_timeout: bool,
    is_connect: bool,
) -> ClientError {
    let hay = format!("{display} {source_chain}").to_lowercase();
    if hay.contains("fingerprint mismatch") {
        return ClientError::Tls(
            "отпечаток сертификата не совпадает с сервером: проверьте отпечаток и адрес".into(),
        );
    }
    if hay.contains("certificate")
        || hay.contains("unknown issuer")
        || hay.contains("handshake")
        || hay.contains("peer sent no certificates")
    {
        return ClientError::Tls("не удалось проверить сертификат сервера".into());
    }
    if is_timeout {
        return ClientError::Timeout;
    }
    if is_connect || hay.contains("connection refused") || hay.contains("connect") {
        return ClientError::Transport(
            "не удалось подключиться к серверу: проверьте адрес и доступность агента".into(),
        );
    }
    ClientError::Transport("ошибка сети: проверьте подключение к серверу".into())
}

impl From<serde_json::Error> for ClientError {
    fn from(e: serde_json::Error) -> Self {
        ClientError::Protocol(e.to_string())
    }
}

impl From<RpcError> for ClientError {
    fn from(e: RpcError) -> Self {
        ClientError::Rpc(e)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pin_mismatch_has_friendly_message() {
        let e = classify_network_error(
            "error sending request for url (https://host/api)",
            "client error (Connect) unexpected error: TLS certificate fingerprint mismatch",
            false,
            true,
        );
        assert!(matches!(e, ClientError::Tls(_)), "{e:?}");
        assert!(e.message().contains("отпечаток сертификата"));
        assert!(!e.message().contains("error sending"));
    }

    #[test]
    fn connect_and_timeout_messages() {
        let connect = classify_network_error(
            "error sending request for url (https://host/api)",
            "tcp connect error: Connection refused",
            false,
            true,
        );
        assert!(matches!(connect, ClientError::Transport(_)));
        assert!(connect.message().contains("не удалось подключиться"));
        let timeout = classify_network_error("operation timed out", "", true, false);
        assert!(matches!(timeout, ClientError::Timeout));
    }
}
