//! Unix-socket client for `trihelm-helper`.

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use serde_json::Value;
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;
use trihelm_protocol::{HELPER_PROTOCOL_VERSION, HelperEnvelope, HelperRequest, HelperResponse};

use crate::{CLIENT_TIMEOUT, MAX_REQUEST_BYTES, MAX_RESPONSE_BYTES};

/// Errors returned by [`HelperClient::call`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum HelperError {
    #[error("trihelm-helper недоступен: {0}")]
    Unavailable(String),
    #[error("trihelm-helper не ответил за отведённое время")]
    Timeout,
    #[error("ошибка протокола trihelm-helper: {0}")]
    Protocol(String),
    #[error("ошибка trihelm-helper: {0}")]
    Remote(String),
}

/// Client that opens a fresh Unix-socket connection for every call.
#[derive(Debug, Clone)]
pub struct HelperClient {
    socket: PathBuf,
    timeout: Duration,
    next_id: Arc<AtomicU64>,
}

impl HelperClient {
    pub fn new(socket: impl Into<PathBuf>) -> Self {
        Self {
            socket: socket.into(),
            timeout: CLIENT_TIMEOUT,
            next_id: Arc::new(AtomicU64::new(1)),
        }
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    pub async fn call(&self, request: HelperRequest) -> Result<Value, HelperError> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let envelope = HelperEnvelope {
            v: HELPER_PROTOCOL_VERSION,
            id,
            request,
        };
        let mut line = serde_json::to_vec(&envelope)
            .map_err(|e| HelperError::Protocol(format!("не удалось сериализовать запрос: {e}")))?;
        if line.len() > MAX_REQUEST_BYTES {
            return Err(HelperError::Protocol(format!(
                "запрос превышает {} КиБ",
                MAX_REQUEST_BYTES / 1024
            )));
        }
        line.push(b'\n');

        let socket = &self.socket;
        let exchange = async {
            let mut stream = UnixStream::connect(socket).await.map_err(|e| {
                HelperError::Unavailable(format!("подключение к {}: {e}", socket.display()))
            })?;
            stream
                .write_all(&line)
                .await
                .map_err(|e| HelperError::Protocol(format!("ошибка записи запроса helper: {e}")))?;
            stream.flush().await.map_err(|e| {
                HelperError::Protocol(format!("ошибка отправки запроса helper: {e}"))
            })?;

            let response_line = read_response_line(&mut stream, MAX_RESPONSE_BYTES).await?;
            let response: HelperResponse = serde_json::from_slice(&response_line)
                .map_err(|e| HelperError::Protocol(format!("некорректный ответ helper: {e}")))?;
            if response.v != HELPER_PROTOCOL_VERSION {
                return Err(HelperError::Protocol(format!(
                    "несовместимая версия протокола helper: {}",
                    response.v
                )));
            }
            if response.id != id {
                return Err(HelperError::Protocol(format!(
                    "id ответа helper не совпадает: ожидался {id}, получен {}",
                    response.id
                )));
            }
            if !response.ok {
                return Err(HelperError::Remote(
                    response
                        .error
                        .unwrap_or_else(|| "helper вернул ошибку без описания".into()),
                ));
            }
            Ok(response.result.unwrap_or(Value::Null))
        };

        match tokio::time::timeout(self.timeout, exchange).await {
            Ok(result) => result,
            Err(_) => Err(HelperError::Timeout),
        }
    }
}

async fn read_response_line(stream: &mut UnixStream, max: usize) -> Result<Vec<u8>, HelperError> {
    let mut line = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        let n = stream
            .read(&mut chunk)
            .await
            .map_err(|e| HelperError::Protocol(format!("ошибка чтения ответа helper: {e}")))?;
        if n == 0 {
            break;
        }
        if let Some(pos) = chunk[..n].iter().position(|&b| b == b'\n') {
            if line.len() + pos > max {
                return Err(HelperError::Protocol(format!(
                    "ответ helper превышает {} КиБ",
                    max / 1024
                )));
            }
            line.extend_from_slice(&chunk[..pos]);
            if line.last() == Some(&b'\r') {
                line.pop();
            }
            return Ok(line);
        }
        if line.len() + n > max {
            return Err(HelperError::Protocol(format!(
                "ответ helper превышает {} КиБ",
                max / 1024
            )));
        }
        line.extend_from_slice(&chunk[..n]);
    }
    if line.is_empty() {
        return Err(HelperError::Protocol(
            "helper закрыл соединение без ответа".into(),
        ));
    }
    if line.last() == Some(&b'\r') {
        line.pop();
    }
    Ok(line)
}
