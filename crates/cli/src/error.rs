//! CLI error type with stable exit codes.

use std::fmt;

use trihelm_client_core::ClientError;
use trihelm_protocol::{ERR_METHOD_NOT_FOUND, ERR_STEP_UP_REQUIRED};

/// A user-facing CLI failure. Exit code 1 = API/network/config error, 2 = bad arguments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CliError {
    pub code: i32,
    pub message: String,
}

impl CliError {
    pub fn new(code: i32, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    pub fn api(message: impl Into<String>) -> Self {
        Self::new(1, message)
    }

    pub fn config(message: impl Into<String>) -> Self {
        Self::new(1, message)
    }

    pub fn usage(message: impl Into<String>) -> Self {
        Self::new(2, message)
    }

    pub fn io(context: &str, err: std::io::Error) -> Self {
        Self::config(format!("{context}: {err}"))
    }

    pub fn from_client(context: &str, err: ClientError) -> Self {
        match &err {
            ClientError::Rpc(rpc) if rpc.code == ERR_STEP_UP_REQUIRED => Self::api(format!(
                "Требуется подтверждение TOTP (step-up) для {context} (код RPC {}); подтвердите операцию свежим кодом TOTP и повторите",
                rpc.code
            )),
            ClientError::Rpc(rpc) if rpc.code == ERR_METHOD_NOT_FOUND => Self::api(format!(
                "Команда недоступна на этом сервере ({context}): {} (код RPC {})",
                rpc.message, rpc.code
            )),
            ClientError::Rpc(rpc) => Self::api(format!("{} (код RPC {})", rpc.message, rpc.code)),
            ClientError::Timeout => Self::api(format!("Таймаут запроса: {context}")),
            _ => Self::api(err.message()),
        }
    }
}

impl fmt::Display for CliError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.message)
    }
}

impl std::error::Error for CliError {}
