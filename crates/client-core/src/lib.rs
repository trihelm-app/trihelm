//! Trihelm client core: pinned-TLS API client, sessions, JSON-RPC WebSocket,
//! terminal WebSocket, token storage and auto-update verification.
#![allow(deprecated)]

pub mod api;
pub mod error;
pub mod rpc;
pub mod session;
pub mod store;
pub mod terminal;
pub mod tls;
pub mod updater;

pub use api::ApiClient;
pub use error::ClientError;
pub use rpc::{ConnectionState, RpcClient};
pub use session::{LogoutOutcome, Session, default_device_name, normalize_base_url};
pub use store::{StoredTokens, TokenStore};
pub use terminal::{TermEvent, TerminalClient};
