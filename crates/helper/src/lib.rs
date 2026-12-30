//! Typed privileged helper client/server for Trihelm.

use std::time::Duration;

pub mod client;
pub mod server;
pub mod update;

pub use client::{HelperClient, HelperError};
pub use server::{HelperServerConfig, listener_from_env_or_bind, serve, serve_with_listener};
pub use trihelm_protocol::{
    HELPER_PROTOCOL_VERSION, HelperEnvelope, HelperRequest, HelperResponse, valid_system_action,
    valid_systemd_unit,
};
pub use update::{PostUpdateArgs, UpdateInstallConfig, install_update, post_update_watch};

/// Maximum JSON request line accepted by the helper (excluding the newline).
/// Larger than `MAX_RULESET_BYTES` so a 256 KiB ruleset still fits after JSON escaping.
pub const MAX_REQUEST_BYTES: usize = 512 * 1024;
/// Maximum JSON response line accepted by the client (excluding the newline).
pub const MAX_RESPONSE_BYTES: usize = 1024 * 1024;
/// Maximum nftables ruleset size accepted by `NftApply`.
pub const MAX_RULESET_BYTES: usize = 256 * 1024;
/// Default client timeout for one call (covers `NftApply` check + apply).
pub const CLIENT_TIMEOUT: Duration = Duration::from_secs(60);
/// Timeout for one helper-spawned command.
pub const COMMAND_TIMEOUT: Duration = Duration::from_secs(20);
/// Maximum concurrent helper connections.
pub const MAX_CONNECTIONS: usize = 8;
