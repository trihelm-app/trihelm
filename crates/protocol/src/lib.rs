//! Shared wire types for Trihelm agent, modules and clients.
//!
//! Wire types are shared by the agent, modules, client-core, the privileged helper and
//! tests without pulling in tokio or Rune; crypto is limited to the update manifest check.

pub mod auth;
pub mod backup;
pub mod docker_ops;
pub mod files_ops;
pub mod firewall_ops;
pub mod fleet;
pub mod helper;
pub mod host_users;
pub mod module;
pub mod monitor;
pub mod net_ops;
pub mod notify;
pub mod ops;
pub mod plugin;
pub mod policy;
pub mod proxy;
pub mod rpc;
pub mod services_ops;
pub mod storage_ops;
pub mod terminal;
pub mod tokens;
pub mod tunnel;
pub mod update;

pub use auth::*;
pub use backup::*;
pub use docker_ops::*;
pub use files_ops::*;
pub use firewall_ops::*;
pub use fleet::*;
pub use helper::*;
pub use host_users::*;
pub use module::*;
pub use monitor::*;
pub use net_ops::*;
pub use notify::*;
pub use ops::*;
pub use plugin::*;
pub use policy::*;
pub use proxy::*;
pub use rpc::*;
pub use services_ops::*;
pub use storage_ops::*;
pub use terminal::*;
pub use tokens::*;
pub use tunnel::*;
pub use update::*;

/// Wire protocol version. Breaking changes bump this and the URL/subprotocol prefix.
pub const PROTOCOL_VERSION: u16 = 1;
/// WebSocket subprotocol for the control channel.
pub const RPC_SUBPROTOCOL: &str = "trihelm.rpc.v1";
/// Legacy WebSocket subprotocol still accepted from pre-rename clients.
pub const LEGACY_RPC_SUBPROTOCOL: &str = "panel.rpc.v1";
/// Prefix of the one-time ticket subprotocol sent during WebSocket upgrade.
pub const TICKET_SUBPROTOCOL_PREFIX: &str = "trihelm.ticket.";
/// Legacy ticket prefix accepted during the migration window.
pub const LEGACY_TICKET_SUBPROTOCOL_PREFIX: &str = "panel.ticket.";
/// Default LAN TLS port.
pub const DEFAULT_PORT: u16 = 9443;
/// Loopback-only plain HTTP listener reserved as an OpenTunnel route target.
pub const DEFAULT_LOOPBACK_PORT: u16 = 8787;
/// Separate loopback-only health listener (never routed through a tunnel).
pub const DEFAULT_HEALTH_PORT: u16 = 8788;

/// Current wall-clock time in milliseconds since the Unix epoch.
pub fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Current wall-clock time in seconds since the Unix epoch.
pub fn now_s() -> u64 {
    now_ms() / 1000
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ticket_subprotocol_is_built_from_prefix() {
        assert_eq!(
            format!("{TICKET_SUBPROTOCOL_PREFIX}abc"),
            "trihelm.ticket.abc"
        );
        assert!(RPC_SUBPROTOCOL.starts_with("trihelm.rpc.v"));
    }

    #[test]
    fn now_is_after_2026() {
        // 2026-01-01T00:00:00Z
        assert!(now_s() > 1_767_225_600);
    }
}
