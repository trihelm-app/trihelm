//! Platform transport facade. The shared worker in `net_native.rs` talks to either the
//! native `trihelm-client-core` or the browser `web_core` implementation (cookie session,
//! fetch REST, browser WebSocket).

pub use crate::net_types::*;

#[path = "net_native.rs"]
mod imp;
pub use imp::*;

#[cfg(not(target_arch = "wasm32"))]
pub use trihelm_client_core::{default_device_name, normalize_base_url};

#[cfg(target_arch = "wasm32")]
pub use crate::trihelm_client_core::{
    default_device_name, navigate_path, normalize_base_url, web_origin,
};
