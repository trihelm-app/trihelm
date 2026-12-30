//! Shared Trihelm Rune UI for the native desktop client and the web (wasm32) client.

#![forbid(unsafe_code)]

pub mod app;
pub mod connection;
pub mod icons;
pub mod mock;
pub mod motion;
pub mod net;
pub mod net_types;
pub mod screens;
pub mod seamless;
pub mod termtext;
pub mod theme;
pub mod ui;
pub mod view;

#[cfg(target_arch = "wasm32")]
#[path = "web_core.rs"]
pub mod trihelm_client_core;

/// Entry point for the browser build (`wasm32-unknown-unknown`).
#[cfg(target_arch = "wasm32")]
#[wasm_bindgen::prelude::wasm_bindgen(start)]
pub fn start_web() {
    web::start();
}

#[cfg(target_arch = "wasm32")]
mod web;
