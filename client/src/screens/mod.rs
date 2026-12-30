pub mod docker;
pub mod files;
pub mod host_users;
pub mod logs;
pub mod monitor;
pub mod network;
pub mod onboarding;
pub mod overview;
pub mod packages;
pub mod palette;
mod policies;
pub mod resources;
pub mod security;
pub mod servers;
pub mod services;
pub mod settings;
pub mod terminal;

use rune::{Cx, El};

use crate::app::{AppState, Screen};
use crate::theme::Palette;

pub fn current(s: &AppState, cx: &mut Cx<AppState>, p: &Palette) -> El {
    match s.screen {
        Screen::Overview => overview::view(s, cx, p),
        Screen::Servers => servers::view(s, cx, p),
        Screen::Monitor => monitor::view(s, cx, p),
        Screen::Terminal => terminal::view(s, cx, p),
        Screen::Security => security::view(s, cx, p),
        Screen::Docker => docker::view(s, cx, p),
        Screen::Network => network::view(s, cx, p),
        Screen::Files => files::view(s, cx, p),
        Screen::Services => services::view(s, cx, p),
        Screen::HostUsers => host_users::view(s, cx, p),
        Screen::Policies => policies::view(s, cx, p),
        Screen::Logs => logs::view(s, cx, p),
        Screen::Packages => packages::view(s, cx, p),
        Screen::Resources => resources::view(s, cx, p),
        Screen::Settings => settings::view(s, cx, p),
    }
}
