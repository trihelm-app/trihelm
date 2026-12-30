//! Browser entry point for the Trihelm Rune web client.

use rune::AppSpec;

use crate::{app, view};

const GOLOS_TEXT: &[u8] = include_bytes!("../assets/fonts/GolosText-Variable.ttf");
const JETBRAINS_MONO: &[u8] = include_bytes!("../assets/fonts/JetBrainsMono-Variable.ttf");

pub fn start() {
    rune::run(AppSpec::<app::AppState> {
        fonts: &[GOLOS_TEXT, JETBRAINS_MONO],
        families: ("Golos Text", "JetBrains Mono"),
        setup: Some(app::setup),
        poll: Some(app::poll),
        on_key: Some(app::on_key),
        min_size: Some((960.0, 640.0)),
        ..AppSpec::new("Trihelm", (1280.0, 800.0), app::AppState::new, view::view)
    });
}
