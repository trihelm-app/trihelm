//! Onboarding and login: a focused monochrome card, minimal copy, no promotional chrome.

use rune::{Cx, El, ScrollSpec, TextEdit, col, el, row, text};

use crate::app::{AppState, LoginMethod, LoginStage, connect_next, password_next, submit_login};
use crate::motion;
use crate::theme::{self, Palette};
#[cfg(not(target_arch = "wasm32"))]
use crate::ui::pin_input;
use crate::ui::{
    BtnKind, NavIcon, button, button_small_with_icon, button_with_icon, input, muted, segment,
    segmented, small,
};

pub fn view(s: &AppState, cx: &mut Cx<AppState>, p: &Palette) -> El {
    let compact = crate::view::is_compact(cx);
    let mut card = col()
        .key("auth-card")
        .w_full()
        .max_w(500.0)
        .min_h(if compact { 380.0 } else { 440.0 })
        .gap(0.0)
        .px(if compact { 22.0 } else { 36.0 })
        .pt(if compact { 28.0 } else { 44.0 })
        .pb(if compact { 24.0 } else { 40.0 })
        .scroll(ScrollSpec::default());

    card = card.child(
        row()
            .w_full()
            .items_center()
            .gap(10.0)
            .child(el().size(12.0, 12.0).radius(3.0).fill(p.accent))
            .child(
                text("Trihelm".to_string())
                    .font(theme::font(17.0, 650.0))
                    .color(p.text),
            ),
    );
    card = card.child(el().h(26.0));
    let mut body = col().w_full().gap(0.0);

    match s.stage {
        LoginStage::Connect => {
            let continue_label = if s.busy {
                if s.pair_mode {
                    "Сопряжение…"
                } else {
                    "Проверка…"
                }
            } else if s.pair_mode {
                "Сопрячь"
            } else {
                "Продолжить"
            };
            body = body
                .child(
                    text("Подключение".to_string())
                        .font(theme::font(26.0, 600.0))
                        .color(p.text),
                )
                .child(el().h(18.0))
                .child(
                    segmented(p)
                        .self_start()
                        .child(
                            segment("connect-mode", "Пароль и TOTP", !s.pair_mode, p)
                                .key("connect-mode-password")
                                .on_press(|s: &mut AppState| {
                                    if s.busy {
                                        return;
                                    }
                                    s.pair_mode = false;
                                    s.login_error = None;
                                }),
                        )
                        .child(
                            segment("connect-mode", "Код сопряжения", s.pair_mode, p)
                                .key("connect-mode-pair")
                                .on_press(|s: &mut AppState| {
                                    if s.busy {
                                        return;
                                    }
                                    s.pair_mode = true;
                                    s.login_error = None;
                                }),
                        ),
                )
                .child(el().h(14.0));
            #[cfg(target_arch = "wasm32")]
            {
                // The browser opens the client from the agent's own origin and validates TLS
                // with the browser trust store, so there is no address or certificate pin.
                body = body
                    .child(small("Сервер", p))
                    .child(el().h(6.0))
                    .child(small(s.base_url.text.clone(), p).wrap())
                    .child(el().h(8.0))
                    .child(muted(
                        "Подключение к серверу, с которого открыта страница. Сертификат проверяет браузер.",
                        p,
                    ).wrap());
            }
            #[cfg(not(target_arch = "wasm32"))]
            {
                body = body
                    .child(small("Адрес сервера", p))
                    .child(el().h(6.0))
                    .child(
                        input(&s.base_url, p, true)
                            .key("base-url")
                            .label("Адрес сервера")
                            .placeholder("192.0.2.10:9443", p.muted)
                            .on_edit(|s: &mut AppState| &mut s.base_url)
                            .on_submit(|s: &mut AppState, _tx: &mut rune::Tx| connect_next(s)),
                    )
                    .child(el().h(14.0))
                    .child(small("Отпечаток SHA-256", p))
                    .child(el().h(6.0))
                    .child(
                        pin_input(&s.pin, p)
                            .key("pin")
                            .label("Отпечаток SHA-256")
                            .placeholder("64 шестнадцатеричных символа", p.muted)
                            .on_edit(|s: &mut AppState| &mut s.pin)
                            .on_submit(|s: &mut AppState, _tx: &mut rune::Tx| connect_next(s)),
                    );
            }
            if s.pair_mode {
                body = body
                    .child(el().h(14.0))
                    .child(small("Код сопряжения", p))
                    .child(el().h(6.0))
                    .child(
                        input(&s.pair_input, p, true)
                            .key("pair-code")
                            .label("Код сопряжения")
                            .placeholder("XXXX-XXXX-XXXX-XXXX", p.muted)
                            .on_edit(|s: &mut AppState| &mut s.pair_input)
                            .on_submit(|s: &mut AppState, _tx: &mut rune::Tx| connect_next(s)),
                    )
                    .child(el().h(14.0))
                    .child(small("Имя устройства", p))
                    .child(el().h(6.0))
                    .child(
                        input(&s.device_name, p, false)
                            .key("pair-device-name")
                            .label("Имя устройства")
                            .on_edit(|s: &mut AppState| &mut s.device_name)
                            .on_submit(|s: &mut AppState, _tx: &mut rune::Tx| connect_next(s)),
                    );
            }
            if let Some(err) = &s.login_error {
                body = body.child(el().h(14.0)).child(error_banner(err, p));
            }
            body = body.child(el().h(22.0)).child(
                button_with_icon(continue_label, NavIcon::ArrowRight, p, BtnKind::Primary)
                    .key("connect-next")
                    .on_press(|s: &mut AppState| connect_next(s)),
            );
        }
        LoginStage::Password => {
            body = body
                .child(
                    text("Вход".to_string())
                        .font(theme::font(26.0, 600.0))
                        .color(p.text),
                )
                .child(el().h(6.0))
                .child(small(s.base_url.text.clone(), p).wrap())
                .child(el().h(18.0))
                .child(small("Пароль администратора", p))
                .child(el().h(6.0))
                .child(
                    input(&s.password, p, false)
                        .key("password")
                        .label("Пароль администратора")
                        .secure()
                        .placeholder("Пароль", p.muted)
                        .on_edit(|s: &mut AppState| &mut s.password)
                        .on_submit(|s: &mut AppState, _tx: &mut rune::Tx| password_next(s)),
                );
            if let Some(err) = &s.login_error {
                body = body.child(el().h(14.0)).child(error_banner(err, p));
            }
            if s.busy {
                body = body.child(el().h(12.0)).child(muted(
                    if s.restoring {
                        "Проверка сессии…"
                    } else {
                        "Проверка пароля…"
                    },
                    p,
                ));
            }
            #[cfg(target_arch = "wasm32")]
            if s.info.as_ref().is_some_and(|i| i.capabilities.oidc) {
                body = body.child(el().h(14.0)).child(
                    button_with_icon("Войти через SSO", NavIcon::Key, p, BtnKind::Secondary)
                        .key("oidc-login")
                        .on_press(|s: &mut AppState| {
                            if s.busy {
                                return;
                            }
                            crate::net::navigate_path("/api/v1/auth/oidc/login?redirect=/");
                        }),
                );
            }
            body = body.child(el().h(22.0)).child(
                row()
                    .w_full()
                    .items_center()
                    .justify_between()
                    .child(
                        button_small_with_icon(
                            if cfg!(target_arch = "wasm32") {
                                "Код сопряжения"
                            } else {
                                "Назад"
                            },
                            if cfg!(target_arch = "wasm32") {
                                NavIcon::Key
                            } else {
                                NavIcon::ChevronLeft
                            },
                            p,
                            BtnKind::Secondary,
                        )
                        .key("login-back-connect")
                        .on_press(|s: &mut AppState| {
                            if s.busy {
                                return;
                            }
                            s.stage = LoginStage::Connect;
                            s.pair_mode = cfg!(target_arch = "wasm32");
                            s.login_error = None;
                            s.password = TextEdit::new("");
                            s.code = TextEdit::new("");
                        }),
                    )
                    .child(
                        button(
                            if s.busy {
                                "Проверка…"
                            } else {
                                "Далее"
                            },
                            p,
                            BtnKind::Primary,
                        )
                        .key("password-next")
                        .on_press(|s: &mut AppState| password_next(s)),
                    ),
            );
        }
        LoginStage::Totp => {
            let is_recovery = s.method == LoginMethod::Recovery;
            let code_label = if is_recovery {
                "Резервный код"
            } else {
                "Код из приложения"
            };
            body = body
                .child(
                    text("Подтверждение".to_string())
                        .font(theme::font(26.0, 600.0))
                        .color(p.text),
                )
                .child(el().h(8.0))
                .child(small(s.base_url.text.trim().to_string(), p).wrap())
                .child(el().h(18.0))
                .child(
                    row()
                        .w_full()
                        .items_center()
                        .flex_wrap()
                        .gap(10.0)
                        .child(small(code_label, p))
                        .child(el().grow(1.0))
                        .child(
                            button_small_with_icon(
                                if is_recovery {
                                    "Использовать TOTP"
                                } else {
                                    "Резервный код"
                                },
                                NavIcon::Key,
                                p,
                                BtnKind::Secondary,
                            )
                            .key("totp-switch-method")
                            .label(if is_recovery {
                                "Использовать код TOTP"
                            } else {
                                "Использовать резервный код"
                            })
                            .on_press(|s: &mut AppState| {
                                if s.busy {
                                    return;
                                }
                                s.method = if s.method == LoginMethod::Totp {
                                    LoginMethod::Recovery
                                } else {
                                    LoginMethod::Totp
                                };
                                s.code = TextEdit::new("");
                                s.login_error = None;
                            }),
                        ),
                )
                .child(el().h(6.0))
                .child(
                    input(&s.code, p, true)
                        .key("totp-code")
                        .label(code_label)
                        .placeholder(
                            if is_recovery {
                                "XXXX-XXXX-XXXX-XXXX"
                            } else {
                                "000000"
                            },
                            p.muted,
                        )
                        .on_edit(|s: &mut AppState| &mut s.code)
                        .on_submit(|s: &mut AppState, _tx: &mut rune::Tx| submit_login(s)),
                )
                .child(el().h(14.0))
                .child(small("Имя устройства", p))
                .child(el().h(6.0))
                .child(
                    input(&s.device_name, p, false)
                        .key("device-name")
                        .label("Имя устройства")
                        .on_edit(|s: &mut AppState| &mut s.device_name)
                        .on_submit(|s: &mut AppState, _tx: &mut rune::Tx| submit_login(s)),
                );
            if let Some(err) = &s.login_error {
                body = body.child(el().h(14.0)).child(error_banner(err, p));
            }
            body = body.child(el().h(16.0)).child(
                row()
                    .w_full()
                    .items_center()
                    .justify_between()
                    .child(
                        button_small_with_icon(
                            "Назад",
                            NavIcon::ChevronLeft,
                            p,
                            BtnKind::Secondary,
                        )
                        .key("login-back-password")
                        .on_press(|s: &mut AppState| {
                            if s.busy {
                                return;
                            }
                            s.stage = LoginStage::Password;
                            s.login_error = None;
                            s.code = TextEdit::new("");
                        }),
                    )
                    .child(
                        button(if s.busy { "Вход…" } else { "Войти" }, p, BtnKind::Primary)
                            .key("login-submit")
                            .on_press(|s: &mut AppState| submit_login(s)),
                    ),
            );
        }
    }

    if s.busy && s.stage == LoginStage::Connect {
        body = body.child(el().h(12.0)).child(muted(
            if s.pair_mode {
                "Сопряжение устройства…"
            } else {
                "Подключение к серверу…"
            },
            p,
        ));
    }

    card = card.child(
        body.key(format!("auth-body-{:?}", s.stage))
            .transition(motion::soft_swap())
            .transition_motion(motion::SWAP_IN, motion::SWAP_OUT)
            .transition_opacity_motion(motion::SWAP_IN, motion::SWAP_OUT),
    );
    let card = crate::seamless::surface(
        card,
        crate::seamless::SeamlessSpec::card(),
        p.surface,
        p.border,
        1.0,
    );
    col()
        .w_full()
        .h_full()
        .fill(p.sidebar)
        .center()
        .padding(if compact { 10.0 } else { 24.0 })
        .child(card)
}

fn error_banner(err: &str, p: &Palette) -> El {
    row()
        .w_full()
        .items_start()
        .gap(10.0)
        .padding(12.0)
        .radius(12.0)
        .continuous_corners()
        .fill(p.danger.alpha(0.10))
        .child(el().w(3.0).h(24.0).radius(2.0).fill(p.danger))
        .child(
            text(err.to_string())
                .font(theme::font(12.5, 450.0))
                .color(p.danger)
                .wrap()
                .grow(1.0),
        )
}
