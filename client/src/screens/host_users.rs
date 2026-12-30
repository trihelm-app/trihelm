//! Host OS users/groups screen backed by typed trihelm-helper operations.

use rune::{Cx, El, ScrollSpec, col, el, row, text};

use crate::app::AppState;
use crate::theme::{self, Palette};
use crate::ui::{
    BtnKind, NavIcon, button_small, button_small_with_icon, h1, h2, input, muted, panel, small,
};

pub fn view(s: &AppState, cx: &mut Cx<AppState>, p: &Palette) -> El {
    let (pad_x, pad_y) = crate::view::screen_pad(cx);
    let can_edit = s
        .user
        .as_ref()
        .is_some_and(|u| matches!(u.role.as_str(), "owner" | "admin"));
    let mut content = col().w_full().min_w(0.0).gap(14.0);

    let mut head = row()
        .w_full()
        .items_center()
        .flex_wrap()
        .gap(12.0)
        .child(h1("Пользователи ОС", p))
        .child(el().grow(1.0));
    if s.host_users_loading || s.host_users_busy {
        head = head.child(small(
            if s.host_users_busy {
                "Выполняется…"
            } else {
                "Загрузка…"
            },
            p,
        ));
    }
    head = head.child(
        button_small_with_icon("Обновить", NavIcon::Refresh, p, BtnKind::Secondary)
            .key("host-users-refresh")
            .on_press(|s: &mut AppState| {
                if !s.host_users_loading && !s.host_users_busy {
                    s.request_host_users();
                }
            }),
    );
    content = content.child(head);

    if let Some(err) = &s.host_users_form_error {
        content = content.child(
            panel(p).w_full().min_w(0.0).padding(14.0).child(
                text(format!("Ошибка: {err}"))
                    .font(theme::font(12.0, 400.0))
                    .color(p.danger)
                    .wrap(),
            ),
        );
    }

    if !s.host_users_loaded && s.host_users_loading {
        content = content.child(
            panel(p)
                .w_full()
                .padding(18.0)
                .child(muted("Загружаем пользователей и группы…", p)),
        );
    } else if let Some(err) = &s.host_users_error {
        content = content.child(
            panel(p)
                .w_full()
                .min_w(0.0)
                .gap(8.0)
                .padding(18.0)
                .child(muted(format!("Не удалось получить список: {err}"), p).wrap())
                .child(
                    button_small("Повторить", p, BtnKind::Secondary)
                        .key("host-users-retry")
                        .on_press(|s: &mut AppState| s.request_host_users()),
                ),
        );
    } else if let Some(list) = &s.host_users {
        if !list.available {
            content = content.child(
                panel(p).w_full().min_w(0.0).padding(18.0).child(
                    muted(
                        format!(
                            "Управление пользователями ОС недоступно: {}",
                            list.error.as_deref().unwrap_or("trihelm-helper недоступен")
                        ),
                        p,
                    )
                    .wrap(),
                ),
            );
        } else {
            if !can_edit {
                content = content.child(
                    panel(p)
                        .w_full()
                        .padding(14.0)
                        .child(muted("Просмотр доступен всем; изменение пользователей и групп — только владельцу и администратору (с подтверждением TOTP).", p).wrap()),
                );
            }
            if can_edit {
                if let Some(username) = &s.host_user_edit {
                    content = content.child(
                        panel(p)
                            .w_full()
                            .min_w(0.0)
                            .gap(8.0)
                            .padding(18.0)
                            .child(h2(&format!("Изменить пользователя {username}"), p))
                            .child(small("Оболочка (из /etc/shells)", p))
                            .child(
                                input(&s.host_user_edit_shell, p, true)
                                    .key("host-user-edit-shell")
                                    .label("Оболочка пользователя")
                                    .placeholder("/bin/bash", p.muted)
                                    .on_edit(|s: &mut AppState| &mut s.host_user_edit_shell),
                            )
                            .child(small(
                                "Дополнительные группы через запятую (пусто — очистить)",
                                p,
                            ))
                            .child(
                                input(&s.host_user_edit_groups, p, true)
                                    .key("host-user-edit-groups")
                                    .label("Дополнительные группы")
                                    .placeholder("sudo, docker", p.muted)
                                    .on_edit(|s: &mut AppState| &mut s.host_user_edit_groups),
                            )
                            .child(
                                row()
                                    .w_full()
                                    .items_center()
                                    .flex_wrap()
                                    .gap(8.0)
                                    .child(
                                        button_small(
                                            if s.host_users_busy {
                                                "Сохранение…"
                                            } else {
                                                "Сохранить"
                                            },
                                            p,
                                            BtnKind::Primary,
                                        )
                                        .key("host-user-edit-save")
                                        .disabled(s.host_users_busy)
                                        .on_press(
                                            |s: &mut AppState| {
                                                if !s.host_users_busy
                                                    && s.confirm.is_none()
                                                    && s.step_up.is_none()
                                                {
                                                    s.submit_host_user_edit();
                                                }
                                            },
                                        ),
                                    )
                                    .child(
                                        button_small("Отмена", p, BtnKind::Secondary)
                                            .key("host-user-edit-cancel")
                                            .on_press(|s: &mut AppState| s.cancel_host_user_edit()),
                                    ),
                            ),
                    );
                }
                content = content.child(create_user_panel(s, list, p));
            }

            content = content.child(users_panel(s, p, can_edit));
            content = content.child(groups_panel(s, list, p, can_edit));
        }
    }

    col()
        .w_full()
        .h_full()
        .min_w(0.0)
        .px(pad_x)
        .py(pad_y)
        .scroll(ScrollSpec::default())
        .child(content)
}

fn create_user_panel(
    s: &AppState,
    list: &trihelm_protocol::HostUsersListResponse,
    p: &Palette,
) -> El {
    panel(p)
        .w_full()
        .min_w(0.0)
        .gap(8.0)
        .padding(18.0)
        .child(h2("Новый пользователь", p))
        .child(
            muted(
                "Создаётся обычный пользователь (useradd -m). Пароль не задаётся и вход по паролю остаётся заблокированным до смены пароля в терминале. Shell должен быть из /etc/shells.",
                p,
            )
            .wrap(),
        )
        .child(
            row()
                .w_full()
                .items_end()
                .flex_wrap()
                .gap(8.0)
                .child(
                    col()
                        .grow(1.0)
                        .min_w(150.0)
                        .gap(3.0)
                        .child(small("Имя пользователя", p))
                        .child(
                            input(&s.host_user_new_name, p, true)
                                .key("host-user-new-name")
                                .label("Имя нового пользователя")
                                .placeholder("alice", p.muted)
                                .on_edit(|s: &mut AppState| &mut s.host_user_new_name),
                        ),
                )
                .child(
                    col()
                        .grow(1.0)
                        .min_w(150.0)
                        .gap(3.0)
                        .child(small("Оболочка", p))
                        .child(
                            input(&s.host_user_new_shell, p, true)
                                .key("host-user-new-shell")
                                .label("Оболочка нового пользователя")
                                .placeholder("/bin/bash", p.muted)
                                .on_edit(|s: &mut AppState| &mut s.host_user_new_shell),
                        ),
                )
                .child(
                    col()
                        .grow(1.0)
                        .min_w(150.0)
                        .gap(3.0)
                        .child(small("Доп. группы", p))
                        .child(
                            input(&s.host_user_new_groups, p, true)
                                .key("host-user-new-groups")
                                .label("Дополнительные группы нового пользователя")
                                .placeholder("devs, sudo", p.muted)
                                .on_edit(|s: &mut AppState| &mut s.host_user_new_groups),
                        ),
                )
                .child(
                    button_small(
                        if s.host_users_busy {
                            "Создание…"
                        } else {
                            "Создать"
                        },
                        p,
                        BtnKind::Primary,
                    )
                    .key("host-user-create")
                    .disabled(s.host_users_busy)
                    .on_press(|s: &mut AppState| {
                        if !s.host_users_busy && s.confirm.is_none() && s.step_up.is_none() {
                            s.request_host_user_create();
                        }
                    }),
                ),
        )
        .child(small(format!("Доступные shell: {}", list.shells.join(", ")), p).wrap())
}

fn users_panel(s: &AppState, p: &Palette, can_edit: bool) -> El {
    let mut body = panel(p).w_full().min_w(0.0).gap(0.0).padding(18.0);
    body = body.child(h2("Учётные записи", p)).child(el().h(8.0));
    let Some(list) = &s.host_users else {
        return body;
    };
    for user in &list.users {
        let mut row_el = row()
            .w_full()
            .items_center()
            .flex_wrap()
            .gap(8.0)
            .py(7.0)
            .border_sides([0.0, 0.0, 1.0, 0.0], p.border);
        let mut flags = format!(
            "uid {} · gid {} · {}",
            user.uid, user.gid, user.primary_group
        );
        if !user.groups.is_empty() {
            flags.push_str(&format!(" · группы: {}", user.groups.join(", ")));
        }
        let mut detail = col().grow(1.0).min_w(170.0).gap(1.0).child(
            row()
                .items_center()
                .flex_wrap()
                .gap(6.0)
                .child(
                    text(user.username.clone())
                        .font(theme::font(12.5, 600.0))
                        .color(p.text),
                )
                .child(
                    text(if user.locked {
                        "пароль заблокирован"
                    } else {
                        "пароль активен"
                    })
                    .font(theme::font(11.0, 500.0))
                    .color(if user.locked { p.muted } else { p.ok }),
                )
                .child(if user.system {
                    small("системный", p)
                } else {
                    el()
                })
                .child(if user.protected {
                    small("защищён", p)
                } else {
                    el()
                }),
        );
        detail = detail.child(small(flags, p).wrap()).child(
            text(user.shell.clone())
                .font(theme::mono(11.0, 400.0))
                .color(p.muted)
                .wrap_anywhere(),
        );
        row_el = row_el.child(detail);
        if can_edit && !user.protected {
            let username = user.username.clone();
            let locked = user.locked;
            let lock_label = if locked {
                "Разблокировать"
            } else {
                "Заблокировать"
            };
            let edit_name = user.username.clone();
            let delete_name = user.username.clone();
            row_el = row_el.child(
                button_small(lock_label, p, BtnKind::Secondary)
                    .key(format!("host-user-lock-{}", user.username))
                    .disabled(s.host_users_busy)
                    .on_press(move |s: &mut AppState| {
                        if !s.host_users_busy && s.confirm.is_none() && s.step_up.is_none() {
                            s.request_host_user_lock(&username, !locked);
                        }
                    }),
            );
            row_el = row_el.child(
                button_small("Изменить", p, BtnKind::Secondary)
                    .key(format!("host-user-edit-{}", user.username))
                    .disabled(s.host_users_busy)
                    .on_press(move |s: &mut AppState| {
                        if !s.host_users_busy {
                            s.start_host_user_edit(&edit_name);
                        }
                    }),
            );
            row_el = row_el.child(
                button_small("Удалить", p, BtnKind::DangerOutline)
                    .key(format!("host-user-delete-{}", user.username))
                    .disabled(s.host_users_busy)
                    .on_press(move |s: &mut AppState| {
                        if !s.host_users_busy && s.confirm.is_none() && s.step_up.is_none() {
                            s.request_host_user_delete(&delete_name);
                        }
                    }),
            );
        }
        body = body.child(row_el);
    }
    body
}

fn groups_panel(
    s: &AppState,
    list: &trihelm_protocol::HostUsersListResponse,
    p: &Palette,
    can_edit: bool,
) -> El {
    let mut body = panel(p).w_full().min_w(0.0).gap(0.0).padding(18.0);
    body = body.child(h2("Группы", p)).child(el().h(8.0));
    if can_edit {
        body = body.child(
            row()
                .w_full()
                .items_end()
                .flex_wrap()
                .gap(8.0)
                .pb(8.0)
                .child(
                    col()
                        .grow(1.0)
                        .min_w(160.0)
                        .gap(3.0)
                        .child(small("Новая группа", p))
                        .child(
                            input(&s.host_group_new_name, p, true)
                                .key("host-group-new-name")
                                .label("Имя новой группы")
                                .placeholder("ops", p.muted)
                                .on_edit(|s: &mut AppState| &mut s.host_group_new_name),
                        ),
                )
                .child(
                    button_small(
                        if s.host_users_busy {
                            "Создание…"
                        } else {
                            "Создать группу"
                        },
                        p,
                        BtnKind::Primary,
                    )
                    .key("host-group-create")
                    .disabled(s.host_users_busy)
                    .on_press(|s: &mut AppState| {
                        if !s.host_users_busy && s.confirm.is_none() && s.step_up.is_none() {
                            s.request_host_group_create();
                        }
                    }),
                ),
        );
    }
    for group in &list.groups {
        let members = if group.members.is_empty() {
            "—".to_string()
        } else {
            group.members.join(", ")
        };
        let mut row_el = row()
            .w_full()
            .items_center()
            .flex_wrap()
            .gap(8.0)
            .py(6.0)
            .border_sides([0.0, 0.0, 1.0, 0.0], p.border)
            .child(
                col()
                    .grow(1.0)
                    .min_w(160.0)
                    .gap(1.0)
                    .child(
                        row()
                            .items_center()
                            .gap(6.0)
                            .child(
                                text(group.name.clone())
                                    .font(theme::mono(12.0, 500.0))
                                    .color(p.text),
                            )
                            .child(small(format!("gid {}", group.gid), p))
                            .child(if group.system {
                                small("системная", p)
                            } else {
                                el()
                            }),
                    )
                    .child(small(format!("участники: {members}"), p).wrap()),
            );
        if can_edit && !group.system {
            let name = group.name.clone();
            row_el = row_el.child(
                button_small("Удалить", p, BtnKind::DangerOutline)
                    .key(format!("host-group-delete-{}", group.name))
                    .disabled(s.host_users_busy)
                    .on_press(move |s: &mut AppState| {
                        if !s.host_users_busy && s.confirm.is_none() && s.step_up.is_none() {
                            s.request_host_group_delete(&name);
                        }
                    }),
            );
        }
        body = body.child(row_el);
    }
    body
}
