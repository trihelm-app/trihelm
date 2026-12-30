//! Docker screen: compose projects, containers, detail tabs, logs and stats.

use std::collections::BTreeMap;

use rune::{Color, Cx, El, ScrollSpec, TextEdit, col, el, row, text};
use trihelm_protocol::{
    ComposeProject, ContainerDetail, ContainerMount, ContainerPort, ContainerSummary,
};

use crate::app::{AppState, ConfirmDialog, DockerTab};
use crate::motion;
use crate::net::{NetCmd, PendingAction};
use crate::theme::{self, Palette};
use crate::ui::{
    self, BtnKind, NavIcon, button_small, button_small_with_icon, format_bytes, h1, h2, input, kv,
    muted, panel, plural, rule_row_w, segment, segmented, small,
};

fn option_tab(label: &str, active: bool, p: &Palette) -> El {
    text(label.to_string())
        .font(theme::font(12.0, 500.0))
        .color(if active { p.text } else { p.muted })
        .px(4.0)
        .py(5.0)
        .border_sides(
            [0.0, 0.0, 2.0, 0.0],
            if active { p.accent } else { Color::TRANSPARENT },
        )
        .focusable(true)
        .role("button")
        .label(label.to_string())
        .focus_ring(1.5, -1.5, p.accent)
}

fn parse_since(text: &str) -> Result<Option<u64>, String> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if !trimmed.chars().all(|c| c.is_ascii_digit()) {
        return Err("Укажите время в секундах Unix или оставьте поле пустым.".into());
    }
    trimmed
        .parse::<u64>()
        .map(Some)
        .map_err(|_| "Слишком большое значение времени.".into())
}

fn request_logs_for_id(s: &mut AppState, id: &str) {
    let tail = s.docker_logs_tail;
    let timestamps = s.docker_logs_timestamps;
    let since_text = s.docker_logs_since.text.clone();
    match parse_since(&since_text) {
        Ok(since) => {
            s.docker_logs_since_error = None;
            s.request_docker_logs(id.to_string(), Some(tail), since, Some(timestamps));
        }
        Err(err) => s.docker_logs_since_error = Some(err),
    }
}

fn select_container(s: &mut AppState, id: &str, tab: DockerTab, load_logs: bool) {
    let same = s.docker_selected_id.as_deref() == Some(id);
    if !same {
        s.docker_logs_filter = TextEdit::new("");
        s.docker_logs_since = TextEdit::new("");
        s.docker_logs_since_error = None;
    }
    s.docker_selected_id = Some(id.to_string());
    s.docker_tab = tab;
    if !same {
        s.docker_detail = None;
        s.docker_detail_error = None;
        s.docker_stats = None;
        s.docker_stats_error = None;
        s.docker_logs = None;
        s.docker_logs_loading = false;
    }
    s.request_docker_detail(id.to_string());
    // Stats are lazy: only fetched when the Stats tab is active; switching to Stats loads on demand.
    if tab == DockerTab::Stats {
        s.request_docker_stats(id.to_string());
    }
    if load_logs {
        request_logs_for_id(s, id);
    }
}

fn request_logs_if_needed(s: &mut AppState, id: &str, name: &str) {
    let loaded = s
        .docker_logs
        .as_ref()
        .is_some_and(|(lid, _)| lid == id || lid == name);
    if !loaded && !s.docker_logs_loading {
        request_logs_for_id(s, id);
    }
}

pub fn view(s: &AppState, cx: &mut Cx<AppState>, p: &Palette) -> El {
    let narrow = cx.window_size().0 < 1180.0;
    let compact = crate::view::is_compact(cx);
    let (pad_x, pad_y) = crate::view::screen_pad(cx);
    let mut content = col().w_full().min_w(0.0).gap(0.0);
    content = content.child(
        row()
            .w_full()
            .items_center()
            .flex_wrap()
            .gap(12.0)
            .child(h1("Докер", p))
            .child(
                text(containers_count(s.docker_containers.len()))
                    .font(theme::mono(11.5, 400.0))
                    .color(p.muted),
            )
            .child(el().grow(1.0))
            .child(
                button_small_with_icon("Обновить", NavIcon::Refresh, p, BtnKind::Secondary)
                    .key("docker-refresh")
                    .on_press(|s: &mut AppState| {
                        s.send(NetCmd::DockerList);
                        s.request_compose_list();
                        let selected = s
                            .docker_selected_id
                            .clone()
                            .or_else(|| s.docker_detail.as_ref().map(|d| d.id.clone()));
                        let tab = s.docker_tab;
                        if let Some(id) = selected {
                            s.request_docker_detail(id.clone());
                            s.request_docker_stats(id.clone());
                            if tab == DockerTab::Logs {
                                request_logs_for_id(s, &id);
                            }
                        }
                    }),
            ),
    );
    content = content.child(el().h(10.0));
    if !s.docker_loaded {
        content = content.child(muted("Загружаем контейнеры…", p).py(8.0));
        return screen_scroll(content, compact, pad_x, pad_y);
    }
    if !s.docker_available {
        let msg = s
            .docker_error
            .clone()
            .unwrap_or_else(|| "Docker недоступен. Проверьте службу docker и доступ пользователя admin к /var/run/docker.sock.".into());
        content = content.child(
            row()
                .w_full()
                .items_start()
                .gap(12.0)
                .py(14.0)
                .child(el().w(2.0).h(40.0).fill(p.danger))
                .child(
                    col()
                        .grow(1.0)
                        .gap(8.0)
                        .child(
                            text(msg)
                                .font(theme::font(12.5, 400.0))
                                .color(p.danger)
                                .wrap(),
                        )
                        .child(button_small("Повторить", p, BtnKind::Secondary).on_press(
                            |s: &mut AppState| {
                                s.send(NetCmd::DockerList);
                            },
                        )),
                ),
        );
        return screen_scroll(content, compact, pad_x, pad_y);
    }

    // Containers and selected container inspector
    let detail_open = s.docker_selected_id.is_some();
    let selected = selected_container(s);
    let selected_key = s
        .docker_selected_id
        .clone()
        .or_else(|| s.docker_detail.as_ref().map(|d| d.id.clone()))
        .or_else(|| selected.map(|c| c.id.clone()));
    let detail = s.docker_detail.as_ref().filter(|d| {
        selected_key
            .as_deref()
            .is_some_and(|key| d.id == key || d.name == key)
    });
    if narrow {
        let mut pane = col()
            .key(if detail_open {
                "docker-narrow-detail"
            } else {
                "docker-narrow-list"
            })
            .w_full()
            .gap(0.0)
            .transition(motion::swap())
            .transition_motion(motion::SWAP_IN, motion::SWAP_OUT)
            .transition_opacity_motion(motion::SWAP_IN, motion::SWAP_OUT);
        if detail_open {
            // Master-detail on narrow windows: the inspector replaces the list with a clear
            // way back instead of living below every container.
            pane = pane.child(
                row().w_full().items_center().py(10.0).child(
                    button_small_with_icon("К списку", NavIcon::ChevronLeft, p, BtnKind::Secondary)
                        .key("docker-back")
                        .on_press(|s: &mut AppState| {
                            s.docker_selected_id = None;
                            s.docker_detail = None;
                        }),
                ),
            );
            pane = pane.child(detail_panel(s, selected, detail, p));
        } else {
            // Containers are the daily workspace: on narrow windows they come first and
            // compose projects follow below the list instead of pushing it off screen.
            pane = pane.child(el().h(10.0));
            pane = pane.child(containers_column(s, selected, p, true));
            pane = pane.child(el().h(16.0));
            pane = pane.child(compose_section(s, p, narrow));
            pane = pane.child(el().h(16.0));
            pane = pane.child(stack_catalog_section(s, p));
        }
        content = content.child(pane);
    } else {
        content = content.child(compose_section(s, p, narrow));
        content = content.child(el().h(16.0));
        content = content.child(stack_catalog_section(s, p));
        let mut columns = row()
            .key("docker-columns")
            .w_full()
            .items_start()
            .gap(16.0)
            .pt(16.0);
        columns = columns.child(containers_column(s, selected, p, false));
        columns = columns.child(detail_panel(s, selected, detail, p));
        content = content.child(columns);
    }

    // Compose command output below the working area.
    if let Some((message, output)) = &s.docker_compose_output {
        content = content.child(compose_output_panel(message, output, p));
    }
    screen_scroll(content, compact, pad_x, pad_y)
}

fn stack_catalog_section(s: &AppState, p: &Palette) -> El {
    let section = col()
        .key("stack-catalog-section")
        .w_full()
        .gap(0.0)
        .child(
            row()
                .w_full()
                .items_center()
                .flex_wrap()
                .gap(10.0)
                .child(h2("Каталог стеков", p))
                .child(el().grow(1.0))
                .child(
                    button_small_with_icon("Обновить", NavIcon::Refresh, p, BtnKind::Secondary)
                        .key("stack-catalog-refresh")
                        .on_press(|s: &mut AppState| {
                            s.stack_catalog_error = None;
                            s.send(NetCmd::StackCatalogRefresh);
                        }),
                ),
        )
        .child(el().h(6.0))
        .child(
            muted(
                "Готовые compose-стеки и управляемые стеки из шаблона, compose YAML или Git (RPC docker.stack.deploy). Развёртывание требует подтверждения TOTP.",
                p,
            )
            .wrap(),
        )
        .child(el().h(10.0));
    let mut body = panel(p).w_full().gap(8.0).padding(18.0);
    if !s.stack_catalog_loaded {
        body = body.child(muted("Загружаем каталог…", p));
    } else if let Some(err) = &s.stack_catalog_error {
        body = body.child(muted(format!("Каталог недоступен: {err}"), p).wrap());
    } else {
        if s.stack_templates.is_empty() {
            body = body.child(muted("Шаблоны не загружены.", p));
        }
        for tpl in &s.stack_templates {
            let id = tpl.id.clone();
            let project = tpl.default_project.clone();
            body = body.child(
                row()
                    .w_full()
                    .items_center()
                    .flex_wrap()
                    .gap(10.0)
                    .py(6.0)
                    .child(
                        col()
                            .grow(1.0)
                            .min_w(0.0)
                            .gap(2.0)
                            .child(
                                text(tpl.title.clone())
                                    .font(theme::font(13.5, 600.0))
                                    .color(p.text),
                            )
                            .child(muted(tpl.description.clone(), p).wrap()),
                    )
                    .child(
                        button_small(
                            if s.docker_compose_busy {
                                "Развёртывание…"
                            } else {
                                "Развернуть"
                            },
                            p,
                            BtnKind::Secondary,
                        )
                        .key(format!("stack-deploy-{}", tpl.id))
                        .on_press(move |s: &mut AppState| {
                            if s.confirm.is_none() && s.step_up.is_none() {
                                s.deploy_stack_template(&id, &project);
                            }
                        }),
                    ),
            );
        }
        let git_inputs = row()
            .w_full()
            .items_end()
            .flex_wrap()
            .gap(8.0)
            .child(
                col()
                    .grow(1.0)
                    .min_w(130.0)
                    .gap(3.0)
                    .child(small("Проект", p))
                    .child(
                        input(&s.stack_git_project, p, true)
                            .key("stack-git-project")
                            .label("Имя проекта")
                            .placeholder("my-app", p.muted)
                            .on_edit(|s: &mut AppState| &mut s.stack_git_project),
                    ),
            )
            .child(
                col()
                    .grow(2.0)
                    .min_w(180.0)
                    .gap(3.0)
                    .child(small("Git URL", p))
                    .child(
                        input(&s.stack_git_url, p, true)
                            .key("stack-git-url")
                            .label("Git URL")
                            .placeholder("https://github.com/org/repo.git", p.muted)
                            .on_edit(|s: &mut AppState| &mut s.stack_git_url),
                    ),
            )
            .child(
                col()
                    .grow(1.0)
                    .min_w(100.0)
                    .gap(3.0)
                    .child(small("Ветка/тег", p))
                    .child(
                        input(&s.stack_git_ref, p, true)
                            .key("stack-git-ref")
                            .label("Ветка или тег")
                            .placeholder("main", p.muted)
                            .on_edit(|s: &mut AppState| &mut s.stack_git_ref),
                    ),
            )
            .child(
                col()
                    .grow(1.0)
                    .min_w(130.0)
                    .gap(3.0)
                    .child(small("compose путь", p))
                    .child(
                        input(&s.stack_git_path, p, true)
                            .key("stack-git-path")
                            .label("Путь к compose-файлу в репозитории")
                            .placeholder("deploy/compose.yaml", p.muted)
                            .on_edit(|s: &mut AppState| &mut s.stack_git_path),
                    ),
            )
            .child(
                col()
                    .grow(2.0)
                    .min_w(180.0)
                    .gap(3.0)
                    .child(small("ENV (KEY=VALUE;...)", p))
                    .child(
                        input(&s.stack_git_env, p, true)
                            .key("stack-git-env")
                            .label("Переменные окружения .env")
                            .placeholder("TZ=UTC;APP_KEY=...", p.muted)
                            .on_edit(|s: &mut AppState| &mut s.stack_git_env),
                    ),
            )
            .child(
                button_small(
                    if s.docker_compose_busy {
                        "Развёртывание…"
                    } else {
                        "Развернуть из Git"
                    },
                    p,
                    BtnKind::Secondary,
                )
                .key("stack-git-deploy")
                .on_press(|s: &mut AppState| {
                    if s.confirm.is_none() && s.step_up.is_none() {
                        s.deploy_git_stack();
                    }
                }),
            );
        body = body
            .child(el().h(4.0))
            .child(small("Git-стек (клонирование и redeploy)", p))
            .child(git_inputs);
        if !s.stacks.is_empty() {
            body = body.child(el().h(4.0)).child(small("Управляемые стеки", p));
            for st in &s.stacks {
                let can_redeploy = matches!(st.source.as_str(), "template" | "git");
                let stack = st.clone();
                body = body.child(
                    row()
                        .w_full()
                        .items_center()
                        .flex_wrap()
                        .gap(8.0)
                        .py(4.0)
                        .child(
                            text(format!("{} ({})", st.project, st.source))
                                .font(theme::mono(11.5, 400.0))
                                .color(p.text)
                                .grow(1.0),
                        )
                        .child(if can_redeploy {
                            button_small("Обновить", p, BtnKind::Secondary)
                                .key(format!("stack-redeploy-{}", st.project))
                                .on_press(move |s: &mut AppState| {
                                    if !s.docker_compose_busy
                                        && s.confirm.is_none()
                                        && s.step_up.is_none()
                                    {
                                        s.redeploy_stack(&stack);
                                    }
                                })
                        } else {
                            small("inline compose", p)
                        }),
                );
            }
        }
    }
    section.child(body)
}

fn screen_scroll(content: El, compact: bool, pad_x: f32, pad_y: f32) -> El {
    let _ = compact;
    col()
        .w_full()
        .h_full()
        .min_w(0.0)
        .px(pad_x)
        .py(pad_y)
        .scroll(ScrollSpec::default())
        .child(content)
}

fn compose_section(s: &AppState, p: &Palette, narrow: bool) -> El {
    let mut section = col().key("compose-section").w_full().gap(0.0);
    let mut head = row()
        .key("compose-head")
        .w_full()
        .items_center()
        .gap(10.0)
        .pt(2.0)
        .pb(8.0)
        .child(h2("Compose-проекты", p));
    if s.docker_projects_loaded {
        head = head.child(
            text(plural(
                s.docker_projects.len(),
                "проект",
                "проекта",
                "проектов",
            ))
            .font(theme::mono(11.0, 400.0))
            .color(p.muted),
        );
    }
    head = head.child(el().grow(1.0));
    if s.docker_compose_busy {
        head = head.child(
            text("Выполняется действие…".to_string())
                .font(theme::font(12.0, 500.0))
                .color(p.muted),
        );
    }
    section = section.child(head);
    if let Some(err) = &s.docker_projects_error {
        section = section.child(
            row()
                .key("compose-error")
                .w_full()
                .items_start()
                .gap(12.0)
                .py(10.0)
                .child(el().w(2.0).h(34.0).fill(p.danger))
                .child(
                    col()
                        .grow(1.0)
                        .gap(6.0)
                        .child(
                            text(format!(
                                "Не удалось получить список compose-проектов: {err}"
                            ))
                            .font(theme::font(12.5, 400.0))
                            .color(p.danger)
                            .wrap(),
                        )
                        .child(button_small("Повторить", p, BtnKind::Secondary).on_press(
                            |s: &mut AppState| {
                                s.request_compose_list();
                            },
                        )),
                ),
        );
    }
    if !s.docker_projects_loaded && s.docker_projects_error.is_none() {
        section = section.child(
            muted("Загружаем compose-проекты…", p)
                .key("compose-loading")
                .py(8.0),
        );
    } else if s.docker_projects.is_empty() && s.docker_projects_error.is_none() {
        section = section.child(
            muted(
                "Compose-проекты не найдены. Запустите проект через docker compose или проверьте, что Docker Compose установлен.",
                p,
            )
            .key("compose-empty")
            .wrap()
            .py(8.0),
        );
    }
    for project in &s.docker_projects {
        section = section.child(compose_project_row(
            project,
            s.docker_compose_busy,
            p,
            narrow,
        ));
    }
    section
}

fn compose_project_row(project: &ComposeProject, busy: bool, p: &Palette, _narrow: bool) -> El {
    let (status_label, status_color) = compose_state(project, p);
    let meta = project_meta(project);
    let name = project.name.clone();
    let status = text(status_label)
        .font(theme::font(11.5, 450.0))
        .color(status_color);
    let running = project.running > 0;
    let mut actions = row().w_full().items_center().gap(6.0).flex_wrap();
    // Only the actions relevant to the current project state; "Поднять" and "Запуск" were
    // near-duplicates and all seven buttons pushed the container list below the fold.
    let action_specs: Vec<(&str, &str, bool)> = if running {
        vec![
            ("restart", "Перезапуск", true),
            ("stop", "Стоп", true),
            ("pull", "Обновить образы", false),
            ("build", "Сборка", false),
            ("down", "Удалить", true),
        ]
    } else {
        vec![
            ("up", "Поднять", false),
            ("build", "Сборка", false),
            ("down", "Удалить", true),
        ]
    };
    for (action, label, confirm) in action_specs {
        let project_press = name.clone();
        let action_press = action.to_string();
        let kind = if action == "up" && !running {
            BtnKind::Primary
        } else if action == "stop" || action == "down" {
            BtnKind::DangerOutline
        } else {
            BtnKind::Secondary
        };
        let icon = match action {
            "up" | "start" => NavIcon::Play,
            "restart" | "build" => NavIcon::Refresh,
            "stop" => NavIcon::Stop,
            "pull" => NavIcon::Download,
            _ => NavIcon::Trash,
        };
        if action == "down" {
            actions = actions.child(el().w(1.0).h(18.0).fill(p.border_strong).mx(2.0));
        }
        let mut btn = button_small_with_icon(label, icon, p, kind)
            .key(format!("compose-{action}-{}", project.name))
            .disabled(busy);
        if confirm {
            btn = btn.on_press(move |s: &mut AppState| {
                if s.docker_compose_busy {
                    return;
                }
                let project = project_press.clone();
                let action = action_press.clone();
                let (title, message, confirm_label, danger) = compose_confirm(&project, &action);
                s.confirm = Some(ConfirmDialog {
                    title,
                    message,
                    confirm_label,
                    action: PendingAction::ComposeAction { project, action },
                    danger,
                });
            });
        } else {
            btn = btn.on_press(move |s: &mut AppState| {
                if s.docker_compose_busy {
                    return;
                }
                s.docker_compose_busy = true;
                s.docker_compose_output = None;
                s.send(NetCmd::ComposeAction {
                    project: project_press.clone(),
                    action: action_press.clone(),
                });
            });
        }
        actions = actions.child(btn);
    }
    let info = row().w_full().min_w(0.0).items_start().gap(10.0).child(
        col()
            .grow(1.0)
            .min_w(0.0)
            .gap(3.0)
            .child(
                row()
                    .w_full()
                    .items_center()
                    .gap(9.0)
                    .child(
                        text(name)
                            .font(theme::font(13.5, 600.0))
                            .color(p.text)
                            .truncate(),
                    )
                    .child(status),
            )
            .child(
                text(meta)
                    .font(theme::mono(11.0, 400.0))
                    .color(p.muted)
                    .wrap_anywhere(),
            ),
    );
    col()
        .key(format!("compose-project-{}", project.name))
        .w_full()
        .gap(8.0)
        .padding(12.0)
        .fill(p.surface)
        .border(1.0, p.border)
        .radius(16.0)
        .continuous_corners()
        .child(info)
        .child(
            row()
                .w_full()
                .items_center()
                .gap(6.0)
                .padding(3.0)
                .fill(p.surface_alt)
                .border(1.0, p.border)
                .radius(12.0)
                .continuous_corners()
                .child(actions),
        )
}

fn compose_confirm(project: &str, action: &str) -> (String, String, String, bool) {
    match action {
        "down" => (
            format!("Остановить и удалить проект «{project}»?"),
            "Контейнеры проекта будут остановлены и удалены. Тома и образы останутся.".into(),
            "Удалить".into(),
            true,
        ),
        "stop" => (
            format!("Остановить проект «{project}»?"),
            "Контейнеры проекта будут остановлены. Запустить их можно будет снова.".into(),
            "Остановить".into(),
            true,
        ),
        _ => (
            format!("Перезапустить проект «{project}»?"),
            "Все контейнеры проекта будут перезапущены, кратковременный простой неизбежен.".into(),
            "Перезапустить".into(),
            false,
        ),
    }
}

fn compose_state(project: &ComposeProject, p: &Palette) -> (String, Color) {
    let base = project.status.split('(').next().unwrap_or("").trim();
    let (label, color) = match base {
        "running" => ("работает", p.text),
        "exited" => ("остановлен", p.muted),
        "paused" => ("пауза", p.warn),
        "restarting" => ("перезапуск", p.warn),
        "created" => ("создан", p.muted),
        "dead" => ("ошибка", p.danger),
        "" => ("неизвестно", p.muted),
        _ => (base, p.muted),
    };
    let text_label = if project.total > 0 {
        format!("{label}, {} из {}", project.running, project.total)
    } else {
        label.to_string()
    };
    (text_label, color)
}

fn project_meta(project: &ComposeProject) -> String {
    let mut parts = Vec::new();
    if let Some(dir) = &project.working_dir
        && !dir.trim().is_empty()
    {
        parts.push(dir.trim().to_string());
    }
    if !project.config_files.is_empty() {
        parts.push(project.config_files.join(", "));
    }
    if parts.is_empty() {
        "Каталог и compose-файл не указаны".into()
    } else {
        parts.join(" · ")
    }
}

fn compose_output_panel(message: &str, output: &str, p: &Palette) -> El {
    let mut box_el = panel(p)
        .key("compose-output")
        .w_full()
        .gap(8.0)
        .padding(14.0)
        .transition(motion::swap())
        .transition_motion(motion::SWAP_IN, motion::SWAP_OUT)
        .transition_opacity_motion(motion::SWAP_IN, motion::SWAP_OUT);
    box_el = box_el.child(
        row()
            .w_full()
            .items_center()
            .gap(10.0)
            .child(
                text("Результат compose".to_string())
                    .font(theme::font(13.0, 600.0))
                    .color(p.text),
            )
            .child(
                text(message.to_string())
                    .font(theme::font(12.5, 400.0))
                    .color(p.muted)
                    .grow(1.0)
                    .min_w(0.0)
                    .truncate(),
            )
            .child(
                button_small("Закрыть", p, BtnKind::Secondary)
                    .key("compose-output-close")
                    .on_press(|s: &mut AppState| {
                        s.docker_compose_output = None;
                    }),
            ),
    );
    if !output.trim().is_empty() {
        box_el = box_el.child(
            col()
                .w_full()
                .h(88.0)
                .scroll(ScrollSpec::default())
                .fill(p.surface_alt)
                .border(1.0, p.border)
                .radius(12.0)
                .continuous_corners()
                .px(12.0)
                .py(9.0)
                .child(
                    text(output.to_string())
                        .font(theme::mono(11.0, 400.0))
                        .color(p.text)
                        .wrap_anywhere(),
                ),
        );
    }
    box_el
}

fn selected_container(s: &AppState) -> Option<&ContainerSummary> {
    if let Some(id) = &s.docker_selected_id
        && let Some(found) = s
            .docker_containers
            .iter()
            .find(|c| c.id == *id || c.name == *id)
    {
        return Some(found);
    }
    if let Some(detail) = &s.docker_detail
        && let Some(found) = s
            .docker_containers
            .iter()
            .find(|c| c.id == detail.id || c.name == detail.name)
    {
        return Some(found);
    }
    None
}

struct ContainerGroup<'a> {
    project: Option<&'a str>,
    containers: Vec<&'a ContainerSummary>,
}

fn container_matches(c: &ContainerSummary, query: &str) -> bool {
    query.is_empty()
        || c.name.to_lowercase().contains(query)
        || c.image.to_lowercase().contains(query)
        || c.state.to_lowercase().contains(query)
        || state_label(&c.state).contains(query)
        || c.project
            .as_deref()
            .is_some_and(|p| p.to_lowercase().contains(query))
        || c.service
            .as_deref()
            .is_some_and(|s| s.to_lowercase().contains(query))
}

fn group_containers<'a>(
    containers: &'a [ContainerSummary],
    query: &str,
) -> Vec<ContainerGroup<'a>> {
    let query = query.trim().to_lowercase();
    let mut projects: BTreeMap<&str, Vec<&ContainerSummary>> = BTreeMap::new();
    let mut standalone = Vec::new();
    for c in containers.iter().filter(|c| container_matches(c, &query)) {
        let project = c
            .project
            .as_deref()
            .map(str::trim)
            .filter(|p| !p.is_empty());
        match project {
            Some(project) => projects.entry(project).or_default().push(c),
            None => standalone.push(c),
        }
    }
    let mut groups: Vec<ContainerGroup<'a>> = projects
        .into_iter()
        .map(|(project, containers)| ContainerGroup {
            project: Some(project),
            containers,
        })
        .collect();
    if !standalone.is_empty() {
        groups.push(ContainerGroup {
            project: None,
            containers: standalone,
        });
    }
    groups
}

fn containers_column(
    s: &AppState,
    selected: Option<&ContainerSummary>,
    p: &Palette,
    full_width: bool,
) -> El {
    let query = s.docker_filter.text.trim().to_lowercase();
    let groups = group_containers(&s.docker_containers, &query);
    let visible_count: usize = groups.iter().map(|g| g.containers.len()).sum();
    let mut column = panel(p)
        .key("containers-column")
        .min_w(0.0)
        .gap(0.0)
        .padding(12.0);
    column = if full_width {
        column.w_full()
    } else {
        column.w(356.0)
    };
    column = column.child(
        row()
            .key("containers-head")
            .w_full()
            .items_center()
            .gap(10.0)
            .pb(10.0)
            .child(h2("Контейнеры", p))
            .child(
                text(if query.is_empty() {
                    containers_count(s.docker_containers.len())
                } else {
                    format!("{} из {}", visible_count, s.docker_containers.len())
                })
                .font(theme::mono(11.0, 400.0))
                .color(p.muted),
            ),
    );
    let mut filter_row = row().w_full().items_center().gap(8.0).pb(10.0).child(
        row()
            .items_center()
            .gap(8.0)
            .h(36.0)
            .pl(12.0)
            .pr(4.0)
            .fill(p.surface_alt)
            .border(1.0, p.border_strong)
            .radius(10.0)
            .continuous_corners()
            .focus_within_ring(2.0, -2.0, p.accent)
            .grow(1.0)
            .min_w(0.0)
            .child(ui::glyph(NavIcon::Search, p.muted, 15.0))
            .child(
                rune::text_input(&s.docker_filter, theme::font(12.5, 400.0))
                    .single_line()
                    .key("docker-container-filter")
                    .label("Поиск контейнеров")
                    .h(30.0)
                    .px(0.0)
                    .py(3.0)
                    .fill(Color::TRANSPARENT)
                    .border(0.0, Color::TRANSPARENT)
                    .focus_ring(0.0, 0.0, Color::TRANSPARENT)
                    .color(p.text)
                    .placeholder("Поиск: имя, образ, проект, состояние", p.muted)
                    .grow(1.0)
                    .min_w(0.0)
                    .on_edit(|s: &mut AppState| &mut s.docker_filter),
            ),
    );
    if !s.docker_filter.text.is_empty() {
        filter_row = filter_row.child(
            button_small("Сбросить", p, BtnKind::Secondary)
                .key("docker-container-filter-clear")
                .on_press(|s: &mut AppState| {
                    s.docker_filter = TextEdit::new("");
                }),
        );
    }
    column = column.child(filter_row);
    if s.docker_containers.is_empty() {
        column = column.child(
            muted(
                "Контейнеров нет. Запустите контейнер через терминал или Docker Compose.",
                p,
            )
            .key("containers-empty")
            .wrap()
            .py(8.0),
        );
        return column;
    }
    if groups.is_empty() {
        column = column.child(
            muted("По фильтру ничего не найдено.", p)
                .key("containers-no-match")
                .wrap()
                .py(8.0),
        );
        return column;
    }
    for group in groups {
        column = column.child(container_group_header(
            group.project,
            group.containers.len(),
            p,
        ));
        for c in group.containers {
            let selected_row = selected.is_some_and(|sel| sel.id == c.id);
            column = column.child(container_row(c, selected_row, p));
        }
    }
    column
}

fn container_group_header(project: Option<&str>, count: usize, p: &Palette) -> El {
    let (key, label, color) = match project {
        Some(project) => (
            format!("docker-group-{project}"),
            project.to_string(),
            p.text,
        ),
        None => (
            "docker-group-standalone".to_string(),
            "Без compose-проекта".to_string(),
            p.muted,
        ),
    };
    row()
        .key(key)
        .w_full()
        .items_center()
        .gap(8.0)
        .pt(12.0)
        .pb(5.0)
        .child(
            text(label)
                .font(theme::font(11.5, 500.0))
                .color(color)
                .grow(1.0)
                .min_w(0.0)
                .truncate(),
        )
        .child(
            text(containers_count(count))
                .font(theme::mono(10.5, 400.0))
                .color(p.muted),
        )
}

fn container_state_color(state: &str, p: &Palette) -> Color {
    match state {
        "restarting" | "dead" => p.danger,
        "paused" => p.warn,
        _ => p.muted,
    }
}

fn container_actions(id: &str, name: &str, running: bool, p: &Palette, compact: bool) -> El {
    let mut actions = row().items_center().gap(6.0);
    let stop_key = if compact {
        format!("docker-row-stop-{id}")
    } else {
        format!("docker-stop-{id}")
    };
    let restart_key = format!("docker-restart-{id}");
    let start_key = if compact {
        format!("docker-row-start-{id}")
    } else {
        format!("docker-start-{id}")
    };
    if running {
        let stop_id = id.to_string();
        let stop_name = name.to_string();
        actions = actions.child(
            button_small_with_icon("Стоп", NavIcon::Stop, p, BtnKind::DangerOutline)
                .key(stop_key)
                .label(format!("Стоп: остановить контейнер {name}"))
                .on_press(move |s: &mut AppState| {
                    s.confirm = Some(ConfirmDialog {
                        title: format!("Остановить контейнер «{stop_name}»?"),
                        message: "Контейнер и его процессы будут остановлены. Запустить его можно будет снова в любой момент.".into(),
                        confirm_label: "Остановить".into(),
                        action: PendingAction::DockerAction {
                            id: stop_id.clone(),
                            name: stop_name.clone(),
                            action: "stop".into(),
                        },
                        danger: true,
                    });
                }),
        );
        if !compact {
            let restart_id = id.to_string();
            let restart_name = name.to_string();
            actions = actions.child(
                button_small_with_icon("Перезапуск", NavIcon::Refresh, p, BtnKind::Secondary)
                    .key(restart_key)
                    .label(format!("Перезапуск: перезапустить контейнер {name}"))
                    .on_press(move |s: &mut AppState| {
                        s.confirm = Some(ConfirmDialog {
                            title: format!("Перезапустить контейнер «{restart_name}»?"),
                            message: "Контейнер будет остановлен и запущен заново, кратковременный простой неизбежен.".into(),
                            confirm_label: "Перезапустить".into(),
                            action: PendingAction::DockerAction {
                                id: restart_id.clone(),
                                name: restart_name.clone(),
                                action: "restart".into(),
                            },
                            danger: false,
                        });
                    }),
            );
        }
    } else {
        let start_id = id.to_string();
        actions = actions.child(
            button_small_with_icon("Запуск", NavIcon::Play, p, BtnKind::Primary)
                .key(start_key)
                .label(format!("Запуск: запустить контейнер {name}"))
                .on_press(move |s: &mut AppState| {
                    s.send(NetCmd::DockerAction {
                        id: start_id.clone(),
                        action: "start".into(),
                    });
                }),
        );
    }
    actions
}

fn container_row(c: &ContainerSummary, selected: bool, p: &Palette) -> El {
    let id = c.id.clone();
    let service_note = c
        .service
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .map(|s| format!(", служба {s}"))
        .unwrap_or_default();
    let a11y = format!(
        "Открыть контейнер {}, состояние {}, образ {}{}{}",
        c.name,
        state_label(&c.state),
        c.image,
        service_note,
        if c.ports.is_empty() {
            String::new()
        } else {
            format!(", порты {}", c.ports)
        }
    );
    let mut left = col()
        .key(format!("docker-container-{}", c.id))
        .grow(1.0)
        .min_w(0.0)
        .gap(1.0)
        .py(8.0)
        .px(6.0)
        .radius(8.0)
        .continuous_corners()
        .hover(p.surface_alt)
        .focusable(true)
        .role("button")
        .label(a11y)
        .focus_ring(1.5, -1.5, p.accent)
        .on_press(move |s: &mut AppState| {
            select_container(s, &id, DockerTab::Overview, false);
        })
        .child(
            row().w_full().items_center().gap(9.0).child(
                text(c.name.clone())
                    .font(theme::font(13.0, 550.0))
                    .color(p.text)
                    .grow(1.0)
                    .min_w(0.0)
                    .truncate(),
            ),
        )
        .child(
            row()
                .w_full()
                .items_center()
                .gap(6.0)
                .child(
                    text(state_label(&c.state).to_string())
                        .font(theme::font(11.5, 450.0))
                        .color(container_state_color(&c.state, p)),
                )
                .child(
                    text(c.image.clone())
                        .font(theme::mono(10.5, 400.0))
                        .color(p.muted)
                        .grow(1.0)
                        .min_w(0.0)
                        .truncate(),
                ),
        );
    if !c.ports.is_empty() {
        left = left.child(
            text(c.ports.replace("->", "→"))
                .key(format!("docker-ports-line-{}", c.id))
                .font(theme::mono(10.5, 400.0))
                .color(p.muted)
                .truncate(),
        );
    }
    let running = c.state == "running";
    let actions = container_actions(&c.id, &c.name, running, p, true);
    let mut row_el = row()
        .key(format!("docker-row-{}", c.id))
        .w_full()
        .items_center()
        .gap(6.0)
        .radius(10.0)
        .continuous_corners();
    if selected {
        row_el = row_el.fill(p.surface_alt).border(1.0, p.border);
    }
    row_el.child(left).child(actions)
}

#[allow(clippy::too_many_arguments)]
fn detail_panel(
    s: &AppState,
    selected: Option<&ContainerSummary>,
    detail: Option<&ContainerDetail>,
    p: &Palette,
) -> El {
    let mut panel = panel(p)
        .key("docker-detail-panel")
        .grow(1.0)
        .min_w(0.0)
        .gap(0.0)
        .padding(18.0);
    let Some(summary) = selected else {
        if detail.is_none() {
            return panel.child(
                muted(
                    "Выберите контейнер в списке, чтобы открыть детали, логи и статистику.",
                    p,
                )
                .wrap()
                .py(12.0),
            );
        }
        return panel.child(muted("Выберите контейнер в списке.", p).py(12.0));
    };
    let id = summary.id.clone();
    let name = summary.name.clone();
    let running = summary.state == "running";
    let shown_name = detail
        .map(|d| d.name.clone())
        .unwrap_or_else(|| name.clone());
    let shown_id = detail.map(|d| d.id.clone()).unwrap_or_else(|| id.clone());
    let short_id: String = shown_id.chars().take(12).collect();
    let state_for_header = detail
        .map(|d| d.state.as_str())
        .unwrap_or(summary.state.as_str());
    let status_for_header = detail
        .map(|d| d.status.as_str())
        .unwrap_or(summary.status.as_str());
    let refresh_id = id.clone();
    panel = panel.child(
        row()
            .key("docker-detail-head")
            .w_full()
            .items_center()
            .gap(10.0)
            .child(
                col()
                    .grow(1.0)
                    .min_w(0.0)
                    .gap(1.0)
                    .child(
                        text(shown_name)
                            .font(theme::font(15.0, 600.0))
                            .color(p.text)
                            .truncate(),
                    )
                    .child(text(short_id).font(theme::mono(11.0, 400.0)).color(p.muted)),
            )
            .child(
                button_small_with_icon("Обновить", NavIcon::Refresh, p, BtnKind::Secondary)
                    .key("docker-detail-refresh")
                    .on_press(move |s: &mut AppState| {
                        s.request_docker_detail(refresh_id.clone());
                        s.request_docker_stats(refresh_id.clone());
                        if s.docker_tab == DockerTab::Logs {
                            request_logs_for_id(s, &refresh_id);
                        }
                    }),
            ),
    );
    let detail_state_color = container_state_color(state_for_header, p);
    panel = panel.child(
        row()
            .w_full()
            .items_center()
            .gap(10.0)
            .pt(8.0)
            .child(
                text(format!(
                    "{} · {}",
                    state_label(state_for_header),
                    status_for_header
                ))
                .font(theme::font(12.0, 450.0))
                .color(detail_state_color)
                .grow(1.0)
                .min_w(0.0)
                .truncate(),
            )
            .child(container_actions(&id, &name, running, p, false)),
    );
    let mut tabs = segmented(p);
    for (label, kind) in [
        ("Обзор", DockerTab::Overview),
        ("Порты", DockerTab::Ports),
        ("Монтирования", DockerTab::Mounts),
        ("Сети", DockerTab::Networks),
        ("Логи", DockerTab::Logs),
        ("Статистика", DockerTab::Stats),
    ] {
        let tab_id = id.clone();
        let tab_name = name.clone();
        let active = s.docker_tab == kind;
        tabs = tabs.child(
            segment("docker-detail-tab", label, active, p)
                .key(format!("docker-tab-{}", tab_key(kind)))
                .on_press(move |s: &mut AppState| {
                    s.docker_tab = kind;
                    match kind {
                        DockerTab::Logs => {
                            request_logs_if_needed(s, &tab_id, &tab_name);
                        }
                        DockerTab::Stats => {
                            if s.docker_stats.is_none() && !s.docker_stats_loading {
                                s.request_docker_stats(tab_id.clone());
                            }
                        }
                        _ => {
                            let loaded = s.docker_detail.as_ref().is_some_and(|d| {
                                d.id == tab_id || d.name == tab_id || d.name == tab_name
                            });
                            if !loaded
                                && !s.docker_detail_loading
                                && s.docker_detail_error.is_none()
                            {
                                s.request_docker_detail(tab_id.clone());
                            }
                        }
                    }
                }),
        );
    }
    panel = panel.child(el().h(10.0)).child(tabs).child(el().h(10.0));
    let body_key = format!("docker-tab-body-{}", tab_key(s.docker_tab));
    let body = match s.docker_tab {
        DockerTab::Logs => logs_tab(s, &id, &name, p),
        DockerTab::Stats => stats_tab(s, &id, p),
        tab_kind => match detail {
            Some(d) => match tab_kind {
                DockerTab::Overview => overview_tab(d, p),
                DockerTab::Ports => ports_tab(d, p),
                DockerTab::Mounts => mounts_tab(d, p),
                DockerTab::Networks => networks_tab(d, p),
                _ => el(),
            },
            None => detail_placeholder(s, &id, p),
        },
    };
    panel.child(
        body.key(body_key)
            .transition(motion::swap())
            .transition_motion(motion::SWAP_IN, motion::SWAP_OUT)
            .transition_opacity_motion(motion::SWAP_IN, motion::SWAP_OUT),
    )
}

fn tab_key(kind: DockerTab) -> &'static str {
    match kind {
        DockerTab::Overview => "overview",
        DockerTab::Ports => "ports",
        DockerTab::Mounts => "mounts",
        DockerTab::Networks => "networks",
        DockerTab::Logs => "logs",
        DockerTab::Stats => "stats",
    }
}

fn detail_placeholder(s: &AppState, id: &str, p: &Palette) -> El {
    if let Some(err) = &s.docker_detail_error {
        return row()
            .key("docker-detail-error")
            .w_full()
            .items_start()
            .gap(12.0)
            .py(10.0)
            .child(el().w(2.0).h(34.0).fill(p.danger))
            .child(
                col()
                    .grow(1.0)
                    .gap(6.0)
                    .child(
                        text(format!("Не удалось загрузить детали контейнера: {err}"))
                            .font(theme::font(12.5, 400.0))
                            .color(p.danger)
                            .wrap(),
                    )
                    .child(button_small("Повторить", p, BtnKind::Secondary).on_press({
                        let id = id.to_string();
                        move |s: &mut AppState| {
                            s.request_docker_detail(id.clone());
                        }
                    })),
            );
    }
    if s.docker_detail_loading {
        return muted("Загружаем детали контейнера…", p)
            .key("docker-detail-loading")
            .py(10.0);
    }
    let retry_id = id.to_string();
    row()
        .key("docker-detail-unloaded")
        .w_full()
        .items_center()
        .gap(10.0)
        .py(10.0)
        .child(muted("Детали контейнера не загружены.", p))
        .child(
            button_small_with_icon("Загрузить", NavIcon::Download, p, BtnKind::Primary).on_press(
                move |s: &mut AppState| {
                    s.request_docker_detail(retry_id.clone());
                },
            ),
        )
}

fn info_row(label: &str, value: String, p: &Palette, wrap: bool) -> El {
    let value_el = if wrap {
        text(value)
            .font(theme::mono(11.5, 400.0))
            .color(p.text)
            .grow(1.0)
            .min_w(0.0)
            .wrap_anywhere()
    } else {
        text(value)
            .font(theme::mono(11.5, 400.0))
            .color(p.text)
            .grow(1.0)
            .min_w(0.0)
            .truncate()
    };
    row()
        .key(format!("docker-info-{label}"))
        .w_full()
        .items_start()
        .gap(12.0)
        .py(6.0)
        .border_sides([0.0, 0.0, 1.0, 0.0], p.border)
        .child(
            text(label.to_string())
                .font(theme::font(12.0, 400.0))
                .color(p.muted)
                .w(148.0),
        )
        .child(value_el)
}

fn health_label(health: Option<&str>) -> String {
    match health {
        Some("healthy") => "в норме".into(),
        Some("unhealthy") => "проблема".into(),
        Some("starting") => "проверка".into(),
        Some(other) => other.to_string(),
        None => "нет проверки".into(),
    }
}

fn overview_tab(d: &ContainerDetail, p: &Palette) -> El {
    let mut body = col().w_full().gap(0.0);
    body = body.child(info_row("ID", d.id.clone(), p, true));
    body = body.child(info_row("Образ", d.image.clone(), p, true));
    if !d.image_id.trim().is_empty() {
        body = body.child(info_row("ID образа", d.image_id.clone(), p, true));
    }
    body = body.child(info_row(
        "Команда",
        if d.command.trim().is_empty() {
            "не задана".into()
        } else {
            d.command.clone()
        },
        p,
        true,
    ));
    body = body.child(info_row(
        "Состояние",
        format!("{} · {}", state_label(&d.state), d.status),
        p,
        true,
    ));
    body = body.child(info_row(
        "Здоровье",
        health_label(d.health.as_deref()),
        p,
        false,
    ));
    body = body.child(info_row(
        "Политика перезапуска",
        d.restart_policy
            .clone()
            .unwrap_or_else(|| "не задана".into()),
        p,
        false,
    ));
    body = body.child(info_row(
        "Проект",
        d.project.clone().unwrap_or_else(|| "нет".into()),
        p,
        false,
    ));
    body = body.child(info_row(
        "Служба",
        d.service.clone().unwrap_or_else(|| "нет".into()),
        p,
        false,
    ));
    body = body.child(info_row(
        "Создан",
        d.created_at.clone().unwrap_or_else(|| "неизвестно".into()),
        p,
        true,
    ));
    body
}

fn ports_tab(d: &ContainerDetail, p: &Palette) -> El {
    if d.ports.is_empty() {
        return muted("Порты не опубликованы.", p).py(10.0);
    }
    let mut body = col().w_full().gap(0.0);
    for (idx, port) in d.ports.iter().enumerate() {
        body = body.child(port_row(port, p).key(format!("docker-port-{idx}")));
    }
    body
}

fn port_host(port: &ContainerPort) -> String {
    match (&port.host_ip, port.host_port) {
        (Some(ip), Some(port_num)) if !ip.trim().is_empty() => format!("{ip}:{port_num}"),
        (_, Some(port_num)) => format!("0.0.0.0:{port_num}"),
        _ => "не опубликован".into(),
    }
}

fn port_row(port: &ContainerPort, p: &Palette) -> El {
    row()
        .w_full()
        .items_center()
        .gap(10.0)
        .py(8.0)
        .border_sides([0.0, 0.0, 1.0, 0.0], p.border)
        .child(
            text(port_host(port))
                .font(theme::mono(11.5, 400.0))
                .color(p.text)
                .grow(1.0)
                .min_w(0.0)
                .truncate(),
        )
        .child(
            text("→".to_string())
                .font(theme::font(12.0, 400.0))
                .color(p.muted),
        )
        .child(
            text(format!("{}/{}", port.container_port, port.protocol))
                .font(theme::mono(11.5, 400.0))
                .color(p.text),
        )
}

fn mounts_tab(d: &ContainerDetail, p: &Palette) -> El {
    if d.mounts.is_empty() {
        return muted("Монтирования не заданы.", p).py(10.0);
    }
    let mut body = col().w_full().gap(0.0);
    for (idx, mount) in d.mounts.iter().enumerate() {
        body = body.child(mount_row(mount, p).key(format!("docker-mount-{idx}")));
    }
    body
}

fn mount_row(mount: &ContainerMount, p: &Palette) -> El {
    let name_note = mount
        .name
        .as_deref()
        .filter(|name| !name.is_empty() && *name != mount.source)
        .map(|name| format!("том {name}"));
    let mut details = col()
        .grow(1.0)
        .min_w(0.0)
        .gap(2.0)
        .child(
            text(mount.source.clone())
                .font(theme::mono(11.5, 400.0))
                .color(p.text)
                .wrap_anywhere(),
        )
        .child(
            row()
                .items_center()
                .gap(6.0)
                .child(
                    text("→".to_string())
                        .font(theme::font(12.0, 400.0))
                        .color(p.muted),
                )
                .child(
                    text(mount.destination.clone())
                        .font(theme::mono(11.0, 400.0))
                        .color(p.muted)
                        .wrap_anywhere(),
                ),
        );
    if let Some(note) = name_note {
        details = details.child(small(note, p));
    }
    row()
        .w_full()
        .items_start()
        .gap(10.0)
        .py(8.0)
        .border_sides([0.0, 0.0, 1.0, 0.0], p.border)
        .child(
            text(mount.kind.clone())
                .font(theme::mono(11.0, 500.0))
                .color(p.muted)
                .w(56.0),
        )
        .child(details)
        .child(
            text(
                if mount.rw {
                    "запись"
                } else {
                    "только чтение"
                }
                .to_string(),
            )
            .font(theme::font(11.5, 400.0))
            .color(if mount.rw { p.muted } else { p.warn }),
        )
}

fn networks_tab(d: &ContainerDetail, p: &Palette) -> El {
    if d.networks.is_empty() {
        return muted("Сетей нет.", p).py(10.0);
    }
    let mut body = col().w_full().gap(0.0);
    for (idx, network) in d.networks.iter().enumerate() {
        body = body.child(
            row()
                .key(format!("docker-network-{idx}"))
                .w_full()
                .items_center()
                .gap(9.0)
                .py(8.0)
                .border_sides([0.0, 0.0, 1.0, 0.0], p.border)
                .child(
                    text(network.clone())
                        .font(theme::mono(11.5, 400.0))
                        .color(p.text)
                        .wrap_anywhere(),
                ),
        );
    }
    body
}

fn logs_tab(s: &AppState, id: &str, name: &str, p: &Palette) -> El {
    let logs = s
        .docker_logs
        .as_ref()
        .filter(|(lid, _)| lid == id || lid == name);
    let logs_filter = s.docker_logs_filter.text.clone();
    let mut body = col().w_full().gap(8.0).py(4.0);

    // Tail and timestamps controls
    let mut controls = row()
        .key("docker-logs-controls")
        .w_full()
        .items_center()
        .gap(8.0)
        .py(2.0);
    controls = controls.child(small("Строк", p));
    let mut tails = segmented(p);
    for tail in [100u32, 200, 500, 1000] {
        let active = s.docker_logs_tail == tail;
        let id_c = id.to_string();
        tails = tails.child(
            segment("docker-logs-tail", &tail.to_string(), active, p)
                .key(format!("docker-logs-tail-{tail}"))
                .on_press(move |s: &mut AppState| {
                    s.docker_logs_tail = tail;
                    request_logs_for_id(s, &id_c);
                }),
        );
    }
    controls = controls.child(tails);
    controls = controls.child(el().grow(1.0));
    let id_ts = id.to_string();
    controls = controls.child(
        option_tab("Метки времени", s.docker_logs_timestamps, p)
            .key("docker-logs-timestamps")
            .on_press(move |s: &mut AppState| {
                s.docker_logs_timestamps = !s.docker_logs_timestamps;
                request_logs_for_id(s, &id_ts);
            }),
    );
    let id_refresh = id.to_string();
    controls = controls.child(
        button_small_with_icon("Обновить", NavIcon::Refresh, p, BtnKind::Secondary)
            .key("docker-logs-refresh")
            .on_press(move |s: &mut AppState| {
                request_logs_for_id(s, &id_refresh);
            }),
    );
    body = body.child(controls);

    // Since field
    let mut since_row = row()
        .key("docker-logs-since-row")
        .w_full()
        .items_center()
        .gap(8.0)
        .py(2.0);
    since_row = since_row.child(small("От времени", p)).child(
        rune::text_input(&s.docker_logs_since, theme::font(12.5, 400.0))
            .single_line()
            .key("docker-logs-since")
            .label("Время since в секундах Unix")
            .w(140.0)
            .h(34.0)
            .px(11.0)
            .py(5.0)
            .fill(p.surface)
            .border(1.0, p.border_strong)
            .radius(12.0)
            .continuous_corners()
            .color(p.text)
            .placeholder("метка Unix, сек", p.muted)
            .focus_ring(2.0, 1.0, p.accent)
            .on_edit(|s: &mut AppState| &mut s.docker_logs_since)
            .on_input_change(|s: &mut AppState, _tx: &mut rune::Tx| {
                s.docker_logs_since_error = None;
            }),
    );
    let id_apply = id.to_string();
    since_row = since_row.child(
        button_small_with_icon("Применить", NavIcon::Play, p, BtnKind::Primary)
            .key("docker-logs-since-apply")
            .on_press(move |s: &mut AppState| {
                request_logs_for_id(s, &id_apply);
            }),
    );
    body = body.child(since_row);
    if let Some(err) = &s.docker_logs_since_error {
        body = body.child(
            text(err.clone())
                .key("docker-logs-since-error")
                .font(theme::font(12.0, 400.0))
                .color(p.danger)
                .wrap(),
        );
    }

    // Client-side log filter
    let filtered = logs.map(|(_, text)| filter_log_lines(text, &logs_filter));
    let mut filter_row = row()
        .key("docker-logs-filter-row")
        .w_full()
        .items_center()
        .gap(8.0)
        .py(2.0);
    filter_row = filter_row.child(
        rune::text_input(&s.docker_logs_filter, theme::font(12.5, 400.0))
            .single_line()
            .key("docker-logs-filter")
            .label("Фильтр по тексту логов")
            .h(34.0)
            .px(11.0)
            .py(5.0)
            .fill(p.surface)
            .border(1.0, p.border_strong)
            .radius(12.0)
            .continuous_corners()
            .color(p.text)
            .placeholder("Поиск по тексту логов", p.muted)
            .focus_ring(2.0, 1.0, p.accent)
            .grow(1.0)
            .min_w(0.0)
            .on_edit(|s: &mut AppState| &mut s.docker_logs_filter),
    );
    if !s.docker_logs_filter.text.is_empty() {
        filter_row = filter_row.child(
            button_small("Сбросить", p, BtnKind::Secondary)
                .key("docker-logs-filter-clear")
                .on_press(|s: &mut AppState| {
                    s.docker_logs_filter = TextEdit::new("");
                }),
        );
    }
    if let Some((_, total, shown)) = filtered.as_ref().map(|f| ((), f.total, f.shown)) {
        let count = if logs_filter.trim().is_empty() {
            plural(total, "строка", "строки", "строк")
        } else {
            format!("{shown} из {total} строк")
        };
        filter_row = filter_row.child(small(count, p).key("docker-logs-count"));
    }
    body = body.child(filter_row);

    // Log output
    let mut output_col = col()
        .key("docker-logs-output")
        .w_full()
        .h(270.0)
        .scroll(ScrollSpec::stick_bottom())
        .fill(p.surface)
        .border(1.0, p.border)
        .corners([22.0, 22.0, 22.0, 8.0])
        .continuous_corners()
        .px(12.0)
        .py(10.0);
    if s.docker_logs_loading {
        output_col = output_col.child(muted("Загружаем логи…", p).font(theme::font(12.5, 400.0)));
    } else if let Some(filtered) = filtered {
        let content = if filtered.shown == 0 && logs_filter.trim().is_empty() {
            "Логов нет.".to_string()
        } else if filtered.shown == 0 {
            "По фильтру ничего не найдено.".to_string()
        } else {
            filtered.text
        };
        let is_empty = filtered.shown == 0;
        output_col = output_col.child(
            text(content)
                .key("docker-logs-lines")
                .font(theme::mono(11.5, 400.0))
                .color(if is_empty { p.muted } else { p.text })
                .wrap_anywhere(),
        );
    } else {
        output_col = output_col.child(
            row()
                .key("docker-logs-unloaded")
                .items_center()
                .gap(10.0)
                .child(muted("Логи не загружены. Нажмите «Обновить».", p))
                .child(
                    button_small_with_icon("Загрузить", NavIcon::Download, p, BtnKind::Primary)
                        .on_press({
                            let id = id.to_string();
                            move |s: &mut AppState| {
                                request_logs_for_id(s, &id);
                            }
                        }),
                ),
        );
    }
    body = body.child(output_col);
    body
}

struct FilteredLogs {
    text: String,
    total: usize,
    shown: usize,
}

fn filter_log_lines(logs: &str, query: &str) -> FilteredLogs {
    let query = query.trim().to_lowercase();
    let lines: Vec<&str> = logs.lines().collect();
    let total = lines.len();
    if query.is_empty() {
        return FilteredLogs {
            text: logs.to_string(),
            total,
            shown: total,
        };
    }
    let matched: Vec<&str> = lines
        .into_iter()
        .filter(|line| line.to_lowercase().contains(&query))
        .collect();
    let shown = matched.len();
    FilteredLogs {
        text: matched.join("\n"),
        total,
        shown,
    }
}

fn stats_tab(s: &AppState, id: &str, p: &Palette) -> El {
    let mut body = col().w_full().gap(0.0).py(4.0);
    let refresh_id = id.to_string();
    let mut head = row()
        .key("docker-stats-head")
        .w_full()
        .items_center()
        .gap(8.0)
        .pb(6.0);
    if s.docker_stats_loading {
        head = head.child(small("Считываем статистику…", p).key("docker-stats-loading"));
    }
    head = head.child(el().grow(1.0));
    let mut refresh_btn =
        button_small_with_icon("Обновить", NavIcon::Refresh, p, BtnKind::Secondary)
            .key("docker-stats-refresh")
            .on_press(move |s: &mut AppState| {
                if !s.docker_stats_loading {
                    s.request_docker_stats(refresh_id.clone());
                }
            });
    if s.docker_stats_loading {
        refresh_btn = refresh_btn.disabled(true);
    }
    head = head.child(refresh_btn);
    body = body.child(head);
    if let Some(err) = &s.docker_stats_error {
        let retry_id = id.to_string();
        body = body.child(
            row()
                .key("docker-stats-error")
                .w_full()
                .items_start()
                .gap(12.0)
                .py(8.0)
                .child(el().w(2.0).h(32.0).fill(p.danger))
                .child(
                    col()
                        .grow(1.0)
                        .gap(6.0)
                        .child(
                            text(format!("Не удалось получить статистику: {err}"))
                                .font(theme::font(12.5, 400.0))
                                .color(p.danger)
                                .wrap(),
                        )
                        .child(button_small("Повторить", p, BtnKind::Secondary).on_press(
                            move |s: &mut AppState| {
                                s.request_docker_stats(retry_id.clone());
                            },
                        )),
                ),
        );
    }
    let Some(stats) = s.docker_stats.as_ref() else {
        if s.docker_stats_loading {
            return body;
        }
        if s.docker_stats_error.is_none() {
            let load_id = id.to_string();
            body = body.child(
                row()
                    .key("docker-stats-unloaded")
                    .items_center()
                    .gap(10.0)
                    .py(8.0)
                    .child(muted("Статистика ещё не загружена.", p))
                    .child(
                        button_small_with_icon("Загрузить", NavIcon::Download, p, BtnKind::Primary)
                            .on_press(move |s: &mut AppState| {
                                s.request_docker_stats(load_id.clone());
                            }),
                    ),
            );
        }
        return body;
    };
    body = body.child(stat_bar_row("ЦП", stats.cpu_pct, p));
    body = body.child(stat_bar_row("Память", stats.mem_pct, p));
    body = body.child(kv(
        "Занято памяти",
        &format!(
            "{} из {}",
            format_bytes(stats.mem_used_bytes),
            format_bytes(stats.mem_limit_bytes)
        ),
        p,
    ));
    body = body.child(kv(
        "Сеть",
        &format!(
            "↓ {}  ↑ {}",
            format_bytes(stats.net_rx_bytes),
            format_bytes(stats.net_tx_bytes)
        ),
        p,
    ));
    body = body.child(kv(
        "Диск",
        &format!(
            "чтение {}, запись {}",
            format_bytes(stats.blk_read_bytes),
            format_bytes(stats.blk_write_bytes)
        ),
        p,
    ));
    body = body.child(kv(
        "Процессы",
        &plural(stats.pids as usize, "процесс", "процесса", "процессов"),
        p,
    ));
    body
}

fn stat_bar_row(label: &str, pct: f32, p: &Palette) -> El {
    rule_row_w(
        label,
        (pct / 100.0).clamp(0.0, 1.0),
        &format!("{:.1} %", pct).replace('.', ","),
        p.accent,
        p,
        96.0,
        84.0,
    )
}

fn state_label(state: &str) -> &'static str {
    match state {
        "running" => "работает",
        "exited" => "остановлен",
        "paused" => "пауза",
        "restarting" => "перезапуск",
        "created" => "создан",
        "dead" => "ошибка",
        _ => "неизвестно",
    }
}

fn containers_count(n: usize) -> String {
    plural(n, "контейнер", "контейнера", "контейнеров")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::theme;

    fn project(status: &str, running: u32, total: u32) -> ComposeProject {
        ComposeProject {
            name: "panel".into(),
            status: status.into(),
            working_dir: Some("/home/admin/apps/demo".into()),
            config_files: vec!["/home/admin/apps/demo/docker-compose.yml".into()],
            running,
            total,
        }
    }

    fn base_docker_state() -> AppState {
        let mut s = AppState::new();
        s.docker_loaded = true;
        s.docker_available = true;
        s.docker_projects_loaded = true;
        s.docker_containers = vec![ContainerSummary {
            id: "c1".into(),
            name: "relay".into(),
            image: "node:24-alpine".into(),
            state: "running".into(),
            status: "Up 2 hours".into(),
            ports: "0.0.0.0:8787->8787/tcp".into(),
            project: None,
            service: None,
        }];
        s
    }

    fn app_view(s: &AppState, cx: &mut Cx<AppState>) -> El {
        view(s, cx, &theme::base_light())
    }

    fn click(rt: &mut rune::Runtime<AppState>, key: &str) {
        let (x, y) = rt.find(key).unwrap_or_else(|| panic!("missing {key}"));
        rt.pointer_down(x, y);
        rt.pointer_up(x, y);
        rt.frame(0.0);
    }

    #[test]
    fn container_selection_and_tabs_request_data() {
        let mut rt = rune::Runtime::new(
            base_docker_state(),
            app_view,
            (1280.0, 800.0),
            rune::Env::new(true, 1.0),
        );
        rt.frame(0.0);
        click(&mut rt, "docker-container-c1");
        assert_eq!(rt.state.docker_selected_id.as_deref(), Some("c1"));
        assert_eq!(rt.state.docker_tab, DockerTab::Overview);
        assert!(rt.state.docker_detail_loading);
        assert!(
            !rt.state.docker_stats_loading,
            "stats stay lazy until Stats tab"
        );
        assert!(rt.state.docker_detail.is_none());

        click(&mut rt, "docker-tab-logs");
        assert_eq!(rt.state.docker_tab, DockerTab::Logs);
        assert!(rt.state.docker_logs_loading);

        click(&mut rt, "docker-logs-tail-500");
        assert_eq!(rt.state.docker_logs_tail, 500);

        click(&mut rt, "docker-tab-stats");
        assert_eq!(rt.state.docker_tab, DockerTab::Stats);
        assert!(rt.state.docker_stats_loading);
    }

    #[test]
    fn compose_buttons_confirm_destructive_actions_and_guard_busy() {
        let mut s = base_docker_state();
        s.docker_projects = vec![project("running(2)", 2, 2)];
        let mut rt = rune::Runtime::new(s, app_view, (1280.0, 800.0), rune::Env::new(true, 1.0));
        rt.frame(0.0);
        click(&mut rt, "compose-down-panel");
        let confirm = rt.state.confirm.as_ref().expect("confirm dialog");
        assert!(matches!(
            &confirm.action,
            PendingAction::ComposeAction { project, action } if project == "panel" && action == "down"
        ));
        assert!(confirm.danger);
        assert!(!rt.state.docker_compose_busy);
        rt.state.confirm = None;
        rt.frame(0.0);

        rt.state.docker_projects = vec![project("exited(0)", 0, 2)];
        rt.invalidate();
        rt.frame(0.0);
        click(&mut rt, "compose-up-panel");
        assert!(rt.state.docker_compose_busy);
        assert!(rt.state.docker_compose_output.is_none());
    }

    #[test]
    fn filter_field_accepts_typed_text_and_backspace() {
        let mut rt = rune::Runtime::new(
            base_docker_state(),
            app_view,
            (1280.0, 800.0),
            rune::Env::new(true, 1.0),
        );
        rt.frame(0.0);
        click(&mut rt, "docker-container-filter");
        rt.key(rune::KeyEvent {
            key: rune::Key::Text("rel".into()),
            mods: rune::Mods::default(),
        });
        rt.frame(0.0);
        assert_eq!(rt.state.docker_filter.text, "rel");
        rt.key(rune::KeyEvent {
            key: rune::Key::Backspace,
            mods: rune::Mods::default(),
        });
        rt.frame(0.0);
        assert_eq!(rt.state.docker_filter.text, "re");
    }

    #[test]
    fn groups_containers_by_compose_project_and_standalone() {
        let container = |id: &str, project: Option<&str>, service: Option<&str>| ContainerSummary {
            id: id.into(),
            name: format!("name-{id}"),
            image: "alpine:3".into(),
            state: "running".into(),
            status: "Up 1 hour".into(),
            ports: String::new(),
            project: project.map(str::to_string),
            service: service.map(str::to_string),
        };
        let containers = vec![
            container("a", Some("panel"), Some("demo-web")),
            container("b", None, None),
            container("c", Some("panel"), Some("db")),
            container("d", Some("relay"), Some("relay")),
        ];
        let groups = group_containers(&containers, "");
        assert_eq!(groups.len(), 3);
        assert_eq!(groups[0].project, Some("panel"));
        assert_eq!(groups[0].containers.len(), 2);
        assert_eq!(groups[1].project, Some("relay"));
        assert_eq!(groups[1].containers.len(), 1);
        assert_eq!(groups[2].project, None);
        assert_eq!(groups[2].containers.len(), 1);
        assert_eq!(groups[2].containers[0].id, "b");

        let by_service = group_containers(&containers, "demo-web");
        assert_eq!(by_service.len(), 1);
        assert_eq!(by_service[0].containers.len(), 1);
        assert_eq!(by_service[0].containers[0].id, "a");

        let standalone = group_containers(&containers, "name-b");
        assert_eq!(standalone.len(), 1);
        assert_eq!(standalone[0].project, None);
    }

    #[test]
    fn view_groups_containers_with_project_headers() {
        let mut s = base_docker_state();
        s.docker_containers[0].project = Some("relay".into());
        s.docker_containers[0].service = Some("relay".into());
        s.docker_containers.push(ContainerSummary {
            id: "c2".into(),
            name: "notes".into(),
            image: "alpine:3".into(),
            state: "exited".into(),
            status: "Exited (0) 1 hour ago".into(),
            ports: String::new(),
            project: None,
            service: None,
        });
        let mut rt = rune::Runtime::new(s, app_view, (1280.0, 800.0), rune::Env::new(true, 1.0));
        rt.frame(0.0);
        assert!(rt.find("docker-group-relay").is_some());
        assert!(rt.find("docker-group-standalone").is_some());
        assert!(rt.find("docker-row-c1").is_some());
        assert!(rt.find("docker-row-c2").is_some());
    }

    #[test]
    fn parse_since_accepts_empty_and_digits() {
        assert_eq!(parse_since(""), Ok(None));
        assert_eq!(parse_since("   "), Ok(None));
        assert_eq!(parse_since("1799800000"), Ok(Some(1_799_800_000)));
        assert!(parse_since("12x").is_err());
        assert!(parse_since("-5").is_err());
    }

    #[test]
    fn filter_log_lines_matches_case_insensitively_and_counts() {
        let logs = "INFO Server started\nWARN slow request\nERROR connection failed\n";
        let filtered = filter_log_lines(logs, "ERROR");
        assert_eq!(filtered.total, 3);
        assert_eq!(filtered.shown, 1);
        assert_eq!(filtered.text, "ERROR connection failed");

        let none = filter_log_lines(logs, "missing");
        assert_eq!(none.shown, 0);
        assert_eq!(none.total, 3);
        assert!(none.text.is_empty());
    }

    #[test]
    fn filter_log_lines_empty_query_keeps_output() {
        let logs = "first\nsecond\n";
        let filtered = filter_log_lines(logs, "  ");
        assert_eq!(filtered.total, 2);
        assert_eq!(filtered.shown, 2);
        assert_eq!(filtered.text, logs);
    }

    #[test]
    fn compose_state_reports_russian_status_and_progress() {
        let p = theme::base_light();
        let (label, color) = compose_state(&project("running(2)", 2, 2), &p);
        assert_eq!(label, "работает, 2 из 2");
        assert_eq!(color, p.text);
        let (label, _) = compose_state(&project("exited(0)", 0, 2), &p);
        assert_eq!(label, "остановлен, 0 из 2");
        let (label, _) = compose_state(&project("custom(1)", 1, 1), &p);
        assert_eq!(label, "custom, 1 из 1");
    }

    #[test]
    fn project_meta_joins_directory_and_config_files() {
        let meta = project_meta(&project("running(2)", 2, 2));
        assert_eq!(
            meta,
            "/home/admin/apps/demo · /home/admin/apps/demo/docker-compose.yml"
        );
        let empty = ComposeProject {
            name: "empty".into(),
            status: "exited(0)".into(),
            working_dir: None,
            config_files: Vec::new(),
            running: 0,
            total: 0,
        };
        assert_eq!(project_meta(&empty), "Каталог и compose-файл не указаны");
    }

    #[test]
    fn port_host_formats_bindings() {
        let port = ContainerPort {
            host_ip: Some("127.0.0.1".into()),
            host_port: Some(4096),
            container_port: 4096,
            protocol: "tcp".into(),
        };
        assert_eq!(port_host(&port), "127.0.0.1:4096");
        let wildcard = ContainerPort {
            host_ip: None,
            host_port: Some(8787),
            container_port: 8787,
            protocol: "tcp".into(),
        };
        assert_eq!(port_host(&wildcard), "0.0.0.0:8787");
        let internal = ContainerPort {
            host_ip: None,
            host_port: None,
            container_port: 80,
            protocol: "tcp".into(),
        };
        assert_eq!(port_host(&internal), "не опубликован");
    }

    #[test]
    fn health_and_container_labels_are_translated() {
        assert_eq!(health_label(Some("healthy")), "в норме");
        assert_eq!(health_label(Some("unhealthy")), "проблема");
        assert_eq!(health_label(None), "нет проверки");
        assert_eq!(state_label("running"), "работает");
        assert_eq!(state_label("exited"), "остановлен");
        assert_eq!(containers_count(1), "1 контейнер");
        assert_eq!(containers_count(3), "3 контейнера");
        assert_eq!(containers_count(5), "5 контейнеров");
        assert_eq!(containers_count(11), "11 контейнеров");
    }
}
