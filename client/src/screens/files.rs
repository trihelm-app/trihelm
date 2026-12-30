//! Files screen: directory browsing, file operations, search, trash and disks.

use rune::{
    Color, Cx, El, Key, KeyEvent, ScrollSpec, TextEdit, Transition, Tx, col, el, row, text,
};
use trihelm_protocol::{
    ConflictPolicy, DiskDevice, DiskPartition, FileEntry, StorageMount, TrashEntry,
};

use crate::app::{AppState, ConfirmDialog, FilesOpKind, FilesTab, StorageForm};
use crate::motion;
use crate::net::{NetCmd, PendingAction};
use crate::theme::{self, Palette};
use crate::ui::{
    BtnKind, NavIcon, button, button_small, button_small_with_icon, button_with_icon, format_bytes,
    format_datetime_ms, glyph, h1, h2, input, muted, panel, plural, progress, responsive_table,
    segment, segmented, small, text_button,
};

/// Cap the number of file rows built in one frame. Large directories stay responsive; search
/// and subdirectories remain available for everything beyond the cap.
const MAX_VISIBLE_ENTRIES: usize = 200;

pub fn view(s: &AppState, cx: &mut Cx<AppState>, p: &Palette) -> El {
    let compact = crate::view::is_compact(cx);
    let (pad_x, pad_y) = crate::view::screen_pad(cx);
    let pane = col()
        .key(format!("files-pane-{:?}", s.files_tab))
        .w_full()
        .grow(1.0)
        .min_h(0.0)
        .transition(motion::swap())
        .transition_motion(motion::SWAP_IN, motion::SWAP_OUT)
        .transition_opacity_motion(motion::SWAP_IN, motion::SWAP_OUT)
        .child(match s.files_tab {
            FilesTab::Files => files_pane(s, p, compact),
            FilesTab::Disks => disks_pane(s, p, compact),
            FilesTab::Trash => trash_pane(s, p, compact),
        });
    col()
        .w_full()
        .h_full()
        .min_h(0.0)
        .min_w(0.0)
        .px(pad_x)
        .py(pad_y)
        .gap(0.0)
        .child(header(s, p))
        .child(pane)
}

fn header(s: &AppState, p: &Palette) -> El {
    let bar = row()
        .w_full()
        .items_center()
        .flex_wrap()
        .gap(12.0)
        .child(h1("Файлы", p))
        .child(
            segmented(p)
                .child(
                    segment("files-tab", "Файлы", s.files_tab == FilesTab::Files, p)
                        .key("files-tab-files")
                        .label("Вкладка Файлы")
                        .on_press(|s: &mut AppState| select_tab(s, FilesTab::Files)),
                )
                .child(
                    segment("files-tab", "Диски", s.files_tab == FilesTab::Disks, p)
                        .key("files-tab-disks")
                        .label("Вкладка Диски")
                        .on_press(|s: &mut AppState| select_tab(s, FilesTab::Disks)),
                )
                .child(
                    segment("files-tab", "Корзина", s.files_tab == FilesTab::Trash, p)
                        .key("files-tab-trash")
                        .label("Вкладка Корзина")
                        .on_press(|s: &mut AppState| select_tab(s, FilesTab::Trash)),
                ),
        )
        .child(el().grow(1.0));
    // Tab-specific actions live in a keyed swap container so removed buttons vanish with the
    // outgoing pane instead of lingering as a ghost over the next tab.
    let mut actions = row()
        .key(format!("files-head-actions-{:?}", s.files_tab))
        .items_center()
        .gap(8.0)
        .transition(motion::swap())
        .transition_motion(motion::SWAP_IN, motion::SWAP_OUT)
        .transition_opacity_motion(motion::SWAP_IN, motion::SWAP_OUT);
    match s.files_tab {
        FilesTab::Files => {
            let hidden_label = if s.fs_hidden {
                "Скрытые: вкл"
            } else {
                "Скрытые: выкл"
            };
            let hidden_a11y = format!(
                "{hidden_label}: {}",
                if s.fs_hidden {
                    "скрыть скрытые файлы"
                } else {
                    "показать скрытые файлы"
                }
            );
            actions = actions
                .child(
                    button_small_with_icon(hidden_label, NavIcon::Files, p, BtnKind::Secondary)
                        .key("files-hidden-toggle")
                        .label(hidden_a11y.clone())
                        .on_press(|s: &mut AppState| {
                            s.fs_hidden = !s.fs_hidden;
                            refresh_files(s);
                        }),
                )
                .child(
                    button_small_with_icon("Загрузить", NavIcon::Upload, p, BtnKind::Secondary)
                        .key("files-upload-open")
                        .label("Загрузить файл на сервер")
                        .disabled(s.fs_transfer_busy || s.fs_path.is_empty())
                        .on_press(|s: &mut AppState| open_upload_dialog(s)),
                )
                .child(
                    button_small_with_icon("Обновить", NavIcon::Refresh, p, BtnKind::Secondary)
                        .key("files-refresh")
                        .label("Обновить каталог")
                        .on_press(|s: &mut AppState| refresh_files(s)),
                );
        }
        FilesTab::Disks => {
            actions = actions.child(
                button_small_with_icon("Обновить", NavIcon::Refresh, p, BtnKind::Secondary)
                    .key("disks-refresh")
                    .label("Обновить список дисков")
                    .on_press(|s: &mut AppState| refresh_disks(s)),
            );
        }
        FilesTab::Trash => {
            actions = actions.child(
                button_small_with_icon("Обновить", NavIcon::Refresh, p, BtnKind::Secondary)
                    .key("trash-refresh")
                    .label("Обновить корзину")
                    .on_press(|s: &mut AppState| refresh_trash(s)),
            );
        }
    }
    bar.child(actions)
}

fn select_tab(s: &mut AppState, tab: FilesTab) {
    if s.files_tab == tab {
        return;
    }
    close_op_dialog(s);
    s.files_tab = tab;
}

fn refresh_files(s: &mut AppState) {
    let path = s.fs_path.clone();
    let hidden = s.fs_hidden;
    s.send(NetCmd::FsList { path, hidden });
}

fn refresh_trash(s: &mut AppState) {
    s.request_trash();
}

fn refresh_disks(s: &mut AppState) {
    s.request_disks();
}

fn files_pane(s: &AppState, p: &Palette, compact: bool) -> El {
    let query = s.fs_search_query.text.trim().to_string();
    let mut pane = col()
        .w_full()
        .grow(1.0)
        .min_h(0.0)
        .gap(0.0)
        .child(el().h(8.0))
        .child(files_toolbar(s, p, &query, compact))
        .child(breadcrumb_row(s, p));
    if show_search_panel(s, &query) {
        pane = pane.child(search_panel(s, p, &query));
    }
    pane.child(el().h(10.0)).child(files_split(s, p, compact))
}

fn files_toolbar(s: &AppState, p: &Palette, query: &str, compact: bool) -> El {
    let mut bar = row()
        .w_full()
        .items_center()
        .flex_wrap()
        .gap(8.0)
        .py(6.0)
        .child(
            button_with_icon("Новая папка", NavIcon::FolderPlus, p, BtnKind::Primary)
                .key("fs-new-folder")
                .label("Новая папка: создать в текущем каталоге")
                .on_press(|s: &mut AppState| {
                    let path = s.fs_path.clone();
                    open_op_dialog(s, FilesOpKind::Mkdir, path, String::new());
                }),
        )
        .child(el().grow(1.0));
    if s.fs_busy {
        bar = bar.child(small("Выполняется…", p));
    }
    let mut search_input = rune::text_input(&s.fs_search_query, theme::font(12.5, 400.0))
        .single_line()
        .key("fs-search-input")
        .label("Поиск по имени в текущем каталоге")
        .w(if compact { 0.0 } else { 220.0 })
        .min_w(0.0)
        .h(28.0)
        .px(2.0)
        .py(3.0)
        .fill(Color::TRANSPARENT)
        .border(0.0, Color::TRANSPARENT)
        .color(p.text)
        .placeholder("Поиск по имени", p.muted)
        .on_edit(|s: &mut AppState| &mut s.fs_search_query)
        .on_submit(|s: &mut AppState, _tx: &mut Tx| submit_search(s));
    if compact {
        search_input = search_input.grow(1.0);
    }
    let mut search_box = row()
        .items_center()
        .gap(4.0)
        .h(34.0)
        .min_w(0.0)
        .pl(12.0)
        .pr(3.0)
        .fill(p.surface_alt)
        .border(1.0, p.border_strong)
        .radius(10.0)
        .continuous_corners()
        .child(glyph(NavIcon::Search, p.muted, 15.0))
        .child(search_input)
        .child(
            button_small_with_icon("Найти", NavIcon::Search, p, BtnKind::Primary)
                .key("fs-search-go")
                .label("Найти файлы по имени")
                .disabled(s.fs_search_loading)
                .on_press(|s: &mut AppState| submit_search(s)),
        );
    if compact {
        search_box = search_box.w_full();
    }
    bar = bar.child(search_box);
    if !query.is_empty() || s.fs_search.is_some() || s.fs_search_error.is_some() {
        bar = bar.child(
            button_small("Очистить", p, BtnKind::Secondary)
                .key("fs-search-clear")
                .label("Очистить поиск")
                .on_press(|s: &mut AppState| clear_search(s)),
        );
    }
    bar
}

fn show_search_panel(s: &AppState, query: &str) -> bool {
    s.fs_search.is_some()
        || s.fs_search_error.is_some()
        || (s.fs_search_loading && (s.fs_search_pending.is_some() || !query.is_empty()))
}

fn submit_search(s: &mut AppState) {
    let query = s.fs_search_query.text.trim().to_string();
    let root = s.fs_path.clone();
    if query.is_empty() {
        s.fs_search = None;
        s.fs_search_loading = false;
        s.fs_search_pending = None;
        s.fs_search_error = Some("Введите часть имени файла или папки.".into());
        return;
    }
    if root.is_empty() {
        s.fs_search_loading = false;
        s.fs_search_pending = None;
        s.fs_search = None;
        s.fs_search_error = Some("Сначала дождитесь загрузки каталога.".into());
        return;
    }
    s.fs_search = None;
    s.request_fs_search(root, query);
}

fn clear_search(s: &mut AppState) {
    s.fs_search_query = TextEdit::new("");
    s.fs_search = None;
    s.fs_search_error = None;
    s.fs_search_pending = None;
    s.fs_search_loading = false;
}

fn search_panel(s: &AppState, p: &Palette, query: &str) -> El {
    let mut panel = panel(p).w_full().gap(0.0).padding(14.0).mt(4.0).mb(8.0);
    if let Some(err) = &s.fs_search_error {
        let message = if query.is_empty() {
            err.clone()
        } else {
            format!("Не удалось выполнить поиск: {err}")
        };
        let mut details = col().w(0.0).grow(1.0).gap(4.0).child(
            text(message)
                .font(theme::font(12.5, 400.0))
                .color(p.danger)
                .wrap(),
        );
        if !query.is_empty() {
            details = details.child(
                button_small("Повторить", p, BtnKind::Secondary)
                    .key("fs-search-retry")
                    .on_press(|s: &mut AppState| submit_search(s)),
            );
        }
        return panel.child(
            row()
                .w_full()
                .items_start()
                .gap(10.0)
                .child(el().w(2.0).h(34.0).fill(p.danger))
                .child(details),
        );
    }
    if let Some(res) = &s.fs_search {
        let mut head = row()
            .w_full()
            .items_center()
            .gap(8.0)
            .pb(4.0)
            .child(
                text("Результаты поиска".to_string())
                    .font(theme::font(12.5, 500.0))
                    .color(p.text),
            )
            .child(
                text(format!("Найдено: {}", res.entries.len()))
                    .font(theme::mono(11.0, 400.0))
                    .color(p.muted),
            );
        if res.truncated {
            head = head.child(small("показаны не все совпадения", p));
        }
        head = head.child(el().grow(1.0));
        panel = panel.child(head);
        if res.entries.is_empty() {
            let msg = if query.is_empty() {
                "Ничего не найдено.".to_string()
            } else {
                format!("По запросу «{query}» ничего не найдено.")
            };
            panel = panel.child(muted(msg, p).wrap().py(4.0));
        } else {
            let mut rows = col()
                .w_full()
                .gap(0.0)
                .max_h(184.0)
                .scroll(ScrollSpec::default());
            for entry in &res.entries {
                rows = rows.child(search_result_row(entry, p));
            }
            panel = panel.child(rows);
        }
        return panel;
    }
    if s.fs_search_loading && (s.fs_search_pending.is_some() || !query.is_empty()) {
        panel = panel.child(muted("Ищем файлы…", p).py(4.0));
    }
    panel
}

fn search_result_row(e: &FileEntry, p: &Palette) -> El {
    let is_dir = e.kind == "dir";
    let open_path = e.path.clone();
    row()
        .w_full()
        .items_center()
        .gap(10.0)
        .py(6.0)
        .border_sides([0.0, 0.0, 1.0, 0.0], p.border)
        .child(
            text(file_kind(&e.kind).to_string())
                .font(theme::mono(10.5, 400.0))
                .color(p.muted)
                .w(48.0),
        )
        .child(
            col()
                .w(0.0)
                .grow(1.0)
                .min_w(0.0)
                .gap(1.0)
                .child(
                    text_button(&e.name, p.text)
                        .key(format!("fs-result-{}", e.path))
                        .label(format!("Открыть результат {}", e.path))
                        .min_w(0.0)
                        .on_press(move |s: &mut AppState| {
                            open_search_result(s, open_path.clone(), is_dir)
                        }),
                )
                .child(
                    text(e.path.clone())
                        .font(theme::mono(10.5, 400.0))
                        .color(p.muted)
                        .truncate(),
                ),
        )
        .child(
            row().w(74.0).justify_end().child(
                text(if is_dir {
                    String::new()
                } else {
                    format_bytes(e.size)
                })
                .font(theme::mono(11.0, 400.0))
                .color(p.muted),
            ),
        )
}

fn open_search_result(s: &mut AppState, path: String, is_dir: bool) {
    let hidden = s.fs_hidden;
    if is_dir {
        s.send(NetCmd::FsList { path, hidden });
    } else {
        let parent = match path.rfind('/') {
            Some(0) => "/".to_string(),
            Some(index) => path[..index].to_string(),
            None => "/".to_string(),
        };
        s.send(NetCmd::FsList {
            path: parent,
            hidden,
        });
        s.send(NetCmd::FsRead { path });
    }
}

fn breadcrumb_row(s: &AppState, p: &Palette) -> El {
    row()
        .w_full()
        .items_center()
        .flex_wrap()
        .gap(12.0)
        .py(6.0)
        .child(breadcrumbs(&s.fs_path, &s.fs_roots, p))
        .child(el().grow(1.0))
        .child(if let Some(parent) = &s.fs_parent {
            let parent = parent.clone();
            button_small_with_icon("Наверх", NavIcon::ChevronLeft, p, BtnKind::Secondary)
                .label("Открыть родительский каталог")
                .on_press(move |s: &mut AppState| {
                    let hidden = s.fs_hidden;
                    s.send(NetCmd::FsList {
                        path: parent.clone(),
                        hidden,
                    });
                })
        } else {
            el()
        })
}

fn files_split(s: &AppState, p: &Palette, compact: bool) -> El {
    let list = col()
        .w_full()
        .grow(1.0)
        .min_w(0.0)
        .h_full()
        .min_h(0.0)
        .scroll(ScrollSpec::default())
        .padding(12.0)
        .fill(p.surface)
        .border(1.0, p.border)
        .radius(18.0)
        .continuous_corners()
        .child(entries_list(s, p, compact));
    if compact {
        if s.fs_preview.is_some() {
            return col()
                .w_full()
                .grow(1.0)
                .min_h(0.0)
                .gap(8.0)
                .child(
                    row().w_full().items_center().child(
                        button_small_with_icon(
                            "К списку",
                            NavIcon::ChevronLeft,
                            p,
                            BtnKind::Secondary,
                        )
                        .key("fs-preview-back")
                        .label("Вернуться к списку файлов")
                        .on_press(|s: &mut AppState| {
                            s.fs_preview = None;
                        }),
                    ),
                )
                .child(
                    col()
                        .w_full()
                        .grow(1.0)
                        .min_h(0.0)
                        .child(preview_pane(s, p)),
                );
        }
        return list;
    }
    row()
        .w_full()
        .grow(1.0)
        .min_h(0.0)
        .gap(20.0)
        .child(
            col()
                .w(0.0)
                .grow(1.6)
                .min_w(0.0)
                .h_full()
                .min_h(0.0)
                .scroll(ScrollSpec::default())
                .padding(12.0)
                .fill(p.surface)
                .border(1.0, p.border)
                .radius(18.0)
                .continuous_corners()
                .child(entries_list(s, p, compact)),
        )
        .child(
            col()
                .w(0.0)
                .grow(1.0)
                .min_w(0.0)
                .h_full()
                .min_h(0.0)
                .child(preview_pane(s, p)),
        )
}

fn entries_list(s: &AppState, p: &Palette, compact: bool) -> El {
    let mut list = col().w_full().gap(0.0);
    if let Some(err) = &s.fs_error {
        let refresh = s
            .fs_failed_path
            .clone()
            .unwrap_or_else(|| s.fs_path.clone());
        list = list.child(
            row()
                .w_full()
                .items_start()
                .gap(12.0)
                .py(10.0)
                .child(el().w(2.0).h(40.0).fill(p.danger))
                .child(
                    col()
                        .w(0.0)
                        .grow(1.0)
                        .gap(8.0)
                        .child(
                            text(format!("Не удалось открыть каталог: {err}"))
                                .font(theme::font(12.5, 400.0))
                                .color(p.danger)
                                .wrap(),
                        )
                        .child(
                            button_small("Повторить", p, BtnKind::Secondary)
                                .label("Повторить открытие каталога")
                                .on_press(move |s: &mut AppState| {
                                    let hidden = s.fs_hidden;
                                    s.send(NetCmd::FsList {
                                        path: refresh.clone(),
                                        hidden,
                                    });
                                }),
                        ),
                ),
        );
    }
    if !s.fs_loaded {
        list = list.child(muted("Загружаем каталог…", p).py(10.0));
    } else if s.fs_entries.is_empty() && s.fs_error.is_none() {
        list = list.child(muted("Каталог пуст.", p).py(10.0));
    }
    let visible = s.fs_entries.len().min(MAX_VISIBLE_ENTRIES);
    for entry in &s.fs_entries[..visible] {
        let previewed = s
            .fs_preview
            .as_ref()
            .is_some_and(|pv| pv.path == entry.path);
        list = list.child(entry_row(entry, previewed, p, compact));
    }
    if s.fs_entries.len() > MAX_VISIBLE_ENTRIES {
        list = list.child(
            small(
                format!(
                    "Показаны первые {MAX_VISIBLE_ENTRIES} из {}. Используйте поиск или откройте подкаталог, чтобы найти остальные.",
                    s.fs_entries.len()
                ),
                p,
            )
            .wrap()
            .py(8.0),
        );
    }
    list
}

fn entry_row(e: &FileEntry, previewed: bool, p: &Palette, compact: bool) -> El {
    let is_dir = e.kind == "dir";
    let open_path = e.path.clone();
    let edit_path = e.path.clone();
    let edit_name = e.name.clone();
    let delete_path = e.path.clone();
    let delete_name = e.name.clone();
    let kind = text(file_kind(&e.kind).to_string())
        .font(theme::mono(10.5, 450.0))
        .color(p.muted)
        .w(44.0);
    let name = text_button(&e.name, p.text)
        .key(format!("fs-open-{}", e.path))
        .label(format!("Открыть {}", e.name))
        .min_w(0.0)
        .grow(1.0)
        .on_press(move |s: &mut AppState| {
            if is_dir {
                let hidden = s.fs_hidden;
                s.send(NetCmd::FsList {
                    path: open_path.clone(),
                    hidden,
                });
            } else {
                s.send(NetCmd::FsRead {
                    path: open_path.clone(),
                });
            }
        });
    let size = text(if is_dir {
        String::new()
    } else {
        format_bytes(e.size)
    })
    .font(theme::mono(11.0, 400.0))
    .color(p.muted);
    let edit_btn = button_small("Изменить", p, BtnKind::Secondary)
        .key(format!("fs-edit-{}", e.path))
        .label(format!("Изменить: действия с {}", e.name))
        .on_press(move |s: &mut AppState| {
            open_op_dialog(s, FilesOpKind::Rename, edit_path.clone(), edit_name.clone());
        });
    let delete_btn = button_small_with_icon("В корзину", NavIcon::Trash, p, BtnKind::DangerOutline)
        .key(format!("fs-delete-{}", e.path))
        .label(format!("Переместить {} в корзину", e.name))
        .on_press(move |s: &mut AppState| {
            let refresh_path = s.fs_path.clone();
            let hidden = s.fs_hidden;
            s.confirm = Some(ConfirmDialog {
                title: format!("Переместить «{delete_name}» в корзину?"),
                message:
                    "Объект будет перемещён в корзину. Его можно восстановить на вкладке «Корзина»."
                        .into(),
                confirm_label: "В корзину".into(),
                action: PendingAction::FsDelete {
                    path: delete_path.clone(),
                    refresh_path,
                    name: delete_name.clone(),
                    hidden,
                },
                danger: true,
            });
        });
    if compact {
        let mut col_el = col()
            .w_full()
            .gap(6.0)
            .px(8.0)
            .py(9.0)
            .radius(9.0)
            .continuous_corners();
        if previewed {
            col_el = col_el.fill(p.surface_alt);
        }
        col_el
            .child(
                row()
                    .w_full()
                    .min_w(0.0)
                    .items_center()
                    .gap(8.0)
                    .child(kind)
                    .child(name)
                    .child(size),
            )
            .child(
                row()
                    .w_full()
                    .justify_end()
                    .items_center()
                    .gap(6.0)
                    .child(edit_btn)
                    .child(delete_btn),
            )
    } else {
        let mut row_el = row()
            .w_full()
            .items_center()
            .gap(8.0)
            .px(8.0)
            .py(9.0)
            .radius(9.0)
            .continuous_corners();
        if previewed {
            row_el = row_el.fill(p.surface_alt);
        }
        row_el
            .child(kind)
            .child(name)
            .child(row().w(74.0).justify_end().child(size))
            .child(
                row()
                    .w(214.0)
                    .justify_end()
                    .items_center()
                    .gap(6.0)
                    .child(edit_btn)
                    .child(delete_btn),
            )
    }
}

fn preview_pane(s: &AppState, p: &Palette) -> El {
    let Some(pv) = &s.fs_preview else {
        return panel(p)
            .w_full()
            .h_full()
            .min_h(0.0)
            .center()
            .padding(24.0)
            .child(
                col()
                    .key("preview-empty")
                    .items_center()
                    .transition(motion::swap())
                    .transition_motion(motion::SWAP_IN, motion::SWAP_OUT)
                    .transition_opacity_motion(motion::SWAP_IN, motion::SWAP_OUT)
                    .child(muted("Выберите файл, чтобы посмотреть его содержимое.", p).wrap()),
            );
    };
    let download_path = pv.path.clone();
    let name = pv.path.rsplit('/').next().unwrap_or(&pv.path).to_string();
    let meta = if pv.binary {
        format!("{} · двоичный файл", format_bytes(pv.size))
    } else if pv.truncated {
        format!("{} · показаны первые 64 КиБ", format_bytes(pv.size))
    } else {
        format_bytes(pv.size)
    };
    let content = col()
        .key(format!("preview-{}", pv.path))
        .w_full()
        .h_full()
        .min_h(0.0)
        .gap(8.0)
        .transition(motion::swap())
        .transition_motion(motion::SWAP_IN, motion::SWAP_OUT)
        .transition_opacity_motion(motion::SWAP_IN, motion::SWAP_OUT)
        .child(
            row()
                .w_full()
                .items_center()
                .gap(10.0)
                .child(
                    text(name)
                        .font(theme::font(13.5, 550.0))
                        .color(p.text)
                        .grow(1.0)
                        .min_w(0.0)
                        .truncate(),
                )
                .child(
                    button_small_with_icon("Скачать", NavIcon::Download, p, BtnKind::Secondary)
                        .key("fs-preview-download")
                        .label("Скачать файл на локальный компьютер")
                        .disabled(s.fs_transfer_busy)
                        .on_press(move |s: &mut AppState| {
                            if !s.fs_transfer_busy {
                                s.fs_transfer_busy = true;
                                s.send(NetCmd::FsDownload {
                                    path: download_path.clone(),
                                });
                            }
                        }),
                )
                .child(
                    button_small("Закрыть", p, BtnKind::Secondary)
                        .label("Закрыть просмотр")
                        .on_press(|s: &mut AppState| {
                            s.fs_preview = None;
                        }),
                ),
        )
        .child(small(meta, p))
        .child(
            col()
                .w_full()
                .grow(1.0)
                .min_h(0.0)
                .scroll(ScrollSpec::default())
                .fill(p.surface_alt)
                .border(1.0, p.border)
                .radius(12.0)
                .continuous_corners()
                .px(14.0)
                .py(12.0)
                .child(
                    text(if pv.binary {
                        "Двоичный файл не показывается в текстовом просмотре.".to_string()
                    } else if pv.content.is_empty() {
                        "Файл пуст.".to_string()
                    } else {
                        pv.content.clone()
                    })
                    .font(theme::mono(11.5, 400.0))
                    .color(p.text)
                    .wrap(),
                ),
        );
    panel(p)
        .w_full()
        .h_full()
        .min_h(0.0)
        .padding(14.0)
        .child(content)
}

fn enclosing_root<'a>(path: &str, roots: &'a [String]) -> Option<&'a str> {
    roots
        .iter()
        .filter(|root| {
            let root = root.as_str();
            if root == "/" {
                path.starts_with('/')
            } else {
                let trimmed = root.trim_end_matches('/');
                path == trimmed || path.starts_with(&format!("{trimmed}/"))
            }
        })
        .max_by_key(|root| root.len())
        .map(String::as_str)
}

fn breadcrumbs(path: &str, roots: &[String], p: &Palette) -> El {
    let mut row_el = row().items_center().flex_wrap().gap(2.0);
    let Some(root) = enclosing_root(path, roots) else {
        if !path.is_empty() {
            row_el = row_el.child(
                text(path.to_string())
                    .font(theme::mono(12.0, 400.0))
                    .color(p.muted),
            );
        }
        return row_el;
    };
    let root_owned = root.to_string();
    let root_label = if root == "/" {
        "корень".to_string()
    } else {
        root.to_string()
    };
    let root_target = root_owned.clone();
    row_el = row_el.child(
        text_button(&root_label, p.text)
            .key("fs-crumb-root")
            .label(format!("Открыть корень {root_label}"))
            .on_press(move |s: &mut AppState| {
                let hidden = s.fs_hidden;
                s.send(NetCmd::FsList {
                    path: root_target.clone(),
                    hidden,
                });
            }),
    );
    let mut acc = root.trim_end_matches('/').to_string();
    if acc.is_empty() {
        acc = String::new();
    }
    let relative = path.strip_prefix(root).unwrap_or("");
    for part in relative.split('/').filter(|x| !x.is_empty()) {
        acc.push('/');
        acc.push_str(part);
        let target = acc.clone();
        row_el = row_el
            .child(
                text("/".to_string())
                    .font(theme::mono(12.0, 400.0))
                    .color(p.muted),
            )
            .child(
                text_button(part, p.text)
                    .key(format!("fs-crumb-{target}"))
                    .label(format!("Открыть {target}"))
                    .on_press(move |s: &mut AppState| {
                        let hidden = s.fs_hidden;
                        s.send(NetCmd::FsList {
                            path: target.clone(),
                            hidden,
                        });
                    }),
            );
    }
    row_el
}

fn file_kind(kind: &str) -> &'static str {
    match kind {
        "dir" => "папка",
        "file" => "файл",
        "symlink" => "ссылка",
        _ => "другое",
    }
}

// ---- Operations dialog ----

fn open_op_dialog(s: &mut AppState, kind: FilesOpKind, target: String, entry_name: String) {
    let initial = if kind == FilesOpKind::Rename {
        entry_name.clone()
    } else {
        String::new()
    };
    s.files_op_kind = Some(kind);
    s.files_op_target = target;
    s.files_op_entry_name = entry_name;
    s.files_op_conflict = ConflictPolicy::KeepBoth;
    s.files_op_error = None;
    s.files_op_input = TextEdit::new(initial);
}

fn close_op_dialog(s: &mut AppState) {
    s.files_op_kind = None;
    s.files_op_target.clear();
    s.files_op_entry_name.clear();
    s.files_op_input = TextEdit::new("");
    s.files_op_conflict = ConflictPolicy::KeepBoth;
    s.files_op_error = None;
}

fn set_op_kind(s: &mut AppState, kind: FilesOpKind) {
    if s.fs_busy {
        return;
    }
    let Some(current) = s.files_op_kind else {
        return;
    };
    if current == kind {
        return;
    }
    s.files_op_kind = Some(kind);
    s.files_op_error = None;
    let initial = if kind == FilesOpKind::Rename {
        s.files_op_entry_name.clone()
    } else {
        String::new()
    };
    s.files_op_input = TextEdit::new(initial);
}

fn set_op_conflict(s: &mut AppState, conflict: ConflictPolicy) {
    if s.fs_busy {
        return;
    }
    if s.files_op_kind.is_some() && s.files_op_conflict != conflict {
        s.files_op_conflict = conflict;
        s.files_op_error = None;
    }
}

fn op_title(kind: FilesOpKind) -> &'static str {
    match kind {
        FilesOpKind::Mkdir => "Новая папка",
        FilesOpKind::Rename => "Переименовать объект",
        FilesOpKind::Move => "Перенести объект",
        FilesOpKind::Copy => "Копировать объект",
    }
}

fn op_field_label(kind: FilesOpKind) -> &'static str {
    match kind {
        FilesOpKind::Mkdir => "Название папки",
        FilesOpKind::Rename => "Новое имя",
        FilesOpKind::Move | FilesOpKind::Copy => "Папка назначения (абсолютный путь)",
    }
}

fn op_placeholder(kind: FilesOpKind) -> &'static str {
    match kind {
        FilesOpKind::Mkdir => "Например, reports",
        FilesOpKind::Rename => "Новое имя",
        FilesOpKind::Move | FilesOpKind::Copy => "Например, /home/admin/archive",
    }
}

fn op_submit_label(kind: FilesOpKind) -> &'static str {
    match kind {
        FilesOpKind::Mkdir => "Создать",
        FilesOpKind::Rename => "Переименовать",
        FilesOpKind::Move => "Перенести",
        FilesOpKind::Copy => "Копировать",
    }
}

fn conflict_hint(conflict: ConflictPolicy) -> &'static str {
    match conflict {
        ConflictPolicy::Fail => "Если объект с таким именем уже есть, операция завершится ошибкой.",
        ConflictPolicy::KeepBoth => {
            "Если имя занято, рядом появится объект с новым свободным именем."
        }
        ConflictPolicy::Overwrite => {
            "Существующие объекты с теми же именами будут заменены. Отменить это нельзя."
        }
    }
}

fn validate_name(value: &str) -> Option<&'static str> {
    if value.is_empty() {
        Some("Имя не может быть пустым.")
    } else if value.contains('/') {
        Some("Имя не должно содержать «/».")
    } else if value == "." || value == ".." {
        Some("Имена «.» и «..» недопустимы.")
    } else {
        None
    }
}

fn validate_dest(value: &str) -> Option<&'static str> {
    if value.is_empty() {
        Some("Укажите абсолютный путь к папке назначения.")
    } else if !value.starts_with('/') {
        Some("Путь назначения должен начинаться с «/».")
    } else {
        None
    }
}

fn clear_op_error(s: &mut AppState) {
    if s.files_op_kind.is_some() {
        s.files_op_error = None;
    }
}

fn submit_op_dialog(s: &mut AppState) {
    if s.fs_busy {
        s.files_op_error = Some("Дождитесь завершения текущей операции.".into());
        return;
    }
    let Some(kind) = s.files_op_kind else {
        return;
    };
    let value = s.files_op_input.text.trim().to_string();
    let validation = match kind {
        FilesOpKind::Mkdir | FilesOpKind::Rename => validate_name(&value),
        FilesOpKind::Move | FilesOpKind::Copy => validate_dest(&value),
    };
    if let Some(message) = validation {
        s.files_op_error = Some(message.to_string());
        return;
    }
    if kind == FilesOpKind::Rename && value == s.files_op_entry_name {
        s.files_op_error = Some("Имя не изменилось.".into());
        return;
    }
    let target = s.files_op_target.clone();
    let conflict = s.files_op_conflict;
    close_op_dialog(s);
    match kind {
        FilesOpKind::Mkdir => {
            s.fs_busy = true;
            s.send(NetCmd::FsMkdir {
                path: target,
                name: value,
            });
        }
        FilesOpKind::Rename => {
            s.fs_busy = true;
            s.send(NetCmd::FsRename {
                path: target,
                new_name: value,
            });
        }
        FilesOpKind::Move | FilesOpKind::Copy => {
            let (verb, title, label) = match kind {
                FilesOpKind::Move => ("перенесён", "Перенести объект?", "Перенести"),
                _ => ("скопирован", "Копировать объект?", "Копировать"),
            };
            let conflict_note = match conflict {
                ConflictPolicy::Fail => "При совпадении имён операция завершится ошибкой.",
                ConflictPolicy::KeepBoth => {
                    "При совпадении имён новый объект получит свободное имя."
                }
                ConflictPolicy::Overwrite => {
                    "При совпадении имён существующие объекты будут заменены без возможности отмены."
                }
            };
            let action = match kind {
                FilesOpKind::Move => PendingAction::FsMove {
                    paths: vec![target.clone()],
                    dest_dir: value.clone(),
                    on_conflict: conflict,
                },
                _ => PendingAction::FsCopy {
                    paths: vec![target.clone()],
                    dest_dir: value.clone(),
                    on_conflict: conflict,
                },
            };
            s.confirm = Some(ConfirmDialog {
                title: title.into(),
                message: format!("Объект {target} будет {verb} в {value}. {conflict_note}"),
                confirm_label: label.into(),
                action,
                danger: conflict == ConflictPolicy::Overwrite,
            });
        }
    }
}

fn op_dialog_key(s: &mut AppState, ev: &KeyEvent, tx: &mut Tx) -> bool {
    if matches!(ev.key, Key::Escape) {
        close_op_dialog(s);
        tx.blur();
        true
    } else {
        false
    }
}

pub fn op_dialog_overlay(s: &AppState, p: &Palette) -> El {
    let Some(kind) = s.files_op_kind else {
        return el();
    };
    el().key("fs-op-overlay")
        .absolute(0.0, 0.0)
        .w_full()
        .h_full()
        .center()
        .transition(motion::overlay_root())
        .role("dialog")
        .label(op_title(kind))
        .modal(true, |s: &mut AppState| close_op_dialog(s))
        .on_key_preview(op_dialog_key)
        .child(
            el().absolute(0.0, 0.0)
                .w_full()
                .h_full()
                .fill(p.overlay)
                .transition(Transition::opacity())
                .transition_opacity_motion(motion::SCRIM_IN, motion::SCRIM_OUT),
        )
        .child(op_dialog_card(s, p))
}

fn op_dialog_card(s: &AppState, p: &Palette) -> El {
    let Some(kind) = s.files_op_kind else {
        return el();
    };
    let is_path = matches!(kind, FilesOpKind::Move | FilesOpKind::Copy);
    let context = if kind == FilesOpKind::Mkdir {
        format!("Каталог: {}", s.files_op_target)
    } else {
        format!("Объект: {}", s.files_op_target)
    };
    let mut card = panel(p)
        .key("fs-op-dialog")
        .w_full()
        .max_w(480.0)
        .gap(12.0)
        .padding(22.0)
        .transition(motion::dialog())
        .transition_motion(motion::OVERLAY_IN, motion::OVERLAY_OUT)
        .transition_opacity_motion(motion::OVERLAY_IN, motion::OVERLAY_OUT)
        .child(
            text(op_title(kind).to_string())
                .font(theme::font(16.0, 500.0))
                .color(p.text)
                .wrap(),
        )
        .child(
            text(context)
                .font(theme::mono(11.0, 400.0))
                .color(p.muted)
                .wrap_anywhere(),
        );
    if kind != FilesOpKind::Mkdir {
        card = card.child(
            row().w_full().items_center().child(
                segmented(p)
                    .child(
                        segment(
                            "fs-op-mode",
                            "Переименовать",
                            kind == FilesOpKind::Rename,
                            p,
                        )
                        .key("fs-op-mode-rename")
                        .on_press(|s: &mut AppState| set_op_kind(s, FilesOpKind::Rename)),
                    )
                    .child(
                        segment("fs-op-mode", "Перенести", kind == FilesOpKind::Move, p)
                            .key("fs-op-mode-move")
                            .on_press(|s: &mut AppState| set_op_kind(s, FilesOpKind::Move)),
                    )
                    .child(
                        segment("fs-op-mode", "Копировать", kind == FilesOpKind::Copy, p)
                            .key("fs-op-mode-copy")
                            .on_press(|s: &mut AppState| set_op_kind(s, FilesOpKind::Copy)),
                    ),
            ),
        );
    }
    card = card.child(
        col()
            .w_full()
            .gap(4.0)
            .child(small(op_field_label(kind), p))
            .child(
                input(&s.files_op_input, p, is_path)
                    .key("fs-op-input")
                    .label(op_field_label(kind))
                    .placeholder(op_placeholder(kind), p.muted)
                    .autofocus()
                    .on_edit(|s: &mut AppState| &mut s.files_op_input)
                    .on_input_change(|s: &mut AppState, _tx: &mut Tx| clear_op_error(s))
                    .on_submit(|s: &mut AppState, _tx: &mut Tx| submit_op_dialog(s)),
            ),
    );
    if is_path {
        let policies = segmented(p)
            .child(
                segment(
                    "fs-op-policy",
                    "Не заменять",
                    s.files_op_conflict == ConflictPolicy::Fail,
                    p,
                )
                .key("fs-op-policy-fail")
                .on_press(|s: &mut AppState| set_op_conflict(s, ConflictPolicy::Fail)),
            )
            .child(
                segment(
                    "fs-op-policy",
                    "Сохранить оба",
                    s.files_op_conflict == ConflictPolicy::KeepBoth,
                    p,
                )
                .key("fs-op-policy-keep")
                .on_press(|s: &mut AppState| set_op_conflict(s, ConflictPolicy::KeepBoth)),
            )
            .child(
                segment(
                    "fs-op-policy",
                    "Заменять",
                    s.files_op_conflict == ConflictPolicy::Overwrite,
                    p,
                )
                .key("fs-op-policy-overwrite")
                .on_press(|s: &mut AppState| set_op_conflict(s, ConflictPolicy::Overwrite)),
            );
        let hint_color = if s.files_op_conflict == ConflictPolicy::Overwrite {
            p.danger
        } else {
            p.muted
        };
        card = card.child(
            col()
                .w_full()
                .gap(4.0)
                .child(small("При совпадении имён в папке назначения", p))
                .child(policies)
                .child(
                    text(conflict_hint(s.files_op_conflict).to_string())
                        .font(theme::font(11.5, 400.0))
                        .color(hint_color)
                        .wrap(),
                ),
        );
    }
    if let Some(err) = &s.files_op_error {
        card = card.child(
            row()
                .w_full()
                .items_start()
                .gap(8.0)
                .child(el().w(2.0).h(18.0).fill(p.danger))
                .child(
                    text(err.clone())
                        .font(theme::font(12.0, 400.0))
                        .color(p.danger)
                        .wrap()
                        .w(0.0)
                        .grow(1.0),
                ),
        );
    }
    card.child(
        row()
            .w_full()
            .items_center()
            .justify_end()
            .gap(8.0)
            .pt(4.0)
            .child(
                button("Отмена", p, BtnKind::Secondary)
                    .key("fs-op-cancel")
                    .on_press(|s: &mut AppState| close_op_dialog(s)),
            )
            .child(
                button(op_submit_label(kind), p, BtnKind::Primary)
                    .key("fs-op-submit")
                    .on_press(|s: &mut AppState| submit_op_dialog(s)),
            ),
    )
}

// ---- Trash ----

fn trash_pane(s: &AppState, p: &Palette, compact: bool) -> El {
    let total: u64 = s.fs_trash.iter().map(|entry| entry.size).sum();
    let summary_text =
        if !s.fs_trash_loaded || (s.fs_trash_error.is_some() && s.fs_trash.is_empty()) {
            "Корзина".to_string()
        } else if s.fs_trash.is_empty() {
            "0 объектов".to_string()
        } else {
            format!(
                "{} · {}",
                plural(s.fs_trash.len(), "объект", "объекта", "объектов"),
                format_bytes(total)
            )
        };
    let mut summary = row().w_full().items_center().gap(10.0).py(8.0).child(
        text(summary_text)
            .font(theme::font(12.5, 400.0))
            .color(p.muted),
    );
    if s.fs_busy {
        summary = summary.child(small("Выполняется…", p));
    }
    if s.fs_trash_loading {
        summary = summary.child(small("Загружаем корзину…", p));
    }
    summary = summary.child(el().grow(1.0));
    if !s.fs_trash.is_empty() {
        summary = summary.child(
            button("Очистить корзину", p, BtnKind::DangerOutline)
                .key("trash-empty")
                .label("Очистить корзину")
                .disabled(s.fs_busy || s.fs_trash_loading)
                .on_press(|s: &mut AppState| confirm_empty_trash(s)),
        );
    }
    let mut pane = panel(p)
        .w_full()
        .grow(1.0)
        .min_h(0.0)
        .gap(0.0)
        .padding(16.0)
        .mt(8.0)
        .child(summary);
    if let Some(err) = &s.fs_trash_error {
        pane = pane.child(error_panel(
            format!("Не удалось загрузить корзину: {err}"),
            refresh_trash,
            p,
        ));
    }
    if !s.fs_trash_loaded && s.fs_trash_error.is_none() {
        pane = pane.child(muted("Загружаем корзину…", p).py(10.0));
    } else if s.fs_trash.is_empty() && s.fs_trash_error.is_none() {
        pane = pane.child(
            muted(
                "Корзина пуста. Удалённые объекты появятся здесь и будут доступны для восстановления.",
                p,
            )
            .wrap()
            .py(10.0),
        );
    } else if !s.fs_trash.is_empty() {
        let mut table = col().w_full().min_w(760.0).gap(0.0);
        table = table.child(trash_header(p));
        let visible = s.fs_trash.len().min(MAX_VISIBLE_ENTRIES);
        for entry in &s.fs_trash[..visible] {
            table = table.child(trash_row(entry, s.fs_busy, p));
        }
        if s.fs_trash.len() > MAX_VISIBLE_ENTRIES {
            table = table.child(
                small(
                    format!(
                        "Показаны первые {MAX_VISIBLE_ENTRIES} из {} объектов корзины.",
                        s.fs_trash.len()
                    ),
                    p,
                )
                .wrap()
                .py(8.0),
            );
        }
        let rows = col()
            .w_full()
            .grow(1.0)
            .min_h(0.0)
            .child(responsive_table(table, compact, 760.0))
            .scroll(ScrollSpec::default());
        pane = pane.child(rows);
    }
    pane
}

fn trash_header(p: &Palette) -> El {
    row()
        .w_full()
        .items_center()
        .gap(10.0)
        .py(6.0)
        .border_sides([0.0, 0.0, 1.0, 0.0], p.border_strong)
        .child(
            row().w(0.0).grow(1.0).min_w(0.0).child(
                text("Объект".to_string())
                    .font(theme::font(11.5, 400.0))
                    .color(p.muted),
            ),
        )
        .child(
            row().w(0.0).grow(1.15).min_w(0.0).child(
                text("Исходный путь".to_string())
                    .font(theme::font(11.5, 400.0))
                    .color(p.muted),
            ),
        )
        .child(
            row().w(74.0).justify_end().child(
                text("Размер".to_string())
                    .font(theme::font(11.5, 400.0))
                    .color(p.muted),
            ),
        )
        .child(
            text("Удалён".to_string())
                .font(theme::font(11.5, 400.0))
                .color(p.muted)
                .w(126.0),
        )
        .child(row().w(236.0))
}

fn trash_row(e: &TrashEntry, busy: bool, p: &Palette) -> El {
    let restore_id = e.id.clone();
    let delete_id = e.id.clone();
    let delete_name = e.name.clone();
    let delete_path = e.original_path.clone();
    row()
        .w_full()
        .items_center()
        .gap(10.0)
        .py(8.0)
        .border_sides([0.0, 0.0, 1.0, 0.0], p.border)
        .child(
            col()
                .w(0.0)
                .grow(1.0)
                .min_w(0.0)
                .gap(2.0)
                .child(
                    text(e.name.clone())
                        .font(theme::font(12.5, 500.0))
                        .color(p.text)
                        .wrap_anywhere(),
                )
                .child(
                    text(file_kind(&e.kind).to_string())
                        .font(theme::mono(10.5, 400.0))
                        .color(p.muted),
                ),
        )
        .child(
            row().w(0.0).grow(1.15).min_w(0.0).items_center().child(
                text(e.original_path.clone())
                    .font(theme::mono(11.0, 400.0))
                    .color(p.muted)
                    .grow(1.0)
                    .min_w(0.0)
                    .truncate(),
            ),
        )
        .child(
            row().w(74.0).justify_end().child(
                text(format_bytes(e.size))
                    .font(theme::mono(11.5, 400.0))
                    .color(p.text),
            ),
        )
        .child(
            text(format_datetime_ms(e.deleted_at_ms.min(i64::MAX as u64) as i64))
                .font(theme::mono(11.0, 400.0))
                .color(p.muted)
                .w(126.0),
        )
        .child(
            row()
                .w(236.0)
                .justify_end()
                .items_center()
                .gap(6.0)
                .child(
                    button_small_with_icon("Восстановить", NavIcon::Refresh, p, BtnKind::Secondary)
                        .key(format!("trash-restore-{}", e.id))
                        .label(format!("Восстановить {}", e.name))
                        .disabled(busy)
                        .on_press(move |s: &mut AppState| restore_trash(s, restore_id.clone())),
                )
                .child(
                    button_small_with_icon("Удалить", NavIcon::Trash, p, BtnKind::DangerOutline)
                        .key(format!("trash-delete-{}", e.id))
                        .label(format!("Удалить навсегда {}", e.name))
                        .disabled(busy)
                        .on_press(move |s: &mut AppState| {
                            s.confirm = Some(ConfirmDialog {
                                title: format!("Удалить «{delete_name}» навсегда?"),
                                message: format!(
                                    "Объект {delete_path} будет удалён из корзины без возможности восстановления."
                                ),
                                confirm_label: "Удалить навсегда".into(),
                                action: PendingAction::TrashDelete {
                                    id: delete_id.clone(),
                                    name: delete_name.clone(),
                                },
                                danger: true,
                            });
                        }),
                ),
        )
}

fn restore_trash(s: &mut AppState, id: String) {
    if s.fs_busy {
        return;
    }
    s.fs_busy = true;
    s.send(NetCmd::TrashRestore { id });
}

fn confirm_empty_trash(s: &mut AppState) {
    if s.fs_busy || s.fs_trash.is_empty() {
        return;
    }
    let count = s.fs_trash.len();
    s.confirm = Some(ConfirmDialog {
        title: "Очистить корзину?".into(),
        message: format!(
            "Без возможности восстановления будет удалено: {}.",
            plural(count, "объект", "объекта", "объектов")
        ),
        confirm_label: "Очистить корзину".into(),
        action: PendingAction::TrashEmpty,
        danger: true,
    });
}

// ---- Disks ----

fn disks_pane(s: &AppState, p: &Palette, compact: bool) -> El {
    let mut body = col().w_full().gap(14.0);
    if s.disks_loading && s.disks_loaded {
        body = body.child(small("Обновляем данные о дисках…", p));
    }
    if let Some(err) = &s.disks_error {
        body = body.child(error_panel(
            format!("Не удалось загрузить диски: {err}"),
            refresh_disks,
            p,
        ));
    }
    if !s.disks_loaded && s.disks_error.is_none() {
        body = body.child(muted("Загружаем диски…", p).py(10.0));
    }
    if let Some(disks) = &s.disks {
        for warning in &disks.warnings {
            body = body.child(
                row()
                    .w_full()
                    .items_start()
                    .gap(10.0)
                    .padding(10.0)
                    .fill(p.surface)
                    .border(1.0, p.border)
                    .radius(12.0)
                    .child(el().w(2.0).h(28.0).fill(p.warn))
                    .child(
                        text(warning.clone())
                            .font(theme::font(12.0, 400.0))
                            .color(p.warn)
                            .wrap()
                            .w(0.0)
                            .grow(1.0),
                    ),
            );
        }
        let can_manage = s
            .user
            .as_ref()
            .is_some_and(|u| matches!(u.role.as_str(), "owner" | "admin"));
        body = body.child(storage_ops_panel(s, p, can_manage));

        let mut devices_panel = panel(p).w_full().gap(0.0).padding(16.0);
        devices_panel = devices_panel
            .child(h2("Устройства и разделы", p))
            .child(el().h(8.0));
        if disks.devices.is_empty() {
            devices_panel = devices_panel.child(muted("Блочные устройства не найдены.", p).py(8.0));
        } else {
            let mut table = col().w_full().min_w(620.0);
            table = table.child(devices_header(p));
            for device in &disks.devices {
                table = table.child(device_row(device, p));
                for partition in &device.partitions {
                    table = table.child(partition_row(partition, p));
                }
            }
            devices_panel = devices_panel.child(responsive_table(table, compact, 620.0));
        }
        body = body.child(devices_panel);

        if !disks.raids.is_empty() {
            let mut raids_panel = panel(p).w_full().gap(0.0).padding(16.0);
            raids_panel = raids_panel.child(h2("RAID-массивы", p)).child(el().h(8.0));
            for raid in &disks.raids {
                let mut line = row()
                    .w_full()
                    .items_center()
                    .flex_wrap()
                    .gap(10.0)
                    .py(5.0)
                    .border_sides([0.0, 0.0, 1.0, 0.0], p.border)
                    .child(
                        text(format!("{} · {}", raid.name, raid.level))
                            .font(theme::mono(11.5, 500.0))
                            .color(p.text),
                    )
                    .child(small(
                        format!(
                            "{} · дисков {}/{} · сбоев {} · {}",
                            raid.state,
                            raid.active_disks,
                            raid.raid_disks,
                            raid.failed_disks,
                            format_bytes(raid.size_bytes)
                        ),
                        p,
                    ))
                    .child(small(format!("участники: {}", raid.members.join(", ")), p).wrap());
                if can_manage {
                    let name = raid.name.clone();
                    line = line.child(
                        button_small("Остановить", p, BtnKind::DangerOutline)
                            .key(format!("storage-raid-stop-{}", raid.name))
                            .disabled(s.storage_busy)
                            .on_press(move |s: &mut AppState| {
                                if s.confirm.is_none() && s.step_up.is_none() {
                                    s.request_storage_raid_stop(&name);
                                }
                            }),
                    );
                }
                raids_panel = raids_panel.child(line);
            }
            body = body.child(raids_panel);
        }

        if !disks.luks.is_empty() {
            let mut luks_panel = panel(p).w_full().gap(0.0).padding(16.0);
            luks_panel = luks_panel.child(h2("LUKS-тома", p)).child(el().h(8.0));
            for volume in &disks.luks {
                let mut line = row()
                    .w_full()
                    .items_center()
                    .flex_wrap()
                    .gap(10.0)
                    .py(5.0)
                    .border_sides([0.0, 0.0, 1.0, 0.0], p.border)
                    .child(
                        text(volume.name.clone())
                            .font(theme::mono(11.5, 500.0))
                            .color(p.text),
                    )
                    .child(small(volume.path.clone(), p))
                    .child(small(
                        if volume.active {
                            "активен"
                        } else {
                            "не активен"
                        },
                        p,
                    ))
                    .child(small(format_bytes(volume.size_bytes), p))
                    .child(small(
                        volume.backing_device.clone().unwrap_or_else(|| "—".into()),
                        p,
                    ));
                if can_manage && volume.active {
                    let mapper = volume.name.clone();
                    line = line.child(
                        button_small("Закрыть", p, BtnKind::DangerOutline)
                            .key(format!("storage-luks-close-{}", volume.name))
                            .disabled(s.storage_busy)
                            .on_press(move |s: &mut AppState| {
                                if s.confirm.is_none() && s.step_up.is_none() {
                                    s.request_storage_luks_close(&mapper);
                                }
                            }),
                    );
                }
                luks_panel = luks_panel.child(line);
            }
            body = body.child(luks_panel);
        }

        let mut mounts_panel = panel(p).w_full().gap(0.0).padding(16.0);
        mounts_panel = mounts_panel
            .child(h2("Точки монтирования", p))
            .child(el().h(8.0));
        if disks.mounts.is_empty() {
            mounts_panel =
                mounts_panel.child(muted("Смонтированные файловые системы не найдены.", p).py(8.0));
        } else {
            let mut table = col().w_full().min_w(700.0);
            table = table.child(mounts_header(p));
            for mount in &disks.mounts {
                table = table.child(mount_row(mount, p));
            }
            mounts_panel = mounts_panel.child(responsive_table(table, compact, 700.0));
        }
        body = body.child(mounts_panel);
    } else if s.disks_loaded && s.disks_error.is_none() {
        body = body.child(muted("Данные о дисках недоступны.", p).py(10.0));
    }
    col()
        .w_full()
        .grow(1.0)
        .min_h(0.0)
        .gap(0.0)
        .child(el().h(8.0))
        .child(
            col()
                .w_full()
                .grow(1.0)
                .min_h(0.0)
                .scroll(ScrollSpec::default())
                .child(body),
        )
}

fn storage_ops_panel(s: &AppState, p: &Palette, can_manage: bool) -> El {
    let mut card = panel(p).w_full().min_w(0.0).gap(8.0).padding(16.0);
    let mut buttons = row().w_full().items_center().flex_wrap().gap(8.0);
    for (form, label, key) in [
        (
            StorageForm::RaidCreate,
            "Создать RAID",
            "storage-open-raid-create",
        ),
        (
            StorageForm::LuksFormat,
            "Форматировать LUKS",
            "storage-open-luks-format",
        ),
        (
            StorageForm::LuksOpen,
            "Открыть LUKS",
            "storage-open-luks-open",
        ),
    ] {
        buttons = buttons.child(
            button_small(
                label,
                p,
                if s.storage_form == Some(form) {
                    BtnKind::Primary
                } else {
                    BtnKind::Secondary
                },
            )
            .key(key)
            .disabled(s.storage_busy || !can_manage)
            .on_press(move |s: &mut AppState| s.open_storage_form(form)),
        );
    }
    card = card.child(
        row()
            .w_full()
            .items_center()
            .flex_wrap()
            .gap(10.0)
            .child(h2("Операции с хранилищем", p))
            .child(el().grow(1.0))
            .child(buttons),
    );
    if let Some(notice) = &s.storage_notice {
        card = card.child(
            text(notice.clone())
                .font(theme::font(11.5, 400.0))
                .color(p.muted)
                .wrap(),
        );
    }
    if !can_manage {
        return card.child(
            muted(
                "Изменение RAID и LUKS доступно владельцу и администратору с подтверждением TOTP; просмотр открыт всем.",
                p,
            )
            .wrap(),
        );
    }
    let Some(form) = s.storage_form else {
        return card.child(
            muted(
                "Создание RAID и форматирование LUKS перезаписывают данные на выбранных устройствах. Смонтированные устройства и участники RAID отклоняются; все операции требуют подтверждения TOTP.",
                p,
            )
            .wrap(),
        );
    };
    match form {
        StorageForm::RaidCreate => {
            card = card
                .child(
                    input(&s.storage_raid_name, p, true)
                        .key("storage-raid-name")
                        .label("Имя RAID-массива")
                        .placeholder("data", p.muted)
                        .on_edit(|s: &mut AppState| &mut s.storage_raid_name)
                        .on_input_change(|s: &mut AppState, _tx: &mut rune::Tx| {
                            s.storage_form_error = None;
                        }),
                )
                .child(small("Уровень RAID", p));
            let mut levels = row().w_full().items_center().flex_wrap().gap(6.0);
            for level in ["raid0", "raid1", "raid4", "raid5", "raid6", "raid10"] {
                let selected = s.storage_raid_level == level;
                levels = levels.child(
                    button_small(
                        level,
                        p,
                        if selected {
                            BtnKind::Primary
                        } else {
                            BtnKind::Secondary
                        },
                    )
                    .key(format!("storage-raid-level-{level}"))
                    .on_press(move |s: &mut AppState| {
                        s.storage_raid_level = level.to_string();
                        s.storage_form_error = None;
                    }),
                );
            }
            card = card
                .child(levels)
                .child(
                    input(&s.storage_raid_devices, p, true)
                        .key("storage-raid-devices")
                        .label("Устройства через запятую")
                        .placeholder("/dev/sdb1, /dev/sdc1", p.muted)
                        .on_edit(|s: &mut AppState| &mut s.storage_raid_devices)
                        .on_input_change(|s: &mut AppState, _tx: &mut rune::Tx| {
                            s.storage_form_error = None;
                        }),
                )
                .child(muted(
                    "Все данные на выбранных устройствах будут перезаписаны. Устройства не должны быть смонтированы или входить в другой RAID-массив.",
                    p,
                ).wrap());
        }
        StorageForm::LuksFormat | StorageForm::LuksOpen => {
            card = card.child(
                input(&s.storage_device, p, true)
                    .key("storage-luks-device")
                    .label("Устройство")
                    .placeholder("/dev/sdb1", p.muted)
                    .on_edit(|s: &mut AppState| &mut s.storage_device)
                    .on_input_change(|s: &mut AppState, _tx: &mut rune::Tx| {
                        s.storage_form_error = None;
                    }),
            );
            if form == StorageForm::LuksOpen {
                card = card.child(
                    input(&s.storage_mapper, p, true)
                        .key("storage-luks-mapper")
                        .label("Имя тома (/dev/mapper/<имя>)")
                        .placeholder("data", p.muted)
                        .on_edit(|s: &mut AppState| &mut s.storage_mapper)
                        .on_input_change(|s: &mut AppState, _tx: &mut rune::Tx| {
                            s.storage_form_error = None;
                        }),
                );
            }
            card = card
                .child(
                    input(&s.storage_passphrase, p, false)
                        .key("storage-luks-passphrase")
                        .label("Парольная фраза LUKS")
                        .secure()
                        .placeholder("Не короче 12 символов", p.muted)
                        .on_edit(|s: &mut AppState| &mut s.storage_passphrase)
                        .on_input_change(|s: &mut AppState, _tx: &mut rune::Tx| {
                            s.storage_form_error = None;
                        })
                        .on_submit(|s: &mut AppState, _tx: &mut rune::Tx| {
                            s.submit_storage_form();
                        }),
                )
                .child(
                    muted(
                        if form == StorageForm::LuksFormat {
                            "Все данные на устройстве будут перезаписаны. Парольная фраза передаётся только root-helper через stdin и не сохраняется."
                        } else {
                            "Парольная фраза передаётся только root-helper через stdin и не сохраняется; том появится как /dev/mapper/<имя>."
                        },
                        p,
                    )
                    .wrap(),
                );
        }
    }
    if let Some(err) = &s.storage_form_error {
        card = card.child(
            text(err.clone())
                .font(theme::font(11.5, 400.0))
                .color(p.danger)
                .wrap(),
        );
    }
    let submit_label = match form {
        StorageForm::RaidCreate => "Создать RAID",
        StorageForm::LuksFormat => "Форматировать LUKS",
        StorageForm::LuksOpen => "Открыть LUKS",
    };
    card = card.child(
        row()
            .w_full()
            .items_center()
            .flex_wrap()
            .gap(8.0)
            .py(4.0)
            .child(
                button_small(
                    if s.storage_busy {
                        "Выполняется…"
                    } else {
                        submit_label
                    },
                    p,
                    BtnKind::Primary,
                )
                .key("storage-submit")
                .disabled(s.storage_busy)
                .on_press(|s: &mut AppState| s.submit_storage_form()),
            )
            .child(
                button_small("Отмена", p, BtnKind::Secondary)
                    .key("storage-cancel")
                    .disabled(s.storage_busy)
                    .on_press(|s: &mut AppState| {
                        if !s.storage_busy {
                            s.storage_form = None;
                            s.storage_form_error = None;
                            s.storage_passphrase = TextEdit::new("");
                        }
                    }),
            ),
    );
    card
}

fn devices_header(p: &Palette) -> El {
    row()
        .w_full()
        .items_center()
        .gap(10.0)
        .py(6.0)
        .child(
            row().w(0.0).grow(1.0).min_w(0.0).child(
                text("Устройство".to_string())
                    .font(theme::font(11.5, 400.0))
                    .color(p.muted),
            ),
        )
        .child(
            text("Тип".to_string())
                .font(theme::font(11.5, 400.0))
                .color(p.muted)
                .w(110.0),
        )
        .child(
            row().w(96.0).justify_end().child(
                text("Размер".to_string())
                    .font(theme::font(11.5, 400.0))
                    .color(p.muted),
            ),
        )
}

fn device_row(device: &DiskDevice, p: &Palette) -> El {
    row()
        .w_full()
        .items_center()
        .gap(10.0)
        .py(8.0)
        .border_sides([0.0, 0.0, 1.0, 0.0], p.border)
        .child(
            col()
                .w(0.0)
                .grow(1.0)
                .min_w(0.0)
                .gap(2.0)
                .child(
                    row()
                        .items_center()
                        .gap(8.0)
                        .child(
                            text(device.name.clone())
                                .font(theme::mono(12.5, 500.0))
                                .color(p.text),
                        )
                        .child(
                            text(device.path.clone())
                                .font(theme::mono(10.5, 400.0))
                                .color(p.muted),
                        ),
                )
                .child(
                    text(
                        device
                            .model
                            .clone()
                            .unwrap_or_else(|| "Модель не определена".into()),
                    )
                    .font(theme::font(11.5, 400.0))
                    .color(p.muted)
                    .truncate(),
                ),
        )
        .child(
            text(disk_kind(device.rotational, device.removable).to_string())
                .font(theme::font(12.0, 400.0))
                .color(p.muted)
                .w(110.0),
        )
        .child(
            row().w(96.0).justify_end().child(
                text(format_bytes(device.size_bytes))
                    .font(theme::mono(11.5, 400.0))
                    .color(p.text),
            ),
        )
}

fn partition_row(part: &DiskPartition, p: &Palette) -> El {
    let mount = part
        .mount_point
        .clone()
        .map(|point| format!("смонтирован в {point}"))
        .unwrap_or_else(|| "не смонтирован".into());
    let uuid = part
        .uuid
        .as_ref()
        .map(|value| format!("UUID {value}"))
        .unwrap_or_else(|| "UUID не указан".into());
    let meta = format!("{mount} · {uuid}");
    row()
        .w_full()
        .items_center()
        .gap(10.0)
        .pl(20.0)
        .py(6.0)
        .border_sides([0.0, 0.0, 1.0, 0.0], p.border)
        .child(
            col()
                .w(0.0)
                .grow(1.0)
                .min_w(0.0)
                .gap(2.0)
                .child(
                    row()
                        .items_center()
                        .gap(8.0)
                        .child(
                            text(part.name.clone())
                                .font(theme::mono(12.0, 400.0))
                                .color(p.text),
                        )
                        .child(
                            text(part.path.clone())
                                .font(theme::mono(10.5, 400.0))
                                .color(p.muted),
                        ),
                )
                .child(
                    text(meta)
                        .font(theme::font(11.5, 400.0))
                        .color(p.muted)
                        .wrap_anywhere(),
                ),
        )
        .child(
            text(part.fs_type.clone().unwrap_or_else(|| "ФС нет".into()))
                .font(theme::mono(11.0, 400.0))
                .color(p.muted)
                .w(110.0),
        )
        .child(
            row().w(96.0).justify_end().child(
                text(format_bytes(part.size_bytes))
                    .font(theme::mono(11.5, 400.0))
                    .color(p.text),
            ),
        )
}

fn mounts_header(p: &Palette) -> El {
    row()
        .w_full()
        .items_center()
        .gap(12.0)
        .py(6.0)
        .child(
            row().w(0.0).grow(1.0).min_w(0.0).child(
                text("Точка монтирования".to_string())
                    .font(theme::font(11.5, 400.0))
                    .color(p.muted),
            ),
        )
        .child(
            row().w(240.0).child(
                text("Занято".to_string())
                    .font(theme::font(11.5, 400.0))
                    .color(p.muted),
            ),
        )
        .child(
            row().w(74.0).justify_end().child(
                text("Иноды".to_string())
                    .font(theme::font(11.5, 400.0))
                    .color(p.muted),
            ),
        )
}

fn mount_row(mount: &StorageMount, p: &Palette) -> El {
    let frac = if mount.total_bytes > 0 {
        (mount.used_bytes as f32 / mount.total_bytes as f32).clamp(0.0, 1.0)
    } else {
        0.0
    };
    let pct = frac * 100.0;
    let color = if frac >= 0.9 {
        p.danger
    } else if frac >= 0.75 {
        p.warn
    } else {
        p.accent
    };
    let source = if mount.fs_type.is_empty() {
        mount.source.clone()
    } else {
        format!("{} · {}", mount.source, mount.fs_type)
    };
    let inodes = if mount.inodes_total > 0 {
        format_pct(mount.inodes_used as f32 / mount.inodes_total as f32 * 100.0)
    } else {
        "нет данных".to_string()
    };
    row()
        .w_full()
        .items_center()
        .gap(12.0)
        .py(10.0)
        .border_sides([0.0, 0.0, 1.0, 0.0], p.border)
        .child(
            col()
                .w(0.0)
                .grow(1.0)
                .min_w(0.0)
                .gap(2.0)
                .child(
                    text(mount.target.clone())
                        .font(theme::mono(12.5, 500.0))
                        .color(p.text)
                        .wrap_anywhere(),
                )
                .child(
                    text(source)
                        .font(theme::mono(10.5, 400.0))
                        .color(p.muted)
                        .wrap_anywhere(),
                ),
        )
        .child(
            col()
                .w(240.0)
                .gap(4.0)
                .child(progress(p, frac, color, 2.0))
                .child(
                    row()
                        .w_full()
                        .items_center()
                        .justify_between()
                        .gap(8.0)
                        .child(
                            text(format!(
                                "{} из {}",
                                format_bytes(mount.used_bytes),
                                format_bytes(mount.total_bytes)
                            ))
                            .font(theme::mono(10.5, 400.0))
                            .color(p.muted)
                            .truncate(),
                        )
                        .child(
                            text(format_pct(pct))
                                .font(theme::mono(11.5, 500.0))
                                .color(p.text),
                        ),
                ),
        )
        .child(
            row()
                .w(74.0)
                .justify_end()
                .child(text(inodes).font(theme::mono(11.0, 400.0)).color(p.muted)),
        )
}

fn disk_kind(rotational: bool, removable: bool) -> &'static str {
    if removable {
        "съёмный"
    } else if rotational {
        "HDD"
    } else {
        "SSD"
    }
}

fn format_pct(pct: f32) -> String {
    if !pct.is_finite() || pct <= 0.0 {
        return "0%".into();
    }
    if pct < 1.0 {
        return "<1%".into();
    }
    if pct >= 99.5 {
        return "100%".into();
    }
    format!("{pct:.0}%")
}

fn error_panel(message: String, retry: fn(&mut AppState), p: &Palette) -> El {
    row()
        .w_full()
        .items_start()
        .gap(12.0)
        .py(10.0)
        .child(el().w(2.0).h(40.0).fill(p.danger))
        .child(
            col()
                .w(0.0)
                .grow(1.0)
                .gap(8.0)
                .child(
                    text(message)
                        .font(theme::font(12.5, 400.0))
                        .color(p.danger)
                        .wrap(),
                )
                .child(
                    button_small("Повторить", p, BtnKind::Secondary)
                        .label("Повторить запрос")
                        .on_press(move |s: &mut AppState| retry(s)),
                ),
        )
}

// ---- Upload dialog ----

fn open_upload_dialog(s: &mut AppState) {
    if s.fs_path.is_empty() || s.fs_transfer_busy {
        return;
    }
    s.fs_upload_open = true;
    s.fs_upload_local = TextEdit::new("");
    s.fs_upload_name = TextEdit::new("");
    s.fs_upload_overwrite = false;
    s.fs_upload_error = None;
}

fn close_upload_dialog(s: &mut AppState) {
    s.fs_upload_open = false;
    s.fs_upload_local = TextEdit::new("");
    s.fs_upload_name = TextEdit::new("");
    s.fs_upload_overwrite = false;
    s.fs_upload_error = None;
}

fn clear_upload_error(s: &mut AppState) {
    if s.fs_upload_open {
        s.fs_upload_error = None;
    }
}

fn upload_target_name(local: &str, name: &str) -> Result<String, &'static str> {
    let trimmed = name.trim();
    let chosen = if trimmed.is_empty() {
        local.rsplit(['/', '\\']).next().unwrap_or("").trim()
    } else {
        trimmed
    };
    if chosen.is_empty() {
        return Err("Укажите имя файла на сервере.");
    }
    if chosen == "." || chosen == ".." || chosen.contains('/') || chosen.contains('\\') {
        return Err("Имя файла на сервере не должно содержать «/» или «\\».");
    }
    if chosen.chars().any(char::is_control) {
        return Err("Имя файла содержит управляющие символы.");
    }
    Ok(chosen.to_string())
}

fn submit_upload(s: &mut AppState) {
    if s.fs_transfer_busy {
        s.fs_upload_error = Some("Дождитесь завершения текущей передачи.".into());
        return;
    }
    let local = s.fs_upload_local.text.trim().to_string();
    if local.is_empty() {
        s.fs_upload_error = Some("Укажите путь к локальному файлу.".into());
        return;
    }
    let name = match upload_target_name(&local, &s.fs_upload_name.text) {
        Ok(name) => name,
        Err(message) => {
            s.fs_upload_error = Some(message.into());
            return;
        }
    };
    if s.fs_path.is_empty() {
        s.fs_upload_error = Some("Сначала дождитесь загрузки каталога.".into());
        return;
    }
    let remote_path = if s.fs_path == "/" {
        format!("/{name}")
    } else {
        format!("{}/{}", s.fs_path.trim_end_matches('/'), name)
    };
    let overwrite = s.fs_upload_overwrite;
    close_upload_dialog(s);
    s.fs_transfer_busy = true;
    s.send(NetCmd::FsUpload {
        local_path: local,
        remote_path,
        overwrite,
    });
}

fn upload_dialog_key(s: &mut AppState, ev: &KeyEvent, tx: &mut Tx) -> bool {
    if matches!(ev.key, Key::Escape) {
        close_upload_dialog(s);
        tx.blur();
        true
    } else {
        false
    }
}

pub fn upload_dialog_overlay(s: &AppState, p: &Palette) -> El {
    if !s.fs_upload_open {
        return el();
    }
    el().key("fs-upload-overlay")
        .absolute(0.0, 0.0)
        .w_full()
        .h_full()
        .center()
        .transition(motion::overlay_root())
        .role("dialog")
        .label("Загрузить файл")
        .modal(true, |s: &mut AppState| close_upload_dialog(s))
        .on_key_preview(upload_dialog_key)
        .child(
            el().absolute(0.0, 0.0)
                .w_full()
                .h_full()
                .fill(p.overlay)
                .transition(Transition::opacity())
                .transition_opacity_motion(motion::SCRIM_IN, motion::SCRIM_OUT),
        )
        .child(upload_dialog_card(s, p))
}

fn upload_dialog_card(s: &AppState, p: &Palette) -> El {
    let mut card = panel(p)
        .key("fs-upload-dialog")
        .w_full()
        .max_w(520.0)
        .gap(12.0)
        .padding(22.0)
        .transition(motion::dialog())
        .transition_motion(motion::OVERLAY_IN, motion::OVERLAY_OUT)
        .transition_opacity_motion(motion::OVERLAY_IN, motion::OVERLAY_OUT)
        .child(
            text("Загрузить файл".to_string())
                .font(theme::font(16.0, 500.0))
                .color(p.text)
                .wrap(),
        )
        .child(
            text(format!("Каталог назначения: {}", s.fs_path))
                .font(theme::mono(11.0, 400.0))
                .color(p.muted)
                .wrap_anywhere(),
        )
        .child(
            col()
                .w_full()
                .gap(4.0)
                .child(small("Локальный путь к файлу", p))
                .child(
                    input(&s.fs_upload_local, p, true)
                        .key("fs-upload-local")
                        .label("Локальный путь к файлу")
                        .placeholder("/home/user/report.pdf", p.muted)
                        .autofocus()
                        .on_edit(|s: &mut AppState| &mut s.fs_upload_local)
                        .on_input_change(|s: &mut AppState, _tx: &mut Tx| clear_upload_error(s))
                        .on_submit(|s: &mut AppState, _tx: &mut Tx| submit_upload(s)),
                ),
        )
        .child(
            col()
                .w_full()
                .gap(4.0)
                .child(small("Имя файла на сервере (необязательно)", p))
                .child(
                    input(&s.fs_upload_name, p, true)
                        .key("fs-upload-name")
                        .label("Имя файла на сервере")
                        .placeholder("как в локальном пути", p.muted)
                        .on_edit(|s: &mut AppState| &mut s.fs_upload_name)
                        .on_input_change(|s: &mut AppState, _tx: &mut Tx| clear_upload_error(s))
                        .on_submit(|s: &mut AppState, _tx: &mut Tx| submit_upload(s)),
                ),
        )
        .child(
            col()
                .w_full()
                .gap(4.0)
                .child(small("Если файл с таким именем уже есть", p))
                .child(
                    segmented(p)
                        .child(
                            segment(
                                "fs-upload-overwrite",
                                "Не заменять",
                                !s.fs_upload_overwrite,
                                p,
                            )
                            .key("fs-upload-overwrite-off")
                            .on_press(|s: &mut AppState| {
                                if !s.fs_transfer_busy {
                                    s.fs_upload_overwrite = false;
                                    clear_upload_error(s);
                                }
                            }),
                        )
                        .child(
                            segment("fs-upload-overwrite", "Заменять", s.fs_upload_overwrite, p)
                                .key("fs-upload-overwrite-on")
                                .on_press(|s: &mut AppState| {
                                    if !s.fs_transfer_busy {
                                        s.fs_upload_overwrite = true;
                                        clear_upload_error(s);
                                    }
                                }),
                        ),
                )
                .child(
                    text(
                        if s.fs_upload_overwrite {
                            "Существующий файл будет заменён; потребуется подтверждение TOTP."
                        } else {
                            "Если файл уже существует, загрузка завершится ошибкой."
                        }
                        .to_string(),
                    )
                    .font(theme::font(11.5, 400.0))
                    .color(if s.fs_upload_overwrite {
                        p.danger
                    } else {
                        p.muted
                    })
                    .wrap(),
                ),
        );
    if let Some(err) = &s.fs_upload_error {
        card = card.child(
            row()
                .w_full()
                .items_start()
                .gap(8.0)
                .child(el().w(2.0).h(18.0).fill(p.danger))
                .child(
                    text(err.clone())
                        .font(theme::font(12.0, 400.0))
                        .color(p.danger)
                        .wrap()
                        .w(0.0)
                        .grow(1.0),
                ),
        );
    }
    card.child(
        row()
            .w_full()
            .items_center()
            .justify_end()
            .gap(8.0)
            .pt(4.0)
            .child(
                button("Отмена", p, BtnKind::Secondary)
                    .key("fs-upload-cancel")
                    .on_press(|s: &mut AppState| close_upload_dialog(s)),
            )
            .child(
                button("Загрузить", p, BtnKind::Primary)
                    .key("fs-upload-submit")
                    .on_press(|s: &mut AppState| submit_upload(s)),
            ),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_file_names_and_destinations() {
        assert!(validate_name("").is_some());
        assert!(validate_name("a/b").is_some());
        assert!(validate_name("..").is_some());
        assert!(validate_name("reports").is_none());
        assert!(validate_dest("").is_some());
        assert!(validate_dest("home/admin").is_some());
        assert!(validate_dest("/home/admin").is_none());
    }

    fn app_view(s: &AppState, cx: &mut Cx<AppState>) -> El {
        let p = theme::base_light();
        let mut root = col().w_full().h_full().child(view(s, cx, &p));
        if s.files_tab == FilesTab::Files && s.files_op_kind.is_some() {
            root = root.child(op_dialog_overlay(s, &p));
        }
        root
    }

    fn click(rt: &mut rune::Runtime<AppState>, key: &str) {
        let (x, y) = rt.find(key).unwrap_or_else(|| panic!("missing {key}"));
        rt.pointer_down(x, y);
        rt.pointer_up(x, y);
        rt.frame(0.0);
    }

    #[test]
    fn new_folder_dialog_uses_files_state() {
        let mut rt = rune::Runtime::new(
            AppState::new(),
            app_view,
            (1280.0, 800.0),
            rune::Env::new(true, 1.0),
        );
        rt.frame(0.0);
        click(&mut rt, "fs-new-folder");
        assert_eq!(rt.state.files_op_kind, Some(FilesOpKind::Mkdir));
        assert!(rt.find("fs-op-input").is_some());
        click(&mut rt, "fs-op-input");
        rt.key(rune::KeyEvent {
            key: rune::Key::Text("reports".into()),
            mods: rune::Mods::default(),
        });
        rt.frame(0.0);
        assert_eq!(rt.state.files_op_input.text, "reports");
        assert!(rt.state.pair_input.text.is_empty());
        click(&mut rt, "fs-op-submit");
        assert_eq!(rt.state.files_op_kind, None);
        assert!(rt.state.fs_busy);
        assert!(rt.state.pair_input.text.is_empty());
    }

    #[test]
    fn op_dialog_uses_files_state_and_leaves_pair_input_alone() {
        let mut s = AppState::new();
        s.pair_input = TextEdit::new("PAIR-CODE");
        open_op_dialog(
            &mut s,
            FilesOpKind::Mkdir,
            "/home/admin".into(),
            String::new(),
        );
        assert_eq!(s.files_op_kind, Some(FilesOpKind::Mkdir));
        assert_eq!(s.files_op_conflict, ConflictPolicy::KeepBoth);
        assert_eq!(s.pair_input.text, "PAIR-CODE");

        s.files_op_input = TextEdit::new("reports");
        submit_op_dialog(&mut s);
        assert!(s.fs_busy);
        assert_eq!(s.files_op_kind, None);
        assert_eq!(s.pair_input.text, "PAIR-CODE");

        s.fs_busy = false;
        open_op_dialog(
            &mut s,
            FilesOpKind::Rename,
            "/home/admin/a".into(),
            "a".into(),
        );
        assert_eq!(s.files_op_input.text, "a");
        set_op_kind(&mut s, FilesOpKind::Move);
        assert_eq!(s.files_op_kind, Some(FilesOpKind::Move));
        assert_eq!(s.files_op_input.text, "");
        set_op_conflict(&mut s, ConflictPolicy::Overwrite);
        assert_eq!(s.files_op_conflict, ConflictPolicy::Overwrite);
        close_op_dialog(&mut s);
        assert_eq!(s.files_op_kind, None);
        assert_eq!(s.pair_input.text, "PAIR-CODE");
    }

    #[test]
    fn formats_percentages_and_disk_kinds() {
        assert_eq!(format_pct(0.0), "0%");
        assert_eq!(format_pct(0.4), "<1%");
        assert_eq!(format_pct(33.4), "33%");
        assert_eq!(format_pct(99.6), "100%");
        assert_eq!(disk_kind(false, false), "SSD");
        assert_eq!(disk_kind(true, false), "HDD");
        assert_eq!(disk_kind(true, true), "съёмный");
    }
    #[test]
    fn move_and_copy_open_confirmation_without_sending_commands() {
        for kind in [FilesOpKind::Move, FilesOpKind::Copy] {
            let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
            let mut s = AppState::new();
            s.cmd_tx = Some(tx);
            open_op_dialog(&mut s, kind, "/home/admin/a".into(), "a".into());
            s.files_op_input = TextEdit::new("/home/admin/archive");
            set_op_conflict(&mut s, ConflictPolicy::Overwrite);
            submit_op_dialog(&mut s);
            assert_eq!(s.files_op_kind, None);
            let confirm = s.confirm.as_ref().expect("confirmation dialog");
            assert!(confirm.danger);
            assert!(confirm.message.contains("/home/admin/a"));
            assert!(confirm.message.contains("/home/admin/archive"));
            assert!(confirm.message.contains("заменены"));
            assert!(!s.fs_busy, "busy starts only after confirmation");
            assert!(rx.try_recv().is_err(), "no command before confirm");
            match kind {
                FilesOpKind::Move => assert!(matches!(
                    &confirm.action,
                    PendingAction::FsMove { paths, dest_dir, on_conflict }
                        if paths == &vec!["/home/admin/a".to_string()]
                            && dest_dir == "/home/admin/archive"
                            && *on_conflict == ConflictPolicy::Overwrite
                )),
                FilesOpKind::Copy => assert!(matches!(
                    &confirm.action,
                    PendingAction::FsCopy { paths, dest_dir, on_conflict }
                        if paths == &vec!["/home/admin/a".to_string()]
                            && dest_dir == "/home/admin/archive"
                            && *on_conflict == ConflictPolicy::Overwrite
                )),
                _ => unreachable!(),
            }
        }

        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let mut s = AppState::new();
        s.cmd_tx = Some(tx);
        open_op_dialog(
            &mut s,
            FilesOpKind::Move,
            "/home/admin/a".into(),
            "a".into(),
        );
        s.files_op_input = TextEdit::new("/home/admin/archive");
        submit_op_dialog(&mut s);
        let mut rt = rune::Runtime::new(
            s,
            crate::view::view,
            (1280.0, 800.0),
            rune::Env::new(true, 1.0),
        );
        rt.frame(0.0);
        click(&mut rt, "confirm-ok");
        assert!(rt.state.confirm.is_none());
        assert!(rt.state.fs_busy);
        assert!(matches!(
            rx.try_recv().unwrap(),
            NetCmd::FsMove { paths, dest_dir, .. }
                if paths == vec!["/home/admin/a".to_string()]
                    && dest_dir == "/home/admin/archive"
        ));
    }

    #[test]
    fn busy_op_dialog_reports_inline_error() {
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let mut s = AppState::new();
        s.cmd_tx = Some(tx);
        open_op_dialog(
            &mut s,
            FilesOpKind::Mkdir,
            "/home/admin".into(),
            String::new(),
        );
        s.files_op_input = TextEdit::new("reports");
        s.fs_busy = true;
        submit_op_dialog(&mut s);
        assert_eq!(s.files_op_kind, Some(FilesOpKind::Mkdir));
        assert!(
            s.files_op_error
                .as_deref()
                .is_some_and(|m| m.contains("Дождитесь"))
        );
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn search_requires_loaded_directory_and_clear_cancels_pending() {
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let mut s = AppState::new();
        s.cmd_tx = Some(tx);
        s.fs_search_query = TextEdit::new("отчёт");
        submit_search(&mut s);
        assert!(
            s.fs_search_error
                .as_deref()
                .is_some_and(|m| m.contains("загрузки"))
        );
        assert!(!s.fs_search_loading);
        assert!(rx.try_recv().is_err());

        s.fs_path = "/home/admin".into();
        submit_search(&mut s);
        assert!(s.fs_search_loading);
        assert!(s.fs_search_pending.is_some());
        assert!(matches!(rx.try_recv().unwrap(), NetCmd::FsSearch { .. }));
        s.fs_search = Some(crate::mock::demo_search());
        s.fs_search_error = Some("old".into());
        clear_search(&mut s);
        assert!(s.fs_search_query.text.is_empty());
        assert!(s.fs_search.is_none());
        assert!(s.fs_search_error.is_none());
        assert!(s.fs_search_pending.is_none());
        assert!(!s.fs_search_loading);
    }

    #[test]
    fn upload_dialog_validates_and_sends_upload_command() {
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let mut s = AppState::new();
        s.cmd_tx = Some(tx);
        s.fs_path = "/home/admin".into();

        open_upload_dialog(&mut s);
        assert!(s.fs_upload_open);
        submit_upload(&mut s);
        assert!(
            s.fs_upload_error
                .as_deref()
                .is_some_and(|m| m.contains("локальному"))
        );
        assert!(!s.fs_transfer_busy);
        assert!(rx.try_recv().is_err());

        s.fs_upload_local = TextEdit::new("C:\\Users\\me\\report.pdf");
        s.fs_upload_name = TextEdit::new("../escape");
        submit_upload(&mut s);
        assert!(
            s.fs_upload_error
                .as_deref()
                .is_some_and(|m| m.contains("не должно"))
        );
        assert!(s.fs_upload_open);
        assert!(rx.try_recv().is_err());

        s.fs_upload_name = TextEdit::new("");
        submit_upload(&mut s);
        assert!(!s.fs_upload_open);
        assert!(s.fs_transfer_busy);
        assert!(matches!(
            rx.try_recv().unwrap(),
            NetCmd::FsUpload { local_path, remote_path, overwrite }
                if local_path == "C:\\Users\\me\\report.pdf"
                    && remote_path == "/home/admin/report.pdf"
                    && !overwrite
        ));

        s.fs_transfer_busy = false;
        open_upload_dialog(&mut s);
        s.fs_upload_local = TextEdit::new("/tmp/a.bin");
        s.fs_upload_name = TextEdit::new("renamed.bin");
        s.fs_upload_overwrite = true;
        s.fs_path = "/".into();
        submit_upload(&mut s);
        assert!(matches!(
            rx.try_recv().unwrap(),
            NetCmd::FsUpload { remote_path, overwrite, .. }
                if remote_path == "/renamed.bin" && overwrite
        ));

        s.fs_transfer_busy = true;
        open_upload_dialog(&mut s);
        assert!(
            !s.fs_upload_open,
            "busy transfer must not reopen the dialog"
        );
    }

    #[test]
    fn breadcrumbs_start_at_enclosing_configured_root() {
        let roots = vec!["/".to_string(), "/home/admin".to_string()];
        assert_eq!(
            enclosing_root("/home/admin/apps/demo", &roots),
            Some("/home/admin")
        );
        assert_eq!(enclosing_root("/home/admin", &roots), Some("/home/admin"));
        assert_eq!(enclosing_root("/home/admin2", &roots), Some("/"));
        assert_eq!(
            enclosing_root("/srv/data", &["/home/admin".to_string()]),
            None
        );

        let mut s = AppState::new();
        s.fs_path = "/home/admin/apps/demo/src".into();
        s.fs_roots = vec!["/home/admin".into()];
        s.fs_loaded = true;
        let mut rt = rune::Runtime::new(s, app_view, (1280.0, 800.0), rune::Env::new(true, 1.0));
        rt.frame(0.0);
        assert!(rt.find("fs-crumb-root").is_some());
        assert!(rt.find("fs-crumb-/home/admin/apps/demo").is_some());
        assert!(rt.find("fs-crumb-/home/admin/apps/demo/src").is_some());
        let keys: Vec<String> = rt.elements().into_iter().filter_map(|el| el.key).collect();
        assert!(keys.iter().any(|k| k == "fs-crumb-root"));
        assert!(!keys.iter().any(|k| k == "fs-crumb-/home"));
    }
}
