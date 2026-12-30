use std::io::Cursor;
use std::path::PathBuf;
use std::time::Duration;

use serde_json::json;
use trihelm_client_core::{ClientError, StoredTokens, TokenStore};
use trihelm_protocol::{FirewallAction, FirewallRule, RpcError};
use trihelmctl::cli::{
    ConflictArg, DockerLogsArgs, ScopeArg, ScopeValue, ServiceLogsArgs, SortArg, SshAddArgs,
};
use trihelmctl::commands::auth::read_login_stdin_from;
use trihelmctl::commands::{
    COMPOSE_TIMEOUT_FLOOR, CommandContext, HELPER_TIMEOUT_FLOOR, docker, files, firewall, monitor,
    net, parse_confirmation, parse_step_up_code, profile_tokens_path, read_step_up_code_line,
    services, ssh,
};
use trihelmctl::error::CliError;

#[test]
fn login_stdin_reads_two_lines_and_preserves_password_spaces() {
    let mut reader = Cursor::new(b"secret pass \r\n123456\r\n".to_vec());
    let (password, code) = read_login_stdin_from(&mut reader).unwrap();
    assert_eq!(password, "secret pass ");
    assert_eq!(code, "123456");

    let mut reader = Cursor::new(b"pass\n 654321 \n".to_vec());
    let (password, code) = read_login_stdin_from(&mut reader).unwrap();
    assert_eq!(password, "pass");
    assert_eq!(code, "654321");
}

#[test]
fn login_stdin_rejects_missing_or_empty_lines_as_usage_errors() {
    for input in [
        &b""[..],
        &b"\n123456\n"[..],
        &b"pass\n"[..],
        &b"pass\n\n"[..],
    ] {
        let mut reader = Cursor::new(input.to_vec());
        let err = read_login_stdin_from(&mut reader).unwrap_err();
        assert_eq!(err.code, 2, "input {input:?}");
    }
}

#[test]
fn client_errors_map_to_friendly_exit_code_1() {
    let step_up = CliError::from_client(
        "services.action",
        ClientError::Rpc(RpcError::step_up_required()),
    );
    assert_eq!(step_up.code, 1);
    assert!(
        step_up
            .message
            .to_lowercase()
            .contains("требуется подтверждение totp"),
        "{}",
        step_up.message
    );
    assert!(
        step_up.message.contains("1003"),
        "RPC code must be visible: {}",
        step_up.message
    );

    let missing = CliError::from_client(
        "services.show",
        ClientError::Rpc(RpcError::method_not_found("services.show")),
    );
    assert_eq!(missing.code, 1);
    assert!(
        missing.message.contains("services.show"),
        "{}",
        missing.message
    );
    assert!(
        missing.message.to_lowercase().contains("недоступ"),
        "{}",
        missing.message
    );
    assert!(
        missing.message.contains("-32601"),
        "RPC code must be visible: {}",
        missing.message
    );

    let conflict = CliError::from_client(
        "services.action",
        ClientError::Rpc(RpcError::new(
            trihelm_protocol::ERR_CONFLICT,
            "конфликт состояния",
        )),
    );
    assert!(
        conflict.message.contains("конфликт состояния") && conflict.message.contains("1006"),
        "{}",
        conflict.message
    );

    let transport = CliError::from_client(
        "GET /api/v1/info",
        ClientError::Transport("нет связи".into()),
    );
    assert_eq!(transport.code, 1);
    assert!(
        transport.message.contains("нет связи"),
        "{}",
        transport.message
    );

    assert_eq!(CliError::usage("bad").code, 2);
    assert_eq!(CliError::api("bad").code, 1);
}

#[test]
fn services_request_params() {
    assert_eq!(services::list_params("user"), json!({"scope": "user"}));
    assert_eq!(
        services::show_params("nginx.service", "system"),
        json!({"name": "nginx.service", "scope": "system"})
    );
    assert_eq!(
        services::action_params("nginx.service", "system", "reset-failed"),
        json!({"name": "nginx.service", "scope": "system", "action": "reset-failed"})
    );
    let full = ServiceLogsArgs {
        name: "nginx".into(),
        scope: ScopeArg {
            scope: ScopeValue::System,
        },
        lines: 50,
        since: Some("1 hour ago".into()),
        priority: Some("err".into()),
    };
    assert_eq!(
        services::logs_params(&full),
        json!({
            "name": "nginx",
            "scope": "system",
            "lines": 50,
            "since": "1 hour ago",
            "priority": "err"
        })
    );
    let minimal = ServiceLogsArgs {
        name: "nginx".into(),
        scope: ScopeArg {
            scope: ScopeValue::User,
        },
        lines: 120,
        since: None,
        priority: None,
    };
    assert_eq!(
        services::logs_params(&minimal),
        json!({"name": "nginx", "scope": "user", "lines": 120})
    );
}

#[test]
fn docker_request_params() {
    let args = DockerLogsArgs {
        id: "abc123".into(),
        tail: 50,
        since: Some(1_700_000_000),
        timestamps: true,
    };
    assert_eq!(
        docker::logs_params(&args),
        json!({
            "id": "abc123",
            "tail": 50,
            "since": 1_700_000_000,
            "timestamps": true
        })
    );
    let minimal = DockerLogsArgs {
        id: "abc123".into(),
        tail: 200,
        since: None,
        timestamps: false,
    };
    assert_eq!(
        docker::logs_params(&minimal),
        json!({"id": "abc123", "tail": 200})
    );
    assert_eq!(
        docker::action_params("abc123", "restart"),
        json!({"id": "abc123", "action": "restart"})
    );
    assert_eq!(
        docker::compose_action_params("project", "up"),
        json!({"project": "project", "action": "up"})
    );
}

#[test]
fn files_request_params() {
    assert_eq!(
        files::ls_params("/home/admin", true),
        json!({"path": "/home/admin", "hidden": true})
    );
    assert_eq!(
        files::read_params("/home/admin/a"),
        json!({"path": "/home/admin/a"})
    );
    assert_eq!(
        files::mkdir_params("/home/admin", "newdir"),
        json!({"path": "/home/admin", "name": "newdir"})
    );
    assert_eq!(
        files::rename_params("/home/admin/old", "new"),
        json!({"path": "/home/admin/old", "new_name": "new"})
    );
    assert_eq!(
        files::search_params("/home/admin", "needle", 10),
        json!({"root": "/home/admin", "query": "needle", "limit": 10})
    );
    let paths = vec!["/a".to_string(), "/b".to_string()];
    assert_eq!(
        files::transfer_params(&paths, "/dest", "keep_both"),
        json!({"paths": ["/a", "/b"], "dest_dir": "/dest", "on_conflict": "keep_both"})
    );
    assert_eq!(ConflictArg::Fail.rpc_value(), "fail");
    assert_eq!(ConflictArg::Overwrite.rpc_value(), "overwrite");
    assert_eq!(ConflictArg::KeepBoth.rpc_value(), "keep_both");
    assert_eq!(
        files::rm_params("/home/admin/a"),
        json!({"path": "/home/admin/a"})
    );
    assert_eq!(files::restore_params("id-1"), json!({"id": "id-1"}));
    assert_eq!(files::trash_delete_params("id-1"), json!({"id": "id-1"}));
}

#[test]
fn monitor_params_and_status_rendering() {
    assert_eq!(
        monitor::processes_params(SortArg::Mem, Some("ssh"), 10),
        json!({"sort": "mem", "limit": 10, "filter": "ssh"})
    );
    assert_eq!(
        monitor::processes_params(SortArg::Cpu, None, 50),
        json!({"sort": "cpu", "limit": 50, "filter": ""})
    );

    let status = monitor::render_status(&json!({
        "hostname": "test-host",
        "uptime_s": 3661,
        "cpu": {"total_pct": 12.5, "load": [0.5, 0.4, 0.3]},
        "mem": {"total": 1073741824u64, "used": 536870912u64},
        "swap": {"total": 0, "used": 0},
        "sockets": {"tcp_inuse": 4, "listening_ports": 2}
    }));
    assert!(status.contains("Хост: test-host"), "{status}");
    assert!(status.contains("Аптайм: 1h 1m 1s"), "{status}");
    assert!(status.contains("CPU: 12.5%"), "{status}");
    assert!(status.contains("Нагрузка: 0.50 0.40 0.30"), "{status}");
    assert!(
        status.contains("Память: 512.0 MiB / 1.0 GiB (50.0%)"),
        "{status}"
    );
}

#[test]
fn routes_rendering_handles_gateway_dns_and_routes() {
    let text = net::render_routes(&json!({
        "default_gateway": "192.0.2.1",
        "dns": {"servers": ["1.1.1.1", "8.8.8.8"], "search": ["lan"]},
        "routes": [
            {"destination": "0.0.0.0/0", "gateway": "192.0.2.1", "interface": "eth0", "metric": 100}
        ]
    }));
    assert!(text.contains("192.0.2.1"), "{text}");
    assert!(text.contains("1.1.1.1, 8.8.8.8"), "{text}");
    assert!(text.contains("eth0"), "{text}");
    assert!(text.contains("0.0.0.0/0"), "{text}");
}

#[test]
fn ssh_params_and_output_rendering() {
    let args = SshAddArgs {
        name: "Дом".into(),
        host: "192.0.2.10".into(),
        port: 2222,
        user: "admin".into(),
        key_path: None,
    };
    assert_eq!(
        ssh::create_params(&args),
        json!({
            "name": "Дом",
            "host": "192.0.2.10",
            "port": 2222,
            "user": "admin"
        })
    );
    let with_key = SshAddArgs {
        key_path: Some("/home/admin/.ssh/id_ed25519".into()),
        ..args.clone()
    };
    assert_eq!(
        ssh::create_params(&with_key),
        json!({
            "name": "Дом",
            "host": "192.0.2.10",
            "port": 2222,
            "user": "admin",
            "key_path": "/home/admin/.ssh/id_ed25519"
        })
    );
    assert_eq!(ssh::delete_params("p1"), json!({"id": "p1"}));

    let empty = ssh::render_profiles(&json!({"profiles": []}));
    assert!(empty.contains("нет"), "{empty}");
    let table = ssh::render_profiles(&json!({
        "profiles": [{
            "id": "p1",
            "name": "Дом",
            "host": "server.lan",
            "port": 22,
            "user": "admin",
            "key_path": "/home/admin/.ssh/id_ed25519",
            "created_at_ms": 1_700_000_000_000u64
        }]
    }));
    for expected in [
        "ID",
        "ИМЯ",
        "ХОСТ",
        "ПОРТ",
        "ПОЛЬЗОВАТЕЛЬ",
        "КЛЮЧ",
        "СОЗДАН",
        "p1",
        "Дом",
        "server.lan",
        "22",
        "admin",
        "/home/admin/.ssh/id_ed25519",
        "2023-11-14 22:13:20Z",
    ] {
        assert!(table.contains(expected), "missing {expected:?} in {table}");
    }
    let without_key = ssh::render_profiles(&json!({
        "profiles": [{
            "id": "p2",
            "name": "Без ключа",
            "host": "host",
            "port": 2222,
            "user": "root",
            "key_path": null,
            "created_at_ms": 0
        }]
    }));
    assert!(without_key.contains('—'), "{without_key}");

    let created = ssh::render_created(&json!({
        "id": "p1",
        "name": "Дом",
        "host": "192.0.2.10",
        "port": 2222,
        "user": "admin",
        "key_path": "/home/admin/.ssh/id_ed25519",
        "created_at_ms": 1_700_000_000_000u64
    }));
    for expected in [
        "Профиль SSH добавлен",
        "ID: p1",
        "Имя: Дом",
        "Хост: 192.0.2.10",
        "Порт: 2222",
        "Пользователь: admin",
        "Ключ: /home/admin/.ssh/id_ed25519",
        "Создан: 2023-11-14 22:13:20Z",
    ] {
        assert!(
            created.contains(expected),
            "missing {expected:?} in {created}"
        );
    }
}

#[test]
fn firewall_parses_rules_arrays_and_objects() {
    let array = r#"[
        {"id":"web","action":"restrict","proto":"tcp","port":8080,
         "sources":["192.0.2.0/24","fd00::/8"]},
        {"id":"dns","action":"block","proto":"udp","port":53}
    ]"#;
    let rules = firewall::parse_rules_json(array).unwrap();
    assert_eq!(
        rules,
        vec![
            FirewallRule {
                id: "web".into(),
                action: FirewallAction::Restrict,
                proto: "tcp".into(),
                port: 8080,
                sources: vec!["192.0.2.0/24".into(), "fd00::/8".into()],
            },
            FirewallRule {
                id: "dns".into(),
                action: FirewallAction::Block,
                proto: "udp".into(),
                port: 53,
                sources: Vec::new(),
            },
        ]
    );
    let wrapped = format!(r#"{{"rules": {array}, "extra": true}}"#);
    assert_eq!(firewall::parse_rules_json(&wrapped).unwrap(), rules);
    assert_eq!(
        firewall::parse_rules_json("[]").unwrap(),
        Vec::<FirewallRule>::new()
    );
    assert_eq!(
        firewall::parse_rules_json(r#"{"rules":[]}"#).unwrap(),
        Vec::<FirewallRule>::new()
    );

    let params = firewall::preview_params(&rules);
    assert_eq!(params["rules"].as_array().unwrap().len(), 2);
    assert_eq!(params["rules"][0]["id"], "web");
    assert_eq!(params["rules"][0]["action"], "restrict");
    assert_eq!(params["rules"][1]["action"], "block");
    assert_eq!(firewall::apply_params(&rules), params);
    assert_eq!(firewall::confirm_params("tx-1"), json!({"tx_id": "tx-1"}));
    assert_eq!(firewall::cancel_params("tx-1"), json!({"tx_id": "tx-1"}));

    let same_port = r#"[
        {"id":"a","action":"block","proto":"tcp","port":8080},
        {"id":"b","action":"block","proto":"udp","port":8080}
    ]"#;
    assert_eq!(firewall::parse_rules_json(same_port).unwrap().len(), 2);
}

#[test]
fn firewall_rules_validation_is_friendly_usage_error() {
    let cases: Vec<(&str, &str)> = vec![
        ("not json", "JSON"),
        ("{}", "rules"),
        (r#"{"rules": {}}"#, "массивом"),
        ("[1]", "объект"),
        (r#"[{"action":"block","proto":"tcp","port":80}]"#, "id"),
        (
            r#"[{"id":"bad id","action":"block","proto":"tcp","port":80}]"#,
            "id",
        ),
        (
            r#"[{"id":"a","action":"block","proto":"tcp","port":80},
                {"id":"a","action":"block","proto":"udp","port":53}]"#,
            "повторяющийся id",
        ),
        (
            r#"[{"id":"a","action":"allow","proto":"tcp","port":80}]"#,
            "action",
        ),
        (r#"[{"id":"a","proto":"tcp","port":80}]"#, "action"),
        (
            r#"[{"id":"a","action":"block","proto":"icmp","port":80}]"#,
            "протокол",
        ),
        (r#"[{"id":"a","action":"block","port":80}]"#, "proto"),
        (r#"[{"id":"a","action":"block","proto":"tcp"}]"#, "port"),
        (
            r#"[{"id":"a","action":"block","proto":"tcp","port":0}]"#,
            "1..=65535",
        ),
        (
            r#"[{"id":"a","action":"block","proto":"tcp","port":65536}]"#,
            "1..=65535",
        ),
        (
            r#"[{"id":"a","action":"block","proto":"tcp","port":-1}]"#,
            "port",
        ),
        (
            r#"[{"id":"a","action":"block","proto":"tcp","port":"80"}]"#,
            "port",
        ),
        (
            r#"[{"id":"a","action":"block","proto":"tcp","port":80},
                {"id":"b","action":"block","proto":"tcp","port":80}]"#,
            "повторяющееся правило",
        ),
        (
            r#"[{"id":"a","action":"block","proto":"tcp","port":80,"sources":["10.0.0.1"]}]"#,
            "block не принимает sources",
        ),
        (
            r#"[{"id":"a","action":"restrict","proto":"tcp","port":80}]"#,
            "restrict требует",
        ),
        (
            r#"[{"id":"a","action":"restrict","proto":"tcp","port":80,"sources":[]}]"#,
            "restrict требует",
        ),
        (
            r#"[{"id":"a","action":"restrict","proto":"tcp","port":80,"sources":[1]}]"#,
            "строкой",
        ),
        (
            r#"[{"id":"a","action":"restrict","proto":"tcp","port":80,"sources":"10.0.0.1"}]"#,
            "массивом строк",
        ),
        (
            r#"[{"id":"a","action":"restrict","proto":"tcp","port":80,"sources":["10.0.0.0/33"]}]"#,
            "вне диапазона",
        ),
        (
            r#"[{"id":"a","action":"restrict","proto":"tcp","port":80,"sources":["not-an-ip"]}]"#,
            "IP-адрес",
        ),
        (
            r#"[{"id":"a","action":"restrict","proto":"tcp","port":80,"sources":["10.0.0.1/24/1"]}]"#,
            "CIDR",
        ),
        (
            r#"[{"id":"a","action":"restrict","proto":"tcp","port":80,"sources":["10.0.0.1/"]}]"#,
            "префикса",
        ),
    ];
    for (input, needle) in cases {
        let err = firewall::parse_rules_json(input).unwrap_err();
        assert_eq!(err.code, 2, "input {input}: {err}");
        assert!(
            err.message.contains(needle),
            "input {input}: expected {needle:?} in {:?}",
            err.message
        );
    }
}

#[test]
fn firewall_rules_reader_is_bounded_and_utf8() {
    let valid = br#"[{"id":"web","action":"block","proto":"tcp","port":8080}]"#;
    let rules = firewall::read_rules_reader(Cursor::new(&valid[..]), "test").unwrap();
    assert_eq!(rules.len(), 1);
    assert_eq!(rules[0].port, 8080);

    let invalid_utf8 =
        firewall::read_rules_reader(Cursor::new(vec![0xff, 0xfe]), "test").unwrap_err();
    assert_eq!(invalid_utf8.code, 2);
    assert!(
        invalid_utf8.message.contains("UTF-8"),
        "{}",
        invalid_utf8.message
    );

    let mut oversized = vec![b' '; 1024 * 1024 + 1];
    oversized[0] = b'[';
    let too_large = firewall::read_rules_reader(Cursor::new(oversized), "rules.json").unwrap_err();
    assert_eq!(too_large.code, 2);
    assert!(
        too_large.message.contains("слишком большой"),
        "{}",
        too_large.message
    );
    assert!(
        too_large.message.contains("rules.json"),
        "{}",
        too_large.message
    );

    let missing = firewall::read_rules_arg("/nonexistent-panel-rules-file.json").unwrap_err();
    assert_eq!(missing.code, 2);
    assert!(
        missing
            .message
            .contains("/nonexistent-panel-rules-file.json"),
        "{}",
        missing.message
    );

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("rules.json");
    std::fs::write(&path, valid).unwrap();
    let rules = firewall::read_rules_arg(path.to_str().unwrap()).unwrap();
    assert_eq!(rules[0].id, "web");
}

#[test]
fn firewall_rendering_covers_status_preview_and_transactions() {
    let status = firewall::render_status(&json!({
        "enabled": true,
        "revision": 3,
        "pending": {"tx_id": "tx-1", "expires_at_ms": 1_700_000_000_000u64},
        "last_error": "helper недоступен",
        "rules": [
            {"id": "web", "action": "restrict", "proto": "tcp", "port": 8080,
             "sources": ["192.0.2.0/24", "fd00::/8"]},
            {"id": "dns", "action": "block", "proto": "udp", "port": 53, "sources": []}
        ]
    }));
    for expected in [
        "Firewall: включён",
        "Ревизия: 3",
        "Ожидает подтверждения: tx-1 до 2023-11-14 22:13:20Z",
        "Последняя ошибка: helper недоступен",
        "Правила (2):",
        "web",
        "restrict",
        "8080",
        "192.0.2.0/24, fd00::/8",
        "dns",
        "block",
        "udp",
        "53",
    ] {
        assert!(
            status.contains(expected),
            "missing {expected:?} in {status}"
        );
    }

    let empty = firewall::render_status(&json!({
        "enabled": false,
        "revision": 0,
        "pending": null,
        "last_error": null,
        "rules": []
    }));
    for expected in [
        "Firewall: выключен",
        "Ревизия: 0",
        "Ожидает подтверждения: нет",
        "Последняя ошибка: —",
        "Правил нет.",
    ] {
        assert!(empty.contains(expected), "missing {expected:?} in {empty}");
    }

    let preview = firewall::render_preview(&json!({
        "ruleset": "table inet trihelm {\n  chain input {\n  }\n}\n",
        "warnings": ["первое предупреждение", "второе"],
        "protected_ok": true
    }));
    for expected in [
        "Защищённые потоки: OK",
        "Предупреждения:",
        "- первое предупреждение",
        "- второе",
        "Набор правил:",
        "table inet trihelm",
    ] {
        assert!(
            preview.contains(expected),
            "missing {expected:?} in {preview}"
        );
    }
    let preview_bad = firewall::render_preview(&json!({
        "ruleset": "",
        "warnings": [],
        "protected_ok": false
    }));
    for expected in [
        "Защищённые потоки: НАРУШЕНЫ",
        "Предупреждения: нет",
        "Набор правил:\n—",
    ] {
        assert!(
            preview_bad.contains(expected),
            "missing {expected:?} in {preview_bad}"
        );
    }

    let apply = firewall::render_apply(&json!({
        "tx_id": "tx-1",
        "expires_at_ms": 1_700_000_000_000u64
    }));
    for expected in [
        "tx_id: tx-1",
        "Истекает: 2023-11-14 22:13:20Z",
        "trihelmctl firewall confirm tx-1",
        "trihelmctl firewall cancel tx-1",
    ] {
        assert!(apply.contains(expected), "missing {expected:?} in {apply}");
    }
    assert!(firewall::render_confirm(&json!({"ok": true, "revision": 4})).contains("Ревизия: 4"));
    assert!(
        firewall::render_cancel(&json!({"ok": true, "revision": 3})).contains("правила откатаны")
    );
}

#[test]
fn firewall_step_up_and_rpc_error_mapping() {
    let step_up = CliError::from_client(
        "firewall.apply",
        ClientError::Rpc(RpcError::step_up_required()),
    );
    assert_eq!(step_up.code, 1);
    let lower = step_up.message.to_lowercase();
    assert!(
        lower.contains("требуется подтверждение totp"),
        "{}",
        step_up.message
    );
    assert!(
        step_up.message.contains("firewall.apply"),
        "{}",
        step_up.message
    );
    assert!(lower.contains("повторите"), "{}", step_up.message);

    let invalid = CliError::from_client(
        "firewall.preview",
        ClientError::Rpc(RpcError::invalid_params("правило: плохой порт")),
    );
    assert_eq!(invalid.code, 1);
    assert!(
        invalid.message.contains("плохой порт"),
        "{}",
        invalid.message
    );

    let conflict = CliError::from_client(
        "firewall.confirm",
        ClientError::Rpc(RpcError::new(
            trihelm_protocol::ERR_CONFLICT,
            "нет активной транзакции",
        )),
    );
    assert_eq!(conflict.code, 1);
    assert!(
        conflict.message.contains("нет активной транзакции"),
        "{}",
        conflict.message
    );
    assert!(
        conflict.message.contains("1006"),
        "RPC code must be visible: {}",
        conflict.message
    );
}

#[test]
fn confirmation_parser_accepts_only_explicit_yes() {
    for yes in ["y", "Y", "yes", "YES", " д ", "Да", "да\n"] {
        assert!(parse_confirmation(yes), "{yes:?} should confirm");
    }
    for no in [
        "",
        " ",
        "\n",
        "n",
        "no",
        "нет",
        "н",
        "ну",
        "yep",
        "yes please",
        "1",
    ] {
        assert!(!parse_confirmation(no), "{no:?} must not confirm");
    }
}

#[test]
fn step_up_code_parser_trims_and_validates_without_echo() {
    assert_eq!(parse_step_up_code("123456").unwrap(), "123456");
    assert_eq!(parse_step_up_code(" 654321 \r\n").unwrap(), "654321");
    for bad in ["", "   ", "\n", "12345", "1234567", "abcdef", "12 3456"] {
        let err = parse_step_up_code(bad).unwrap_err();
        assert_eq!(err.code, 2, "{bad:?}");
        if !bad.trim().is_empty() {
            assert!(
                !err.message.contains(bad.trim()),
                "error must not echo code: {}",
                err.message
            );
        }
    }

    let mut reader = Cursor::new(b" 111222 \n".to_vec());
    assert_eq!(
        read_step_up_code_line(&mut reader, "stdin").unwrap(),
        "111222"
    );
    let mut empty = Cursor::new(Vec::new());
    let err = read_step_up_code_line(&mut empty, "stdin").unwrap_err();
    assert_eq!(err.code, 2);
    assert!(err.message.contains("stdin"), "{}", err.message);
}

#[test]
fn mutation_timeout_uses_floor_but_larger_flag_wins() {
    let ctx = CommandContext::new(
        PathBuf::from("/tmp/config"),
        "default".into(),
        false,
        Duration::from_secs(20),
        true,
        false,
        false,
    );
    assert_eq!(
        ctx.mutation_timeout(COMPOSE_TIMEOUT_FLOOR),
        Duration::from_secs(180)
    );
    assert_eq!(
        ctx.mutation_timeout(HELPER_TIMEOUT_FLOOR),
        Duration::from_secs(65)
    );
    assert_eq!(
        ctx.mutation_timeout(Duration::ZERO),
        Duration::from_secs(20)
    );

    let long = CommandContext::new(
        PathBuf::from("/tmp/config"),
        "default".into(),
        false,
        Duration::from_secs(300),
        true,
        false,
        false,
    );
    assert_eq!(
        long.mutation_timeout(COMPOSE_TIMEOUT_FLOOR),
        Duration::from_secs(300)
    );
    assert_eq!(
        long.mutation_timeout(HELPER_TIMEOUT_FLOOR),
        Duration::from_secs(300)
    );
}

fn sample_tokens(profile: &str, refresh: &str) -> StoredTokens {
    StoredTokens {
        base_url: "https://192.0.2.10:9443".into(),
        pin: "a".repeat(64),
        profile: profile.into(),
        refresh_token: refresh.into(),
        device_id: format!("device-{profile}"),
        device_name: format!("PC {profile}"),
        username: "admin".into(),
    }
}

#[cfg(not(windows))]
#[test]
fn cli_store_isolates_profiles_and_migrates_legacy_tokens_file() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path();
    let ctx_a = CommandContext::new(
        path.to_path_buf(),
        "work".into(),
        false,
        Duration::from_secs(20),
        false,
        false,
        false,
    );
    let ctx_b = CommandContext::new(
        path.to_path_buf(),
        "home".into(),
        false,
        Duration::from_secs(20),
        false,
        false,
        false,
    );
    let store_a = ctx_a.store();
    let store_b = ctx_b.store();
    store_a.save(&sample_tokens("work", "rw")).unwrap();
    store_b.save(&sample_tokens("home", "rh")).unwrap();
    let work_path = profile_tokens_path(path, "work");
    let home_path = profile_tokens_path(path, "home");
    assert!(work_path.exists());
    assert!(home_path.exists());
    assert!(!path.join("tokens.json").exists());
    assert_eq!(store_a.load("work").unwrap().unwrap().refresh_token, "rw");
    assert_eq!(store_b.load("home").unwrap().unwrap().refresh_token, "rh");
    assert!(store_a.load("missing").unwrap().is_none());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for file in [&work_path, &home_path] {
            assert_eq!(
                std::fs::metadata(file).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
    }
    store_a.clear("work").unwrap();
    assert!(!work_path.exists());
    assert!(home_path.exists());

    // Legacy single-profile tokens.json is read only when the profile matches and migrated.
    let legacy = sample_tokens("legacy", "rlegacy");
    let legacy_fs = trihelm_client_core::store::FileStore::new(path.join("tokens.json"));
    legacy_fs.save(&legacy).unwrap();
    let ctx_legacy = CommandContext::new(
        path.to_path_buf(),
        "legacy".into(),
        false,
        Duration::from_secs(20),
        false,
        false,
        false,
    );
    let store_legacy = ctx_legacy.store();
    assert_eq!(
        store_legacy.load("legacy").unwrap().unwrap().refresh_token,
        "rlegacy"
    );
    assert!(store_legacy.load("other").unwrap().is_none());
    let migrated = profile_tokens_path(path, "legacy");
    assert!(migrated.exists());
    assert!(!path.join("tokens.json").exists());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&migrated).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
}
