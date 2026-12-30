use clap::Parser;
use trihelmctl::cli::{
    Cli, Command, ComposeCmd, ConflictArg, DockerCmd, FilesCmd, FirewallCmd, MfaArg, NetCmd,
    ScopeValue, ServicesCmd, SortArg, SshCmd, TrashCmd, TunnelCmd,
};

fn parse(args: &[&str]) -> Cli {
    let mut all = vec!["trihelmctl"];
    all.extend_from_slice(args);
    Cli::try_parse_from(all).unwrap_or_else(|e| panic!("parse {args:?}: {e}"))
}

#[test]
fn global_defaults_and_flags_before_or_after_subcommand() {
    let c = parse(&["status"]);
    assert_eq!(c.profile, "default");
    assert!(!c.json);
    assert_eq!(c.timeout, 20);
    assert!(!c.no_color);
    assert!(!c.yes);
    assert!(!c.step_up_stdin);
    assert!(matches!(c.command, Command::Status));

    let c = parse(&["--profile", "work", "--json", "--timeout", "7", "status"]);
    assert_eq!(c.profile, "work");
    assert!(c.json);
    assert_eq!(c.timeout, 7);

    let c = parse(&["status", "--json", "--profile", "work", "--timeout", "9"]);
    assert_eq!(c.profile, "work");
    assert!(c.json);
    assert_eq!(c.timeout, 9);
}

#[test]
fn global_confirmation_and_step_up_flags_work_before_or_after_subcommand() {
    let c = parse(&[
        "--yes",
        "--step-up-stdin",
        "firewall",
        "apply",
        "--rules",
        "-",
    ]);
    assert!(c.yes);
    assert!(c.step_up_stdin);

    let c = parse(&["services", "restart", "nginx", "--yes", "--step-up-stdin"]);
    assert!(c.yes);
    assert!(c.step_up_stdin);
    assert!(matches!(
        c.command,
        Command::Services {
            command: ServicesCmd::Restart(_)
        }
    ));
}

#[test]
fn login_normalizes_url_and_pin() {
    let c = parse(&[
        "login",
        "--url",
        "192.0.2.10",
        "--pin",
        &"A".repeat(64),
        "--password-stdin",
    ]);
    match c.command {
        Command::Login(a) => {
            assert_eq!(a.url, "https://192.0.2.10:9443");
            assert_eq!(a.pin, "a".repeat(64));
            assert!(a.password_stdin);
            assert!(a.device_name.is_none());
            assert_eq!(a.method, MfaArg::Totp);
        }
        other => panic!("unexpected {other:?}"),
    }

    let c = parse(&[
        "login",
        "--url",
        "https://panel.example:9443/",
        "--pin",
        &"b".repeat(64),
        "--device-name",
        "My PC",
        "--password-stdin",
        "--method",
        "recovery",
    ]);
    match c.command {
        Command::Login(a) => {
            assert_eq!(a.url, "https://panel.example:9443");
            assert_eq!(a.device_name.as_deref(), Some("My PC"));
            assert_eq!(a.method, MfaArg::Recovery);
        }
        other => panic!("unexpected {other:?}"),
    }
}

#[test]
fn parses_all_subcommands() {
    let cases: Vec<Vec<&str>> = vec![
        vec!["logout"],
        vec!["info"],
        vec!["doctor"],
        vec!["status"],
        vec!["monitor"],
        vec!["monitor", "--watch"],
        vec!["monitor", "--watch", "--interval", "1"],
        vec!["processes"],
        vec!["processes", "--sort", "cpu"],
        vec![
            "processes",
            "--sort",
            "mem",
            "--filter",
            "ssh",
            "--limit",
            "5",
        ],
        vec!["processes", "--sort", "pid"],
        vec!["services", "list"],
        vec!["services", "list", "--scope", "system"],
        vec!["services", "show", "ssh.service", "--scope", "system"],
        vec![
            "services",
            "logs",
            "nginx.service",
            "--lines",
            "50",
            "--since",
            "1 hour ago",
            "--priority",
            "err",
        ],
        vec!["services", "start", "nginx.service"],
        vec!["services", "stop", "nginx.service"],
        vec!["services", "restart", "nginx.service"],
        vec!["services", "enable", "nginx.service"],
        vec!["services", "disable", "nginx.service"],
        vec!["services", "reset-failed", "nginx.service"],
        vec!["docker", "ps"],
        vec!["docker", "get", "abc123"],
        vec!["docker", "stats", "abc123"],
        vec![
            "docker",
            "logs",
            "abc123",
            "--tail",
            "10",
            "--since",
            "1700000000",
            "--timestamps",
        ],
        vec!["docker", "start", "abc123"],
        vec!["docker", "stop", "abc123"],
        vec!["docker", "restart", "abc123"],
        vec!["docker", "compose", "list"],
        vec!["docker", "compose", "ls"],
        vec!["docker", "compose", "up", "project"],
        vec!["docker", "compose", "down", "project"],
        vec!["docker", "compose", "restart", "project"],
        vec!["docker", "compose", "pull", "project"],
        vec!["files", "ls", "/home/admin"],
        vec!["files", "ls", "/home/admin", "--hidden"],
        vec!["files", "read", "/home/admin/file.txt"],
        vec!["files", "download", "/home/admin/file.bin"],
        vec!["files", "download", "/home/admin/file.bin", "--output", "-"],
        vec![
            "files",
            "upload",
            "local.bin",
            "/home/admin/file.bin",
            "--overwrite",
        ],
        vec!["files", "search", "/home/admin", "needle", "--limit", "10"],
        vec!["files", "mkdir", "/home/admin", "newdir"],
        vec!["files", "rename", "/home/admin/old", "new"],
        vec![
            "files",
            "move",
            "/home/admin/a",
            "/home/admin/b",
            "--dest",
            "/home/admin/dest",
            "--on-conflict",
            "keep-both",
        ],
        vec![
            "files",
            "copy",
            "/home/admin/a",
            "--dest",
            "/home/admin/dest",
            "--on-conflict",
            "overwrite",
        ],
        vec!["files", "rm", "/home/admin/a"],
        vec!["files", "trash", "list"],
        vec!["files", "trash", "restore", "id-1"],
        vec!["files", "trash", "delete", "id-1"],
        vec!["files", "trash", "empty"],
        vec!["net", "interfaces"],
        vec!["net", "routes"],
        vec!["net", "ports"],
        vec!["net", "inventory"],
        vec!["net", "connections"],
        vec!["net", "topology"],
        vec!["ssh", "list"],
        vec![
            "ssh",
            "add",
            "--name",
            "Дом",
            "--host",
            "192.0.2.10",
            "--port",
            "2222",
            "--user",
            "admin",
        ],
        vec![
            "ssh",
            "add",
            "--name",
            "Дом",
            "--host",
            "server.lan",
            "--port",
            "22",
            "--user",
            "admin",
            "--key-path",
            "/home/admin/.ssh/id_ed25519",
        ],
        vec!["ssh", "rm", "profile-1"],
        vec!["ssh", "remove", "profile-1"],
        vec!["firewall", "status"],
        vec!["firewall", "preview"],
        vec!["firewall", "preview", "--rules", "rules.json"],
        vec!["firewall", "apply", "--rules", "rules.json"],
        vec!["firewall", "apply", "--rules", "-"],
        vec!["firewall", "confirm", "tx-1"],
        vec!["firewall", "cancel", "tx-1"],
        vec!["disks"],
        vec!["policy", "list"],
        vec![
            "policy",
            "create",
            "Nginx",
            "service_active",
            "nginx.service",
        ],
        vec![
            "policy",
            "create",
            "Root",
            "user_exists",
            "root",
            "--disabled",
        ],
        vec![
            "policy", "update", "pol_1", "--enable", "--scope", "user", "--name", "Root",
        ],
        vec!["policy", "delete", "pol_1"],
        vec!["policy", "evaluate"],
        vec!["policy", "evaluate", "pol_1"],
        vec![
            "storage",
            "raid-create",
            "data",
            "raid1",
            "/dev/sda1",
            "/dev/sdb1",
        ],
        vec!["storage", "raid-stop", "data"],
        vec!["storage", "luks-format", "/dev/sdb1", "--passphrase-stdin"],
        vec![
            "storage",
            "luks-open",
            "/dev/sdb1",
            "data",
            "--passphrase-stdin",
        ],
        vec!["storage", "luks-close", "data"],
        vec!["plugin", "list"],
        vec![
            "plugin",
            "call",
            "demo",
            "hello",
            "--params",
            "{\"name\":\"x\"}",
        ],
        vec!["plugin", "call", "demo", "sync", "--params", "-"],
        vec!["proxy", "status"],
        vec!["proxy", "enable"],
        vec!["proxy", "disable"],
        vec![
            "proxy",
            "route-set",
            "app.example.com",
            "http://127.0.0.1:8080",
        ],
        vec![
            "proxy",
            "route-set",
            "dev.example.com",
            "http://127.0.0.1:3000",
            "--tls",
            "self_signed",
        ],
        vec!["proxy", "route-delete", "app.example.com"],
        vec!["proxy", "issue", "app.example.com"],
        vec!["audit"],
        vec!["audit", "--limit", "20"],
    ];
    for args in cases {
        let parsed = Cli::try_parse_from({
            let mut v = vec!["trihelmctl"];
            v.extend(args.iter().copied());
            v
        });
        assert!(
            parsed.is_ok(),
            "failed to parse {args:?}: {:?}",
            parsed.err()
        );
    }
}

#[test]
fn typed_subcommand_fields() {
    let c = parse(&[
        "processes",
        "--sort",
        "mem",
        "--filter",
        "ssh",
        "--limit",
        "5",
    ]);
    match c.command {
        Command::Processes(a) => {
            assert_eq!(a.sort, SortArg::Mem);
            assert_eq!(a.filter.as_deref(), Some("ssh"));
            assert_eq!(a.limit, 5);
        }
        other => panic!("unexpected {other:?}"),
    }

    let c = parse(&["services", "logs", "nginx", "--since", "today"]);
    match c.command {
        Command::Services {
            command: ServicesCmd::Logs(a),
        } => {
            assert_eq!(a.name, "nginx");
            assert_eq!(a.scope.scope, ScopeValue::User);
            assert_eq!(a.lines, 120);
            assert_eq!(a.since.as_deref(), Some("today"));
            assert!(a.priority.is_none());
        }
        other => panic!("unexpected {other:?}"),
    }

    let c = parse(&["docker", "compose", "up", "project"]);
    match c.command {
        Command::Docker {
            command:
                DockerCmd::Compose {
                    command: ComposeCmd::Up { project },
                },
        } => assert_eq!(project, "project"),
        other => panic!("unexpected {other:?}"),
    }

    let c = parse(&[
        "files",
        "move",
        "/a",
        "/b",
        "--dest",
        "/dest",
        "--on-conflict",
        "keep-both",
    ]);
    match c.command {
        Command::Files {
            command: FilesCmd::Move(a),
        } => {
            assert_eq!(a.paths, vec!["/a".to_string(), "/b".to_string()]);
            assert_eq!(a.dest, "/dest");
            assert_eq!(a.on_conflict, ConflictArg::KeepBoth);
        }
        other => panic!("unexpected {other:?}"),
    }

    let c = parse(&["files", "trash", "restore", "id-1"]);
    match c.command {
        Command::Files {
            command:
                FilesCmd::Trash {
                    command: TrashCmd::Restore { id },
                },
        } => assert_eq!(id, "id-1"),
        other => panic!("unexpected {other:?}"),
    }

    assert!(matches!(
        parse(&["net", "topology"]).command,
        Command::Net {
            command: NetCmd::Topology
        }
    ));

    let c = parse(&["ssh", "list"]);
    assert!(matches!(
        c.command,
        Command::Ssh {
            command: SshCmd::List
        }
    ));

    let c = parse(&[
        "ssh",
        "add",
        "--name",
        "Дом",
        "--host",
        "192.0.2.10",
        "--port",
        "2222",
        "--user",
        "admin",
    ]);
    match c.command {
        Command::Ssh {
            command: SshCmd::Add(a),
        } => {
            assert_eq!(a.name, "Дом");
            assert_eq!(a.host, "192.0.2.10");
            assert_eq!(a.port, 2222);
            assert_eq!(a.user, "admin");
            assert!(a.key_path.is_none());
        }
        other => panic!("unexpected {other:?}"),
    }

    let c = parse(&[
        "ssh",
        "add",
        "--name",
        "Дом",
        "--host",
        "server.lan",
        "--port",
        "22",
        "--user",
        "admin",
        "--key-path",
        "/home/admin/.ssh/id_ed25519",
    ]);
    match c.command {
        Command::Ssh {
            command: SshCmd::Add(a),
        } => {
            assert_eq!(a.host, "server.lan");
            assert_eq!(a.port, 22);
            assert_eq!(a.key_path.as_deref(), Some("/home/admin/.ssh/id_ed25519"));
        }
        other => panic!("unexpected {other:?}"),
    }

    let c = parse(&["ssh", "rm", "profile-1"]);
    match c.command {
        Command::Ssh {
            command: SshCmd::Rm { id },
        } => assert_eq!(id, "profile-1"),
        other => panic!("unexpected {other:?}"),
    }

    let c = parse(&["firewall", "status"]);
    assert!(matches!(
        c.command,
        Command::Firewall {
            command: FirewallCmd::Status
        }
    ));

    let c = parse(&["firewall", "preview"]);
    match c.command {
        Command::Firewall {
            command: FirewallCmd::Preview(a),
        } => assert!(a.rules.is_none()),
        other => panic!("unexpected {other:?}"),
    }

    let c = parse(&["firewall", "preview", "--rules", "-"]);
    match c.command {
        Command::Firewall {
            command: FirewallCmd::Preview(a),
        } => assert_eq!(a.rules.as_deref(), Some("-")),
        other => panic!("unexpected {other:?}"),
    }

    let c = parse(&["firewall", "apply", "--rules", "rules.json"]);
    match c.command {
        Command::Firewall {
            command: FirewallCmd::Apply(a),
        } => assert_eq!(a.rules, "rules.json"),
        other => panic!("unexpected {other:?}"),
    }

    let c = parse(&["firewall", "confirm", "tx-1"]);
    match c.command {
        Command::Firewall {
            command: FirewallCmd::Confirm { tx_id },
        } => assert_eq!(tx_id, "tx-1"),
        other => panic!("unexpected {other:?}"),
    }

    let c = parse(&["firewall", "cancel", "tx-1"]);
    match c.command {
        Command::Firewall {
            command: FirewallCmd::Cancel { tx_id },
        } => assert_eq!(tx_id, "tx-1"),
        other => panic!("unexpected {other:?}"),
    }
}

#[test]
fn invalid_arguments_exit_with_code_2() {
    let pin = "a".repeat(64);
    let bad: Vec<Vec<&str>> = vec![
        vec!["unknown-command"],
        vec!["--timeout", "0", "status"],
        vec!["--timeout", "abc", "status"],
        vec!["--profile", "", "status"],
        vec!["processes", "--sort", "nope"],
        vec!["services", "list", "--scope", "global"],
        vec!["files", "move", "--dest", "/d"],
        vec![
            "files",
            "move",
            "/a",
            "--dest",
            "/d",
            "--on-conflict",
            "bad",
        ],
        vec![
            "login",
            "--url",
            "192.0.2.10",
            "--pin",
            "short",
            "--password-stdin",
        ],
        vec![
            "login",
            "--url",
            "http://example.com",
            "--pin",
            pin.as_str(),
            "--password-stdin",
        ],
        vec![
            "ssh", "add", "--name", "x", "--host", "server", "--user", "admin",
        ],
        vec![
            "ssh", "add", "--name", "x", "--host", "server", "--port", "0", "--user", "admin",
        ],
        vec![
            "ssh", "add", "--name", "x", "--host", "server", "--port", "65536", "--user", "admin",
        ],
        vec![
            "ssh", "add", "--name", "x", "--host", "bad host", "--port", "22", "--user", "admin",
        ],
        vec![
            "ssh",
            "add",
            "--name",
            "x",
            "--host",
            "999.1.1.1",
            "--port",
            "22",
            "--user",
            "admin",
        ],
        vec![
            "ssh", "add", "--name", "x", "--host", "server", "--port", "22", "--user", "-root",
        ],
        vec![
            "ssh",
            "add",
            "--name",
            "x",
            "--host",
            "server",
            "--port",
            "22",
            "--user",
            "admin",
            "--key-path",
            "relative/key",
        ],
        vec![
            "ssh",
            "add",
            "--name",
            "x",
            "--host",
            "server",
            "--port",
            "22",
            "--user",
            "admin",
            "--key-path",
            "/home/admin/.ssh/id;rm",
        ],
        vec![
            "ssh",
            "add",
            "--name",
            "bad\tname",
            "--host",
            "server",
            "--port",
            "22",
            "--user",
            "admin",
        ],
        vec!["ssh", "rm", "bad/id"],
        vec!["firewall", "apply"],
        vec!["firewall", "confirm", ""],
        vec!["firewall", "cancel", "tx 1"],
    ];
    for args in bad {
        let mut all = vec!["trihelmctl"];
        all.extend(args.iter().copied());
        let err = match Cli::try_parse_from(all) {
            Ok(_) => panic!("expected parse failure for {args:?}"),
            Err(e) => e,
        };
        assert_eq!(err.exit_code(), 2, "args {args:?}: {err}");
    }
    let help = Cli::try_parse_from(["trihelmctl", "--help"]).unwrap_err();
    assert_eq!(help.exit_code(), 0);
}

#[test]
fn parses_tunnel_commands() {
    assert!(matches!(
        parse(&["tunnel", "status"]).command,
        Command::Tunnel {
            command: TunnelCmd::Status
        }
    ));
    assert!(matches!(
        parse(&["--yes", "--step-up-stdin", "tunnel", "enable"]).command,
        Command::Tunnel {
            command: TunnelCmd::Enable
        }
    ));
    assert!(matches!(
        parse(&["tunnel", "disable"]).command,
        Command::Tunnel {
            command: TunnelCmd::Disable
        }
    ));
    assert!(matches!(
        parse(&["host-users", "list"]).command,
        Command::HostUsers {
            command: trihelmctl::cli::HostUsersCmd::List
        }
    ));
    assert!(matches!(
        parse(&[
            "host-users",
            "update",
            "alice",
            "--lock",
            "lock",
            "--groups",
            "devs"
        ])
        .command,
        Command::HostUsers {
            command: trihelmctl::cli::HostUsersCmd::Update { .. }
        }
    ));
    assert!(matches!(
        parse(&["backup", "create"]).command,
        Command::Backup {
            command: trihelmctl::cli::BackupCmd::Create
        }
    ));
    assert!(matches!(
        parse(&["backup", "download", "bak_1", "--output", "x.trhbak"]).command,
        Command::Backup {
            command: trihelmctl::cli::BackupCmd::Download { .. }
        }
    ));
    let c = parse(&[
        "policy",
        "create",
        "Nginx",
        "service_active",
        "nginx.service",
        "--disabled",
    ]);
    match c.command {
        Command::Policy {
            command:
                trihelmctl::cli::PolicyCmd::Create {
                    name,
                    kind,
                    target,
                    scope,
                    disabled,
                },
        } => {
            assert_eq!(name, "Nginx");
            assert_eq!(kind, "service_active");
            assert_eq!(target, "nginx.service");
            assert!(scope.is_none());
            assert!(disabled);
        }
        other => panic!("unexpected {other:?}"),
    }
    let c = parse(&["policy", "update", "pol_1", "--disable", "--scope", "user"]);
    match c.command {
        Command::Policy {
            command:
                trihelmctl::cli::PolicyCmd::Update {
                    id,
                    scope,
                    enable,
                    disable,
                    ..
                },
        } => {
            assert_eq!(id, "pol_1");
            assert_eq!(scope.as_deref(), Some("user"));
            assert!(!enable && disable);
        }
        other => panic!("unexpected {other:?}"),
    }
    assert!(
        Cli::try_parse_from([
            "trihelmctl",
            "policy",
            "update",
            "pol_1",
            "--enable",
            "--disable"
        ])
        .is_err(),
        "--enable and --disable conflict"
    );
    let c = parse(&[
        "storage",
        "raid-create",
        "data",
        "raid1",
        "/dev/sda1",
        "/dev/sdb1",
    ]);
    match c.command {
        Command::Storage {
            command:
                trihelmctl::cli::StorageCmd::RaidCreate {
                    name,
                    level,
                    devices,
                },
        } => {
            assert_eq!(name, "data");
            assert_eq!(level, "raid1");
            assert_eq!(devices, vec!["/dev/sda1", "/dev/sdb1"]);
        }
        other => panic!("unexpected {other:?}"),
    }
    let c = parse(&["storage", "luks-format", "/dev/sdb1", "--passphrase-stdin"]);
    match c.command {
        Command::Storage {
            command:
                trihelmctl::cli::StorageCmd::LuksFormat {
                    device,
                    passphrase_stdin,
                },
        } => {
            assert_eq!(device, "/dev/sdb1");
            assert!(passphrase_stdin);
        }
        other => panic!("unexpected {other:?}"),
    }
    assert!(
        Cli::try_parse_from(["trihelmctl", "storage", "raid-create", "data", "raid1"]).is_err(),
        "raid-create requires devices"
    );
    match parse(&["fleet", "history", "local", "--hours", "6"]).command {
        Command::Fleet {
            command: trihelmctl::cli::FleetCmd::History { node_id, hours },
        } => {
            assert_eq!(node_id, "local");
            assert_eq!(hours, 6);
        }
        other => panic!("unexpected {other:?}"),
    }
}
