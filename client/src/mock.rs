//! Deterministic demo data for headless snapshots (`--scene ...`).

use trihelm_protocol::*;

/// Fixed reference instant for all deterministic snapshot scenes:
/// 2026-12-20 19:42:00 MSK (16:42 UTC). Fixture strings in terminal/service logs use
/// the same date so rendered scenes never mix future epochs with stale text dates.
pub const DEMO_NOW_MS: u64 = 1_797_784_920_000;

pub fn demo_snapshot(ts_ms: u64) -> MonitorSnapshot {
    let cores = vec![
        22.0, 35.0, 18.0, 42.0, 14.0, 28.0, 68.0, 20.0, 31.0, 16.0, 24.0, 12.0, 26.0, 19.0, 33.0,
        21.0, 15.0, 29.0, 17.0, 24.0, 38.0, 13.0, 22.0, 19.0,
    ];
    let total = cores.iter().sum::<f32>() / cores.len() as f32;
    MonitorSnapshot {
        ts_ms,
        seq: 42,
        uptime_s: 12 * 86400 + 4 * 3600 + 17 * 60,
        hostname: "server".into(),
        cpu: CpuStats {
            total_pct: total,
            user_pct: 14.2,
            system_pct: 3.6,
            iowait_pct: 0.8,
            steal_pct: 0.0,
            cores_pct: cores,
            load: [2.29, 1.67, 1.66],
            freq_mhz: 2346,
            temp_c: Some(56.0),
            core_temps_c: vec![Some(52.0); 12],
        },
        mem: MemStats {
            total: 31 * 1024 * 1024 * 1024,
            used: 19_200_000_000,
            available: 12_600_000_000,
            cached: 8_600_000_000,
            free: 4_000_000_000,
            swap_total: 15 * 1024 * 1024 * 1024,
            swap_used: 0,
            swap_free: 15 * 1024 * 1024 * 1024,
        },
        psi: Some(PsiStats {
            cpu_some10: 4.2,
            cpu_some60: 3.8,
            cpu_some300: 3.1,
            mem_some10: 0.4,
            mem_full10: 0.0,
            io_some10: 1.2,
            io_full10: 0.2,
        }),
        disks: vec![DiskIo {
            dev: "sda".into(),
            read_bps: 1_200_000,
            write_bps: 4_800_000,
            read_iops: 18.0,
            write_iops: 42.5,
            util_pct: 12.4,
            await_ms: 2.31,
        }],
        mounts: vec![
            MountInfo {
                mount: "/".into(),
                dev: "/dev/sda2".into(),
                fs: "ext4".into(),
                total: 423_000_000_000,
                used: 139_000_000_000,
                avail: 263_000_000_000,
                used_pct: 35.0,
                inode_used_pct: Some(12.0),
            },
            MountInfo {
                mount: "/boot/efi".into(),
                dev: "/dev/sda1".into(),
                fs: "vfat".into(),
                total: 536_000_000,
                used: 6_000_000,
                avail: 530_000_000,
                used_pct: 1.1,
                inode_used_pct: None,
            },
        ],
        nets: vec![NetStats {
            name: "enp1s0".into(),
            rx_bps: 3_400_000,
            tx_bps: 800_000,
            rx_total: 1_200_000_000_000,
            tx_total: 310_000_000_000,
            rx_errs: 0,
            tx_errs: 0,
            rx_drops: 0,
            tx_drops: 0,
            operstate: "up".into(),
            speed_mbps: Some(1000),
        }],
        sockets: SocketsStats {
            used: 475,
            tcp_inuse: 58,
            tcp_estab: 42,
            tcp_tw: 16,
            udp_inuse: 3,
            listening_ports: 18,
        },
        sensors: vec![Sensor {
            id: "coretemp:temp1".into(),
            chip: "coretemp".into(),
            label: "Package id 0".into(),
            kind: "temp".into(),
            value: 56.0,
            unit: "°C".into(),
            crit: Some(88.0),
        }],
        temps: Temps {
            package_c: Some(56.0),
            package_crit_c: Some(88.0),
            cores: vec![Some(52.0); 12],
            max_c: Some(58.0),
        },
    }
}

pub fn demo_history(now_ms: u64) -> Vec<MonitorSnapshot> {
    (0..120u64)
        .map(|i| {
            let t = i as f32 / 119.0;
            let mut s = demo_snapshot(now_ms.saturating_sub((119 - i) * 1000));
            s.seq = i + 1;
            let wave = 0.5 + 0.5 * (t * 9.0).sin();
            let wave2 = 0.5 + 0.5 * (t * 23.0 + 1.3).sin();
            s.cpu.total_pct = 12.0 + 18.0 * wave + 6.0 * wave2;
            s.cpu.user_pct = s.cpu.total_pct * 0.72;
            s.cpu.system_pct = s.cpu.total_pct * 0.22;
            s.cpu.iowait_pct = s.cpu.total_pct * 0.06;
            s.nets[0].rx_bps = (1_500_000.0 + 2_600_000.0 * wave + 600_000.0 * wave2) as u64;
            s.nets[0].tx_bps = (300_000.0 + 700_000.0 * wave2) as u64;
            s.mem.used = 17_500_000_000 + (1_700_000_000.0 * (t * 4.0).sin().abs()) as u64;
            s
        })
        .collect()
}

pub fn demo_processes() -> Vec<ProcessInfo> {
    let mk = |pid: u32,
              ppid: u32,
              name: &str,
              cmd: &str,
              user: &str,
              state: &str,
              threads: u32,
              cpu: f32,
              rss: u64,
              start: u64| ProcessInfo {
        pid,
        ppid,
        start_time: start,
        name: name.into(),
        cmd: cmd.into(),
        user: user.into(),
        state: state.into(),
        threads,
        cpu_pct: cpu,
        rss_bytes: rss,
        cpu_time_ms: 123_456,
    };
    vec![
        mk(
            2481,
            1,
            "rustc",
            "rustc --crate-name trihelm_client --edition=2024 src/main.rs",
            "admin",
            "R",
            18,
            74.2,
            1_932_735_283,
            1_000,
        ),
        mk(
            1346,
            1,
            "demo-web",
            "/home/admin/apps/demo-web/bin/demo-web serve --service",
            "admin",
            "S",
            32,
            9.6,
            431_000_000,
            1_001,
        ),
        mk(
            872,
            1,
            "dockerd",
            "/usr/bin/dockerd -H fd://",
            "root",
            "S",
            48,
            3.1,
            192_000_000,
            1_002,
        ),
        mk(
            421,
            1,
            "smbd",
            "/usr/sbin/smbd --foreground --no-process-group",
            "root",
            "S",
            6,
            1.4,
            96_000_000,
            1_003,
        ),
        mk(
            3110,
            1,
            "node",
            "node /home/admin/apps/relay/server.js",
            "admin",
            "S",
            11,
            1.1,
            134_000_000,
            1_004,
        ),
        mk(
            2901,
            1,
            "beszel",
            "/beszel serve",
            "root",
            "S",
            9,
            0.7,
            44_000_000,
            1_005,
        ),
        mk(
            2902,
            1,
            "beszel-agent",
            "/agent",
            "root",
            "S",
            7,
            0.3,
            34_000_000,
            1_006,
        ),
        mk(
            2,
            0,
            "kthreadd",
            "[kthreadd]",
            "root",
            "I",
            1,
            0.0,
            0,
            1_007,
        ),
    ]
}

pub fn demo_audit() -> Vec<serde_json::Value> {
    let mk = |ts: u64, actor: &str, method: &str, result: &str, device: Option<&str>| serde_json::json!({"id": ts, "ts_ms": ts, "actor": actor, "device_id": device, "method": method, "params_summary": null, "result": result, "error": null, "duration_ms": 4, "remote_addr": null});
    vec![
        mk(
            DEMO_NOW_MS,
            "admin",
            "auth.mfa.verify",
            "ok",
            Some("dev-win11"),
        ),
        mk(
            DEMO_NOW_MS - 120_000,
            "admin",
            "auth.password.verify",
            "ok",
            None,
        ),
        mk(
            DEMO_NOW_MS - 2_400_000,
            "admin",
            "monitor.process.signal",
            "ok",
            Some("dev-win11"),
        ),
        mk(
            DEMO_NOW_MS - 10_800_000,
            "admin",
            "terminal.sessions.create",
            "ok",
            Some("dev-win11"),
        ),
        mk(
            DEMO_NOW_MS - 1_200_000_000,
            "admin",
            "auth.devices.revoke",
            "ok",
            Some("dev-win11"),
        ),
    ]
}

pub fn demo_devices() -> Vec<DeviceInfo> {
    vec![
        DeviceInfo {
            id: "dev-win11".into(),
            name: "Win11 ноутбук".into(),
            created_at: DEMO_NOW_MS - 12_000_000_000,
            last_seen_at: DEMO_NOW_MS,
            current: true,
        },
        DeviceInfo {
            id: "dev-tablet".into(),
            name: "Планшет в гостиной".into(),
            created_at: 1_798_000_000_000,
            last_seen_at: DEMO_NOW_MS - 6_000_000,
            current: false,
        },
    ]
}

pub fn demo_terminal_output() -> &'static str {
    "admin@demo-host:~$ uname -a\nLinux server 6.12.122+deb13-amd64 #1 SMP PREEMPT_DYNAMIC x86_64 GNU/Linux\nadmin@demo-host:~$ systemctl --user status demo-web --no-pager\n● demo-web.service - Demo web server\n     Loaded: loaded (/home/admin/.config/systemd/user/demo-web.service; enabled)\n     Active: active (running) since Sat 2026-12-20 15:48:02 MSK; 3h 54min ago\n   Main PID: 1346 (demo-web)\n      Tasks: 32 (limit: 38340)\n     Memory: 412.4M (peak: 511.8M)\nadmin@demo-host:~$ sudo apt update\n[sudo] пароль для admin:\nЧтение списков пакетов… Готово\nПостроение дерева зависимостей… Готово\nЧтение информации о состоянии… Готово\nВсе пакеты обновлены.\nadmin@demo-host:~$ demo-web upgrade\nУже установлена последняя версия: v2.6.6\nadmin@demo-host:~$ systemctl --user restart demo-web\nadmin@demo-host:~$ \n"
}

pub fn demo_ssh_profiles() -> Vec<SshProfile> {
    vec![
        SshProfile {
            id: "ssh-home".into(),
            name: "Домашний сервер".into(),
            host: "192.0.2.10".into(),
            port: 22,
            user: "admin".into(),
            key_path: Some("/home/admin/.ssh/id_ed25519".into()),
            created_at_ms: DEMO_NOW_MS - 10_800_000,
        },
        SshProfile {
            id: "ssh-stage".into(),
            name: "Тестовый стенд".into(),
            host: "192.0.2.120".into(),
            port: 2222,
            user: "deploy".into(),
            key_path: None,
            created_at_ms: DEMO_NOW_MS - 5_000_000,
        },
    ]
}

pub fn demo_alerts() -> Vec<AlertEvent> {
    vec![AlertEvent {
        rule: "temp_high".into(),
        severity: "warning".into(),
        active: true,
        value: 78.0,
        threshold: 80.0,
        since_ms: DEMO_NOW_MS - 10_000,
        title: "Высокая температура CPU".into(),
        message: "Температура пакета CPU 78 °C: близко к порогу 80 °C.".into(),
    }]
}

pub fn demo_service_detail() -> ServiceDetail {
    ServiceDetail {
        name: "demo-web.service".into(),
        scope: "user".into(),
        load: "loaded".into(),
        active: "active".into(),
        sub: "running".into(),
        description: "Demo web server".into(),
        fragment_path: Some("/home/admin/.config/systemd/user/demo-web.service".into()),
        unit_file_state: Some("enabled".into()),
        main_pid: Some(1346),
        exec_main: Some("Sat 2026-12-20 15:48:02 MSK".into()),
        memory_current: Some(432_537_600),
        tasks_current: Some(32),
        result: None,
    }
}

pub fn demo_compose_projects() -> Vec<ComposeProject> {
    vec![
        ComposeProject {
            name: "trihelm".into(),
            status: "running(2)".into(),
            working_dir: Some("/home/admin/apps/demo".into()),
            config_files: vec!["/home/admin/apps/demo/docker-compose.yml".into()],
            running: 2,
            total: 2,
        },
        ComposeProject {
            name: "relay".into(),
            status: "running(1)".into(),
            working_dir: Some("/home/admin/apps/relay".into()),
            config_files: vec!["/home/admin/apps/relay/compose.yaml".into()],
            running: 1,
            total: 1,
        },
        ComposeProject {
            name: "monitoring".into(),
            status: "exited(0)".into(),
            working_dir: Some("/home/admin/apps/monitoring".into()),
            config_files: vec!["/home/admin/apps/monitoring/compose.yml".into()],
            running: 0,
            total: 2,
        },
    ]
}

pub fn demo_docker_detail() -> ContainerDetail {
    ContainerDetail {
        id: "9f2c1a4b7e".into(),
        name: "demo-web".into(),
        image: "ghcr.io/example/demo-web:1.4.2".into(),
        image_id: "sha256:5f1c0b2e9a7d4c3b1e0f8a6d5c4b3a291807f6e5d4c3b2a190807f6e5d4c3b2a".into(),
        command: "demo-web serve --hostname 127.0.0.1 --port 4096".into(),
        state: "running".into(),
        status: "Up 3 hours".into(),
        created_at: Some("2026-12-20T12:30:00Z".into()),
        started_at: Some("2026-12-20T12:48:02Z".into()),
        finished_at: None,
        exit_code: Some(0),
        health: Some("healthy".into()),
        restart_policy: Some("unless-stopped".into()),
        project: Some("trihelm".into()),
        service: Some("demo-web".into()),
        ports: vec![ContainerPort {
            host_ip: Some("127.0.0.1".into()),
            host_port: Some(4096),
            container_port: 4096,
            protocol: "tcp".into(),
        }],
        mounts: vec![
            ContainerMount {
                kind: "bind".into(),
                source: "/home/admin/apps/demo".into(),
                destination: "/workspace".into(),
                rw: true,
                name: None,
            },
            ContainerMount {
                kind: "volume".into(),
                source: "trihelm-demo-web-data".into(),
                destination: "/home/admin/.local/share/demo-web".into(),
                rw: true,
                name: Some("trihelm-demo-web-data".into()),
            },
        ],
        networks: vec!["trihelm_default".into()],
    }
}

pub fn demo_docker_stats() -> ContainerStats {
    ContainerStats {
        cpu_pct: 2.4,
        mem_used_bytes: 186_646_528,
        mem_limit_bytes: 2_147_483_648,
        mem_pct: 8.69,
        net_rx_bytes: 14_820_000,
        net_tx_bytes: 3_410_000,
        blk_read_bytes: 42_000_000,
        blk_write_bytes: 1_240_000,
        pids: 12,
    }
}

pub fn demo_compose_output() -> (String, String) {
    (
        "Compose-проект «trihelm»: действие «restart» выполнено".into(),
        " Container trihelm-demo-web-1  Restarting\n Container trihelm-demo-web-1  Started\n"
            .into(),
    )
}

pub fn demo_trash() -> Vec<TrashEntry> {
    vec![
        TrashEntry {
            id: "1799800000000-2210-0-backup-old.tar.zst".into(),
            name: "backup-old.tar.zst".into(),
            original_path: "/home/admin/backup-old.tar.zst".into(),
            kind: "file".into(),
            size: 644_245_504,
            deleted_at_ms: DEMO_NOW_MS - 17_000_000,
        },
        TrashEntry {
            id: "1799500000000-2210-1-tmp-exports".into(),
            name: "tmp-exports".into(),
            original_path: "/home/admin/tmp-exports".into(),
            kind: "dir".into(),
            size: 12_480_000,
            deleted_at_ms: DEMO_NOW_MS - 6_000_000,
        },
        TrashEntry {
            id: "1799000000000-2210-2-draft.md".into(),
            name: "draft.md".into(),
            original_path: "/home/admin/draft.md".into(),
            kind: "file".into(),
            size: 4_096,
            deleted_at_ms: DEMO_NOW_MS - 12_000_000_000,
        },
    ]
}

pub fn demo_search() -> FsSearchResponse {
    FsSearchResponse {
        entries: vec![
            FileEntry {
                name: "2026-12.md".into(),
                path: "/home/admin/reports/2026-12.md".into(),
                kind: "file".into(),
                size: 18_430,
                mtime_ms: DEMO_NOW_MS - 5_000_000,
            },
            FileEntry {
                name: "report-template.md".into(),
                path: "/home/admin/notes/report-template.md".into(),
                kind: "file".into(),
                size: 3_120,
                mtime_ms: DEMO_NOW_MS - 17_000_000,
            },
        ],
        truncated: false,
    }
}

pub fn demo_disks() -> DisksResponse {
    DisksResponse {
        devices: vec![DiskDevice {
            name: "sda".into(),
            path: "/dev/sda".into(),
            size_bytes: 1_000_204_886_016,
            model: Some("Samsung SSD 870 EVO 1TB".into()),
            rotational: false,
            removable: false,
            partitions: vec![
                DiskPartition {
                    name: "sda1".into(),
                    path: "/dev/sda1".into(),
                    size_bytes: 536_870_912,
                    fs_type: Some("vfat".into()),
                    uuid: Some("2C1A-9F4B".into()),
                    mount_point: Some("/boot/efi".into()),
                },
                DiskPartition {
                    name: "sda2".into(),
                    path: "/dev/sda2".into(),
                    size_bytes: 999_653_179_392,
                    fs_type: Some("ext4".into()),
                    uuid: Some("7c1e9f2a-4b3d-4a5e-9c8b-1d2e3f4a5b6c".into()),
                    mount_point: Some("/".into()),
                },
            ],
        }],
        raids: vec![RaidArray {
            device: "/dev/md0".into(),
            name: "md0".into(),
            level: "raid1".into(),
            state: "active".into(),
            raid_disks: 2,
            active_disks: 2,
            failed_disks: 0,
            size_bytes: 2_000_000_000_000,
            members: vec!["nvme0n1p1".into(), "nvme1n1p1".into()],
        }],
        luks: vec![LuksVolume {
            name: "cryptdata".into(),
            path: "/dev/mapper/cryptdata".into(),
            uuid: Some("CRYPT-LUKS2-0123456789abcdef0123456789abcdef-cryptdata".into()),
            backing_device: Some("/dev/md0".into()),
            size_bytes: 1_999_000_000_000,
            active: true,
        }],
        mounts: vec![
            StorageMount {
                source: "/dev/sda2".into(),
                target: "/".into(),
                fs_type: "ext4".into(),
                total_bytes: 423_000_000_000,
                used_bytes: 139_000_000_000,
                avail_bytes: 263_000_000_000,
                used_pct: 35.0,
                inodes_total: 26_000_000,
                inodes_used: 3_120_000,
            },
            StorageMount {
                source: "/dev/sda1".into(),
                target: "/boot/efi".into(),
                fs_type: "vfat".into(),
                total_bytes: 536_000_000,
                used_bytes: 6_000_000,
                avail_bytes: 530_000_000,
                used_pct: 1.1,
                inodes_total: 0,
                inodes_used: 0,
            },
        ],
        warnings: Vec::new(),
    }
}

pub fn demo_topology() -> TopologyResponse {
    use std::collections::BTreeMap;
    let meta = |pairs: &[(&str, &str)]| -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    };
    TopologyResponse {
        generated_at_ms: DEMO_NOW_MS,
        nodes: vec![
            TopologyNode {
                id: "host".into(),
                kind: "host".into(),
                label: "server".into(),
                subtitle: Some("Debian 13 · 12 дней".into()),
                status: "online".into(),
                meta: meta(&[]),
            },
            TopologyNode {
                id: "iface:lo".into(),
                kind: "interface".into(),
                label: "lo".into(),
                subtitle: Some("127.0.0.1, ::1".into()),
                status: "unknown".into(),
                meta: meta(&[("addresses", "127.0.0.1, ::1"), ("mtu", "65536")]),
            },
            TopologyNode {
                id: "iface:enp1s0".into(),
                kind: "interface".into(),
                label: "enp1s0".into(),
                subtitle: Some("192.0.2.10".into()),
                status: "up".into(),
                meta: meta(&[
                    ("addresses", "192.0.2.10"),
                    ("mac", "02:00:5e:10:00:01"),
                    ("mtu", "1500"),
                    ("speed_mbps", "1000"),
                ]),
            },
            TopologyNode {
                id: "iface:docker0".into(),
                kind: "interface".into(),
                label: "docker0".into(),
                subtitle: Some("172.17.0.1/16".into()),
                status: "up".into(),
                meta: meta(&[("addresses", "172.17.0.1"), ("mtu", "1500")]),
            },
            TopologyNode {
                id: "docker_network:a1b2c3d4e5f6".into(),
                kind: "docker_network".into(),
                label: "trihelm_default".into(),
                subtitle: Some("bridge · 172.18.0.0/16".into()),
                status: "active".into(),
                meta: meta(&[("driver", "bridge"), ("subnet", "172.18.0.0/16")]),
            },
            TopologyNode {
                id: "docker_network:b2c3d4e5f6a7".into(),
                kind: "docker_network".into(),
                label: "relay_default".into(),
                subtitle: Some("bridge · 172.19.0.0/16".into()),
                status: "active".into(),
                meta: meta(&[("driver", "bridge"), ("subnet", "172.19.0.0/16")]),
            },
            TopologyNode {
                id: "container:9f2c1a4b7e".into(),
                kind: "container".into(),
                label: "demo-web".into(),
                subtitle: Some("ghcr.io/example/demo-web:1.4.2 · running".into()),
                status: "running".into(),
                meta: meta(&[
                    ("project", "trihelm"),
                    ("image", "ghcr.io/example/demo-web:1.4.2"),
                ]),
            },
            TopologyNode {
                id: "container:3b7d8e1f20".into(),
                kind: "container".into(),
                label: "relay".into(),
                subtitle: Some("node:24-alpine · running".into()),
                status: "running".into(),
                meta: meta(&[("project", "relay"), ("image", "node:24-alpine")]),
            },
            TopologyNode {
                id: "container:c4a9f0d312".into(),
                kind: "container".into(),
                label: "beszel-agent".into(),
                subtitle: Some("henrygd/beszel-agent:latest · exited".into()),
                status: "exited".into(),
                meta: meta(&[
                    ("project", "trihelm"),
                    ("image", "henrygd/beszel-agent:latest"),
                ]),
            },
        ],
        edges: vec![
            TopologyEdge {
                id: "edge:host:has_interface:lo".into(),
                from: "host".into(),
                to: "iface:lo".into(),
                kind: "has_interface".into(),
                label: None,
                meta: meta(&[]),
            },
            TopologyEdge {
                id: "edge:host:has_interface:enp1s0".into(),
                from: "host".into(),
                to: "iface:enp1s0".into(),
                kind: "has_interface".into(),
                label: None,
                meta: meta(&[]),
            },
            TopologyEdge {
                id: "edge:host:has_interface:docker0".into(),
                from: "host".into(),
                to: "iface:docker0".into(),
                kind: "has_interface".into(),
                label: None,
                meta: meta(&[]),
            },
            TopologyEdge {
                id: "edge:iface:docker0:bridge:trihelm".into(),
                from: "iface:docker0".into(),
                to: "docker_network:a1b2c3d4e5f6".into(),
                kind: "bridge".into(),
                label: None,
                meta: meta(&[]),
            },
            TopologyEdge {
                id: "edge:iface:docker0:bridge:relay".into(),
                from: "iface:docker0".into(),
                to: "docker_network:b2c3d4e5f6a7".into(),
                kind: "bridge".into(),
                label: None,
                meta: meta(&[]),
            },
            TopologyEdge {
                id: "edge:container:9f2c1a4b7e:attached".into(),
                from: "container:9f2c1a4b7e".into(),
                to: "docker_network:a1b2c3d4e5f6".into(),
                kind: "attached".into(),
                label: None,
                meta: meta(&[]),
            },
            TopologyEdge {
                id: "edge:container:c4a9f0d312:attached".into(),
                from: "container:c4a9f0d312".into(),
                to: "docker_network:a1b2c3d4e5f6".into(),
                kind: "attached".into(),
                label: None,
                meta: meta(&[]),
            },
            TopologyEdge {
                id: "edge:container:3b7d8e1f20:attached".into(),
                from: "container:3b7d8e1f20".into(),
                to: "docker_network:b2c3d4e5f6a7".into(),
                kind: "attached".into(),
                label: None,
                meta: meta(&[]),
            },
            TopologyEdge {
                id: "edge:host:publish:demo-web".into(),
                from: "host".into(),
                to: "container:9f2c1a4b7e".into(),
                kind: "publish".into(),
                label: Some("127.0.0.1:4096 -> 4096/tcp".into()),
                meta: meta(&[]),
            },
            TopologyEdge {
                id: "edge:host:publish:relay".into(),
                from: "host".into(),
                to: "container:3b7d8e1f20".into(),
                kind: "publish".into(),
                label: Some("0.0.0.0:8787 -> 8787/tcp".into()),
                meta: meta(&[]),
            },
        ],
        warnings: Vec::new(),
    }
}

pub fn demo_routes() -> NetRoutesResponse {
    NetRoutesResponse {
        routes: vec![
            NetRoute {
                destination: "0.0.0.0/0".into(),
                gateway: Some("192.0.2.1".into()),
                interface: "enp1s0".into(),
                metric: Some(100),
            },
            NetRoute {
                destination: "192.0.2.0/24".into(),
                gateway: None,
                interface: "enp1s0".into(),
                metric: Some(100),
            },
            NetRoute {
                destination: "172.17.0.0/16".into(),
                gateway: None,
                interface: "docker0".into(),
                metric: Some(0),
            },
        ],
        default_gateway: Some("192.0.2.1".into()),
        dns: NetDns {
            servers: vec!["192.0.2.1".into(), "1.1.1.1".into()],
            search: vec!["lan".into()],
        },
    }
}

pub fn demo_port_inventory() -> PortInventoryResponse {
    PortInventoryResponse {
        ports: vec![
            UnifiedPort {
                proto: "tcp".into(),
                bind_addr: "0.0.0.0".into(),
                port: 22,
                scope: "any".into(),
                owner_kind: "host".into(),
                owner_name: Some("sshd".into()),
                pid: Some(812),
                container_id: None,
                container_name: None,
                project: None,
                container_port: None,
                process: Some("sshd".into()),
            },
            UnifiedPort {
                proto: "tcp".into(),
                bind_addr: "127.0.0.1".into(),
                port: 4096,
                scope: "loopback".into(),
                owner_kind: "docker".into(),
                owner_name: Some("demo-web".into()),
                pid: Some(2210),
                container_id: Some("9f2c1a4b7e".into()),
                container_name: Some("demo-web".into()),
                project: Some("trihelm".into()),
                container_port: Some(4096),
                process: Some("docker-proxy".into()),
            },
            UnifiedPort {
                proto: "tcp".into(),
                bind_addr: "0.0.0.0".into(),
                port: 8787,
                scope: "any".into(),
                owner_kind: "docker".into(),
                owner_name: Some("relay".into()),
                pid: None,
                container_id: Some("3b7d8e1f20".into()),
                container_name: Some("relay".into()),
                project: Some("relay".into()),
                container_port: Some(8787),
                process: None,
            },
            UnifiedPort {
                proto: "tcp".into(),
                bind_addr: "0.0.0.0".into(),
                port: 9443,
                scope: "any".into(),
                owner_kind: "host".into(),
                owner_name: Some("trihelm-agent".into()),
                pid: Some(1542),
                container_id: None,
                container_name: None,
                project: None,
                container_port: None,
                process: Some("trihelm-agent".into()),
            },
        ],
        warnings: Vec::new(),
    }
}

pub fn demo_firewall_status() -> FirewallStatusResponse {
    FirewallStatusResponse {
        enabled: true,
        rules: vec![
            FirewallRule {
                id: "block-telnet".into(),
                action: FirewallAction::Block,
                proto: "tcp".into(),
                port: 23,
                sources: Vec::new(),
            },
            FirewallRule {
                id: "restrict-admin".into(),
                action: FirewallAction::Restrict,
                proto: "tcp".into(),
                port: 8080,
                sources: vec!["192.0.2.0/24".into(), "10.8.0.0/16".into()],
            },
            FirewallRule {
                id: "restrict-demo-web".into(),
                action: FirewallAction::Restrict,
                proto: "tcp".into(),
                port: 4096,
                sources: vec!["127.0.0.1".into()],
            },
        ],
        revision: 7,
        pending: None,
        last_error: None,
    }
}

pub fn demo_firewall_pending() -> PendingInfo {
    PendingInfo {
        tx_id: "7c41a9e2-3b64-4d0a-9f18-2c6e5a1b8d03".into(),
        expires_at_ms: DEMO_NOW_MS + 48_000,
    }
}

pub fn demo_firewall_preview() -> FirewallPreviewResponse {
    let ruleset = [
        "# managed-by:trihelm",
        "# deterministic ruleset rendered by trihelm-agent; do not edit by hand",
        "destroy table inet trihelm",
        "table inet trihelm {",
        "  comment \"managed-by:trihelm\"",
        "  chain pre_guard {",
        "    type filter hook prerouting priority -250; policy accept;",
        "    tcp dport 23 counter drop comment \"trihelm:block:block-telnet\"",
        "    ip saddr != { 127.0.0.1 } tcp dport 4096 counter drop comment \"trihelm:restrict:restrict-demo-web:ipv4\"",
        "    meta nfproto ipv6 tcp dport 4096 counter drop comment \"trihelm:restrict:restrict-demo-web:ipv6\"",
        "    ip saddr != { 10.8.0.0/16, 192.0.2.0/24 } tcp dport 8080 counter drop comment \"trihelm:restrict:restrict-admin:ipv4\"",
        "    meta nfproto ipv6 tcp dport 8080 counter drop comment \"trihelm:restrict:restrict-admin:ipv6\"",
        "  }",
        "  chain input {",
        "    type filter hook input priority 0; policy accept;",
        "    iifname \"lo\" accept",
        "    ct state established,related accept",
        "    icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-advert } accept",
        "    tcp dport { 22, 9443, 8787, 8788 } accept comment \"trihelm:protected\"",
        "    udp dport { 22, 9443, 8787, 8788 } accept comment \"trihelm:protected\"",
        "    tcp dport 23 counter drop comment \"trihelm:block:block-telnet\"",
        "    ip saddr != { 127.0.0.1 } tcp dport 4096 counter drop comment \"trihelm:restrict:restrict-demo-web:ipv4\"",
        "    meta nfproto ipv6 tcp dport 4096 counter drop comment \"trihelm:restrict:restrict-demo-web:ipv6\"",
        "    ip saddr != { 10.8.0.0/16, 192.0.2.0/24 } tcp dport 8080 counter drop comment \"trihelm:restrict:restrict-admin:ipv4\"",
        "    meta nfproto ipv6 tcp dport 8080 counter drop comment \"trihelm:restrict:restrict-admin:ipv6\"",
        "  }",
        "}",
    ];
    FirewallPreviewResponse {
        ruleset: format!("{}\n", ruleset.join("\n")),
        warnings: vec!["Правило block-telnet затрагивает привилегированный порт 23".into()],
        protected_ok: true,
    }
}
