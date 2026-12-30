//! Disk and mount inventory parsed from `/sys/block`, `/proc/mounts` and statvfs.

use std::collections::HashSet;
use std::fs;
use std::path::Path;

use serde_json::{Value, json};
use trihelm_core::CallContext;
use trihelm_protocol::{
    DiskDevice, DiskPartition, DisksResponse, LuksVolume, RaidArray, RpcError, StorageMount,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MountEntry {
    pub source: String,
    pub target: String,
    pub fs_type: String,
}

const PSEUDO_FS: &[&str] = &[
    "proc",
    "sysfs",
    "devpts",
    "devtmpfs",
    "tmpfs",
    "cgroup",
    "cgroup2",
    "pstore",
    "securityfs",
    "debugfs",
    "tracefs",
    "configfs",
    "fusectl",
    "mqueue",
    "hugetlbfs",
    "autofs",
    "binfmt_misc",
    "bpf",
    "nsfs",
    "efivarfs",
    "selinuxfs",
    "rpc_pipefs",
    "nfsd",
    "rootfs",
    "ramfs",
    "fuse.portal",
    "fuse.gvfsd-fuse",
];

fn unescape_mount(s: &str) -> String {
    s.replace("\\040", " ")
        .replace("\\011", "\t")
        .replace("\\012", "\n")
        .replace("\\134", "\\")
}

/// Parse `/proc/mounts` lines, filter pseudo filesystems and deduplicate mount targets.
pub fn parse_mount_entries(content: &str) -> Vec<MountEntry> {
    let mut out = Vec::new();
    let mut seen_targets = HashSet::new();
    for line in content.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 3 {
            continue;
        }
        let fs_type = fields[2].to_string();
        if PSEUDO_FS.contains(&fs_type.as_str()) {
            continue;
        }
        let source = unescape_mount(fields[0]);
        let target = unescape_mount(fields[1]);
        if !seen_targets.insert(target.clone()) {
            continue;
        }
        out.push(MountEntry {
            source,
            target,
            fs_type,
        });
    }
    out
}

fn collect_mounts(entries: &[MountEntry]) -> (Vec<StorageMount>, Vec<String>) {
    let mut mounts = Vec::new();
    let mut warnings = Vec::new();
    for entry in entries {
        let stat = match nix::sys::statvfs::statvfs(Path::new(&entry.target)) {
            Ok(stat) => stat,
            Err(e) => {
                warnings.push(format!("statvfs {}: {e}", entry.target));
                continue;
            }
        };
        let block = stat.fragment_size().max(1);
        let total = stat.blocks().saturating_mul(block);
        let free = stat.blocks_free().saturating_mul(block);
        let used = total.saturating_sub(free);
        let avail = stat.blocks_available().saturating_mul(block);
        let pct = if total > 0 {
            (used as f64 / total as f64 * 100.0) as f32
        } else {
            0.0
        };
        let inodes_total = stat.files();
        let inodes_used = inodes_total.saturating_sub(stat.files_free());
        mounts.push(StorageMount {
            source: entry.source.clone(),
            target: entry.target.clone(),
            fs_type: entry.fs_type.clone(),
            total_bytes: total,
            used_bytes: used,
            avail_bytes: avail,
            used_pct: (pct * 10.0).round() / 10.0,
            inodes_total,
            inodes_used,
        });
    }
    (mounts, warnings)
}

fn read_trim(path: &Path) -> Option<String> {
    fs::read_to_string(path)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn read_u64(path: &Path) -> Result<u64, std::io::Error> {
    fs::read_to_string(path)?
        .trim()
        .parse::<u64>()
        .map_err(|e| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("некорректное число в {}: {e}", path.display()),
            )
        })
}

fn uuid_for_partition(by_uuid: &Path, part_name: &str) -> Option<String> {
    let rd = fs::read_dir(by_uuid).ok()?;
    let mut entries: Vec<_> = rd.flatten().collect();
    entries.sort_by_key(|e| e.file_name());
    for item in entries {
        let uuid = item.file_name().to_string_lossy().to_string();
        if let Ok(target) = fs::read_link(item.path())
            && target.file_name().and_then(|n| n.to_str()) == Some(part_name)
        {
            return Some(uuid);
        }
    }
    None
}

fn is_ignored_device(name: &str) -> bool {
    ["loop", "ram", "zram", "fd", "sr"]
        .iter()
        .any(|prefix| name.starts_with(prefix))
}

/// Read block devices from a sysfs `block` directory (injectable for tests).
pub fn read_sys_block_devices(
    sys_block: &Path,
    mounts: &[MountEntry],
    by_uuid: &Path,
) -> (Vec<DiskDevice>, Vec<String>) {
    let mut warnings = Vec::new();
    let rd = match fs::read_dir(sys_block) {
        Ok(rd) => rd,
        Err(e) => {
            warnings.push(format!("Не удалось прочитать {}: {e}", sys_block.display()));
            return (Vec::new(), warnings);
        }
    };
    let mut names: Vec<String> = rd
        .flatten()
        .map(|e| e.file_name().to_string_lossy().to_string())
        .filter(|n| !is_ignored_device(n))
        .collect();
    names.sort();

    let mut devices = Vec::new();
    for name in names {
        let dir = sys_block.join(&name);
        let size_bytes = match read_u64(&dir.join("size")) {
            Ok(sectors) => sectors.saturating_mul(512),
            Err(e) => {
                warnings.push(format!("{name}: не удалось прочитать размер: {e}"));
                0
            }
        };
        let removable = read_trim(&dir.join("removable")).as_deref() == Some("1");
        let rotational = read_trim(&dir.join("queue/rotational")).as_deref() == Some("1");
        let model = read_trim(&dir.join("device/model"));

        let mut partitions = Vec::new();
        if let Ok(rd) = fs::read_dir(&dir) {
            let mut entries: Vec<_> = rd.flatten().collect();
            entries.sort_by_key(|e| e.file_name());
            for item in entries {
                let part_name = item.file_name().to_string_lossy().to_string();
                if part_name == name {
                    continue;
                }
                let part_dir = item.path();
                if !part_dir.is_dir() || !part_dir.join("size").exists() {
                    continue;
                }
                let looks_like_partition = part_dir.join("partition").exists()
                    || (part_name.starts_with(&name)
                        && part_name[name.len()..]
                            .chars()
                            .next()
                            .is_some_and(|c| c.is_ascii_digit() || c == 'p'));
                if !looks_like_partition {
                    continue;
                }
                let part_size = match read_u64(&part_dir.join("size")) {
                    Ok(sectors) => sectors.saturating_mul(512),
                    Err(e) => {
                        warnings.push(format!("{part_name}: не удалось прочитать размер: {e}"));
                        continue;
                    }
                };
                let part_path = format!("/dev/{part_name}");
                let mount = mounts.iter().find(|m| {
                    m.source == part_path || m.source.ends_with(&format!("/{part_name}"))
                });
                partitions.push(DiskPartition {
                    name: part_name.clone(),
                    path: part_path,
                    size_bytes: part_size,
                    fs_type: mount.map(|m| m.fs_type.clone()),
                    uuid: uuid_for_partition(by_uuid, &part_name),
                    mount_point: mount.map(|m| m.target.clone()),
                });
            }
        }
        devices.push(DiskDevice {
            name: name.clone(),
            path: format!("/dev/{name}"),
            size_bytes,
            model,
            rotational,
            removable,
            partitions,
        });
    }
    (devices, warnings)
}

/// Parse `/proc/mdstat` into a read-only RAID inventory.
pub fn parse_mdstat(text: &str) -> Vec<RaidArray> {
    let mut out: Vec<RaidArray> = Vec::new();
    let mut current: Option<usize> = None;
    for line in text.lines() {
        if line.trim().is_empty() {
            current = None;
            continue;
        }
        if !line.starts_with(char::is_whitespace) {
            let Some((name, rest)) = line.split_once(':') else {
                current = None;
                continue;
            };
            let name = name.trim();
            if !name.starts_with("md") {
                current = None;
                continue;
            }
            let tokens: Vec<&str> = rest.split_whitespace().collect();
            let level = tokens
                .iter()
                .find(|t| {
                    t.starts_with("raid")
                        || matches!(**t, "linear" | "multipath" | "faulty" | "container")
                })
                .copied()
                .unwrap_or("")
                .to_string();
            let mut members = Vec::new();
            let mut failed = 0u32;
            for token in &tokens {
                let failed_marker = token.contains("(F)");
                let base = token.split('[').next().unwrap_or("");
                if token.contains('[') && !token.starts_with('[') && !base.is_empty() {
                    members.push(base.to_string());
                    if failed_marker {
                        failed += 1;
                    }
                }
            }
            let active_here = tokens.first().copied().unwrap_or("");
            let array = RaidArray {
                device: format!("/dev/{name}"),
                name: name.to_string(),
                level,
                state: if active_here == "inactive" {
                    "inactive".into()
                } else if failed > 0 {
                    "degraded".into()
                } else {
                    "active".into()
                },
                raid_disks: members.len() as u32,
                active_disks: (members.len() as u32).saturating_sub(failed),
                failed_disks: failed,
                size_bytes: 0,
                members,
            };
            out.push(array);
            current = Some(out.len() - 1);
        } else if let Some(array) = current.and_then(|index| out.get_mut(index)) {
            let tokens: Vec<&str> = line.split_whitespace().collect();
            if array.size_bytes == 0
                && let Some(pos) = tokens.iter().position(|t| *t == "blocks")
                && pos > 0
                && let Ok(blocks) = tokens[pos - 1].parse::<u64>()
            {
                array.size_bytes = blocks.saturating_mul(1024);
            }
            if let Some(shape) = tokens
                .iter()
                .find(|t| t.starts_with('[') && t.contains('/'))
                && let Some((total, active)) = shape
                    .trim_matches(['[', ']'])
                    .split_once('/')
                    .and_then(|(a, b)| {
                        let total = a.parse::<u32>().ok()?;
                        let active = b.parse::<u32>().ok()?;
                        Some((total, active))
                    })
            {
                array.raid_disks = total;
                array.active_disks = active.min(total);
                if array.active_disks < array.raid_disks && array.state == "active" {
                    array.state = "degraded".into();
                }
            }
        }
    }
    out
}

/// Scan `/sys/block/dm-*` for LUKS device-mapper volumes.
pub fn read_luks_volumes(sys_block: &Path) -> Vec<LuksVolume> {
    let mut out = Vec::new();
    let Ok(rd) = fs::read_dir(sys_block) else {
        return out;
    };
    let mut names: Vec<String> = rd
        .flatten()
        .map(|e| e.file_name().to_string_lossy().to_string())
        .filter(|n| n.starts_with("dm-"))
        .collect();
    names.sort();
    for dm in names {
        let dir = sys_block.join(&dm);
        let Some(uuid) = read_trim(&dir.join("dm/uuid")) else {
            continue;
        };
        if !(uuid.starts_with("CRYPT-LUKS1-") || uuid.starts_with("CRYPT-LUKS2-")) {
            continue;
        }
        let name = read_trim(&dir.join("dm/name")).unwrap_or_else(|| dm.clone());
        let size_bytes = read_u64(&dir.join("size"))
            .map(|sectors| sectors.saturating_mul(512))
            .unwrap_or(0);
        let mut slaves: Vec<String> = fs::read_dir(dir.join("slaves"))
            .map(|rd| {
                rd.flatten()
                    .map(|e| e.file_name().to_string_lossy().to_string())
                    .collect()
            })
            .unwrap_or_default();
        slaves.sort();
        let backing_device = slaves.first().map(|s| format!("/dev/{s}"));
        out.push(LuksVolume {
            name: name.clone(),
            path: format!("/dev/mapper/{name}"),
            uuid: Some(uuid),
            backing_device,
            size_bytes,
            active: !slaves.is_empty(),
        });
    }
    out
}

fn collect_disks() -> DisksResponse {
    let mut warnings = Vec::new();
    let mounts_content = match fs::read_to_string("/proc/mounts") {
        Ok(content) => content,
        Err(e) => {
            warnings.push(format!("Не удалось прочитать /proc/mounts: {e}"));
            String::new()
        }
    };
    let entries = parse_mount_entries(&mounts_content);
    let (mounts, mut mount_warnings) = collect_mounts(&entries);
    warnings.append(&mut mount_warnings);
    let (devices, mut device_warnings) = read_sys_block_devices(
        Path::new("/sys/block"),
        &entries,
        Path::new("/dev/disk/by-uuid"),
    );
    warnings.append(&mut device_warnings);
    let raids = match fs::read_to_string("/proc/mdstat") {
        Ok(text) => parse_mdstat(&text),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(e) => {
            warnings.push(format!("Не удалось прочитать /proc/mdstat: {e}"));
            Vec::new()
        }
    };
    let luks = read_luks_volumes(Path::new("/sys/block"));
    DisksResponse {
        devices,
        mounts,
        raids,
        luks,
        warnings,
    }
}

pub(crate) async fn disks_list(_ctx: CallContext, _params: Value) -> Result<Value, RpcError> {
    let resp = tokio::task::spawn_blocking(collect_disks)
        .await
        .map_err(|e| RpcError::internal(format!("Сбор дисков прерван: {e}")))?;
    Ok(json!(resp))
}
