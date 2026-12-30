//! Real Linux collector built on `/proc` and `/sys` parsers.

use std::collections::{BTreeMap, HashMap};
use std::path::Path;

use parking_lot::Mutex;
use trihelm_protocol::{
    CpuStats, DiskIo, MemStats, MonitorSnapshot, MountInfo, NetStats, PsiStats, Sensor,
    SocketsStats, Temps,
};

use crate::parse::{
    CpuTimes, DiskStat, NetDevStat, cpu_pct, map_core_temps, parse_diskstats, parse_hwmon_dir,
    parse_loadavg, parse_meminfo, parse_netdev, parse_pressure, parse_sockstat, parse_stat,
    parse_tcp_states, parse_uptime,
};

const REAL_FS: &[&str] = &[
    "ext2", "ext3", "ext4", "xfs", "btrfs", "zfs", "vfat", "exfat", "ntfs", "ntfs3", "f2fs", "nfs",
    "nfs4", "cifs", "overlay",
];
const VIRTUAL_IFACE_PREFIXES: &[&str] = &[
    "lo",
    "docker",
    "br-",
    "veth",
    "virbr",
    "tun",
    "tap",
    "wg",
    "tailscale",
    "cni",
    "flannel",
    "kube",
    "vxlan",
];

#[derive(Default)]
struct Prev {
    ts_ms: u64,
    cpu_total: Option<CpuTimes>,
    cpu_cores: Vec<CpuTimes>,
    net: BTreeMap<String, NetDevStat>,
    disk: BTreeMap<String, DiskStat>,
    proc_cpu: HashMap<u32, (u64, u64)>,
    proc_ts_ms: u64,
}

pub struct Collector {
    hostname: String,
    primary_iface: String,
    prev: Mutex<Prev>,
    clk_tck: u64,
    page_size: u64,
    ncpu: usize,
    users: Mutex<HashMap<u32, String>>,
    disks: Vec<String>,
}

impl Collector {
    pub fn new(primary_iface: String) -> Self {
        let hostname = std::fs::read_to_string("/etc/hostname")
            .map(|s| s.trim().to_string())
            .ok()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "server".into());
        let clk_tck = unsafe { libc::sysconf(libc::_SC_CLK_TCK) }.max(1) as u64;
        let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) }.max(4096) as u64;
        let ncpu = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1);
        let disks = list_block_disks();
        Self {
            hostname,
            primary_iface,
            prev: Mutex::new(Prev::default()),
            clk_tck,
            page_size,
            ncpu,
            users: Mutex::new(HashMap::new()),
            disks,
        }
    }

    pub fn hostname(&self) -> &str {
        &self.hostname
    }

    pub fn ncpu(&self) -> usize {
        self.ncpu
    }

    pub fn collect(&self, now_ms: u64) -> MonitorSnapshot {
        let read = |p: &str| std::fs::read_to_string(p).unwrap_or_default();
        let stat = read("/proc/stat");
        let (cpu_total, cpu_cores) = parse_stat(&stat);
        let meminfo = parse_meminfo(&read("/proc/meminfo"));
        let load = parse_loadavg(&read("/proc/loadavg"));
        let uptime_s = parse_uptime(&read("/proc/uptime"));
        let sensors = read_all_sensors();
        let core_count = if cpu_cores.is_empty() {
            self.ncpu
        } else {
            cpu_cores.len()
        };
        let (package_c, package_crit_c, core_temps, max_temp) =
            map_core_temps(&sensors, core_count);
        let temps = Temps {
            package_c,
            package_crit_c,
            cores: core_temps,
            max_c: max_temp,
        };

        let mem_total = meminfo.get("MemTotal").copied().unwrap_or(0);
        let mem_available = meminfo.get("MemAvailable").copied().unwrap_or(0);
        let mem_free = meminfo.get("MemFree").copied().unwrap_or(0);
        let cached = meminfo.get("Cached").copied().unwrap_or(0)
            + meminfo.get("SReclaimable").copied().unwrap_or(0);
        let swap_total = meminfo.get("SwapTotal").copied().unwrap_or(0);
        let swap_free = meminfo.get("SwapFree").copied().unwrap_or(0);
        let mem = MemStats {
            total: mem_total,
            used: mem_total.saturating_sub(mem_available),
            available: mem_available,
            cached,
            free: mem_free,
            swap_total,
            swap_used: swap_total.saturating_sub(swap_free),
            swap_free,
        };

        let psi = read_psi();
        let freq_mhz = read_freq_mhz().unwrap_or(0);

        // Mounts (real filesystems only).
        let mounts = read_mounts();

        // Network + disks need deltas against the previous tick.
        let netdev = parse_netdev(&read("/proc/net/dev"));
        let diskstats = parse_diskstats(&read("/proc/diskstats"));
        let mut prev = self.prev.lock();
        let dt_ms = now_ms.saturating_sub(prev.ts_ms);
        let dt_s = if prev.ts_ms > 0 && dt_ms > 0 {
            dt_ms as f64 / 1000.0
        } else {
            0.0
        };

        let (cpu, cores_pct) = match (&prev.cpu_total, cpu_total) {
            (Some(p), Some(c)) => {
                let pct = cpu_pct(p, &c);
                let cores: Vec<f32> = cpu_cores
                    .iter()
                    .enumerate()
                    .map(|(i, cur)| {
                        prev.cpu_cores
                            .get(i)
                            .map(|p| cpu_pct(p, cur).total)
                            .unwrap_or(0.0)
                    })
                    .collect();
                (pct, cores)
            }
            _ => (Default::default(), vec![0.0; cpu_cores.len()]),
        };
        let cpu_stats = CpuStats {
            total_pct: cpu.total,
            user_pct: cpu.user,
            system_pct: cpu.system,
            iowait_pct: cpu.iowait,
            steal_pct: cpu.steal,
            cores_pct,
            load,
            freq_mhz,
            temp_c: temps.package_c.or(temps.max_c),
            core_temps_c: temps.cores.clone(),
        };

        let nets = collect_nets(&netdev, &prev.net, dt_s, &self.primary_iface);
        let disks = collect_disks(&diskstats, &self.disks, &prev.disk, dt_s);
        let sockets = collect_sockets(
            &read("/proc/net/sockstat"),
            &read("/proc/net/sockstat6"),
            &read("/proc/net/tcp"),
            &read("/proc/net/tcp6"),
        );

        // Update previous state.
        prev.ts_ms = now_ms;
        prev.cpu_total = cpu_total;
        prev.cpu_cores = cpu_cores;
        prev.net = netdev;
        prev.disk = diskstats;
        drop(prev);

        MonitorSnapshot {
            ts_ms: now_ms,
            seq: 0,
            uptime_s,
            hostname: self.hostname.clone(),
            cpu: cpu_stats,
            mem,
            psi: Some(psi),
            disks,
            mounts,
            nets,
            sockets,
            sensors,
            temps,
        }
    }

    /// Scan `/proc` and compute per-process CPU percentages against the previous tick.
    pub fn collect_processes(&self, now_ms: u64) -> (Vec<trihelm_protocol::ProcessInfo>, u32) {
        let mut procs = Vec::new();
        let Ok(entries) = std::fs::read_dir("/proc") else {
            return (procs, 0);
        };
        let mut prev = self.prev.lock();
        let dt_s = if prev.proc_ts_ms > 0 && now_ms > prev.proc_ts_ms {
            (now_ms - prev.proc_ts_ms) as f64 / 1000.0
        } else {
            0.0
        };
        let mut new_cpu: HashMap<u32, (u64, u64)> = HashMap::new();
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(pid) = name.to_str().and_then(|s| s.parse::<u32>().ok()) else {
                continue;
            };
            let Some(p) = read_process(pid, self.clk_tck, self.page_size, &self.users) else {
                continue;
            };
            let key = (p.start_time, p.cpu_ticks);
            let cpu_pct = match prev.proc_cpu.get(&pid) {
                Some(&(prev_start, prev_ticks)) if prev_start == p.start_time && dt_s > 0.0 => {
                    let delta = p.cpu_ticks.saturating_sub(prev_ticks) as f64;
                    ((delta / self.clk_tck as f64) / dt_s * 100.0) as f32
                }
                _ => 0.0,
            };
            new_cpu.insert(pid, key);
            procs.push(trihelm_protocol::ProcessInfo {
                pid: p.pid,
                ppid: p.ppid,
                start_time: p.start_time,
                name: p.name,
                cmd: p.cmd,
                user: p.user,
                state: p.state,
                threads: p.threads,
                cpu_pct: (cpu_pct * 100.0).round() / 100.0,
                rss_bytes: p.rss_bytes,
                cpu_time_ms: p.cpu_ticks * 1000 / self.clk_tck,
            });
        }
        prev.proc_cpu = new_cpu;
        prev.proc_ts_ms = now_ms;
        drop(prev);
        let total = procs.len() as u32;
        (procs, total)
    }
}

pub struct RawProcess {
    pub pid: u32,
    pub ppid: u32,
    pub start_time: u64,
    pub cpu_ticks: u64,
    pub name: String,
    pub cmd: String,
    pub user: String,
    pub state: String,
    pub threads: u32,
    pub rss_bytes: u64,
}

/// Parse one `/proc/<pid>` directory. Returns None when the process vanished.
pub fn read_process(
    pid: u32,
    clk_tck: u64,
    page_size: u64,
    users: &Mutex<HashMap<u32, String>>,
) -> Option<RawProcess> {
    let _ = clk_tck;
    let base = format!("/proc/{pid}");
    let stat = std::fs::read_to_string(format!("{base}/stat")).ok()?;
    let open = stat.find('(')?;
    let close = stat.rfind(')')?;
    if close <= open {
        return None;
    }
    let name = stat[open + 1..close].to_string();
    let rest: Vec<&str> = stat[close + 1..].split_whitespace().collect();
    // rest[0] is field 3 (state), so field N maps to rest[N - 3].
    let get = |field: usize| -> u64 {
        rest.get(field - 3)
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(0)
    };
    let state = rest.first().copied().unwrap_or("?").to_string();
    let ppid = get(4) as u32;
    let utime = get(14);
    let stime = get(15);
    let threads = get(20) as u32;
    let start_time = get(22);
    let rss_pages = get(24);
    let status = std::fs::read_to_string(format!("{base}/status")).unwrap_or_default();
    let uid = status
        .lines()
        .find(|l| l.starts_with("Uid:"))
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|v| v.parse::<u32>().ok())
        .unwrap_or(0);
    let user = {
        let mut cache = users.lock();
        if let Some(u) = cache.get(&uid) {
            u.clone()
        } else {
            let u = lookup_user(uid).unwrap_or_else(|| uid.to_string());
            cache.insert(uid, u.clone());
            u
        }
    };
    let cmdline_raw = std::fs::read(format!("{base}/cmdline")).unwrap_or_default();
    let cmd = if cmdline_raw.is_empty() {
        format!("[{name}]")
    } else {
        let parts: Vec<String> = cmdline_raw
            .split(|&b| b == 0)
            .filter(|s| !s.is_empty())
            .map(|s| String::from_utf8_lossy(s).to_string())
            .collect();
        parts.join(" ")
    };
    Some(RawProcess {
        pid,
        ppid,
        start_time,
        cpu_ticks: utime + stime,
        name,
        cmd,
        user,
        state,
        threads,
        rss_bytes: rss_pages.saturating_mul(page_size),
    })
}

fn lookup_user(uid: u32) -> Option<String> {
    let passwd = std::fs::read_to_string("/etc/passwd").ok()?;
    for line in passwd.lines() {
        let mut f = line.split(':');
        let name = f.next()?;
        let _pw = f.next()?;
        let id = f.next()?;
        if id.parse::<u32>().ok() == Some(uid) {
            return Some(name.to_string());
        }
    }
    None
}

fn list_block_disks() -> Vec<String> {
    let mut out = Vec::new();
    if let Ok(entries) = std::fs::read_dir("/sys/block") {
        for e in entries.flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            if name.starts_with("loop")
                || name.starts_with("ram")
                || name.starts_with("zram")
                || name.starts_with("fd")
                || name.starts_with("sr")
            {
                continue;
            }
            out.push(name);
        }
    }
    out.sort();
    out
}

fn read_all_sensors() -> Vec<Sensor> {
    let mut all = Vec::new();
    if let Ok(entries) = std::fs::read_dir("/sys/class/hwmon") {
        let mut dirs: Vec<_> = entries.flatten().map(|e| e.path()).collect();
        dirs.sort();
        for dir in dirs {
            all.extend(parse_hwmon_dir(&dir));
        }
    }
    all
}

fn read_psi() -> PsiStats {
    let read = |p: &str| std::fs::read_to_string(p).unwrap_or_default();
    let cpu = parse_pressure(&read("/proc/pressure/cpu"));
    let mem = parse_pressure(&read("/proc/pressure/memory"));
    let io = parse_pressure(&read("/proc/pressure/io"));
    PsiStats {
        cpu_some10: cpu.some.avg10,
        cpu_some60: cpu.some.avg60,
        cpu_some300: cpu.some.avg300,
        mem_some10: mem.some.avg10,
        mem_full10: mem.full.avg10,
        io_some10: io.some.avg10,
        io_full10: io.full.avg10,
    }
}

fn read_freq_mhz() -> Option<u32> {
    let mut sum = 0u64;
    let mut count = 0u64;
    if let Ok(entries) = std::fs::read_dir("/sys/devices/system/cpu") {
        for e in entries.flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            if !name.starts_with("cpu") || !name[3..].chars().all(|c| c.is_ascii_digit()) {
                continue;
            }
            if let Ok(raw) = std::fs::read_to_string(e.path().join("cpufreq/scaling_cur_freq"))
                && let Ok(khz) = raw.trim().parse::<u64>()
            {
                sum += khz;
                count += 1;
            }
        }
    }
    if let Some(avg) = sum.checked_div(count) {
        return Some((avg / 1000) as u32);
    }
    let cpuinfo = std::fs::read_to_string("/proc/cpuinfo").ok()?;
    let mut sum = 0.0;
    let mut count = 0;
    for line in cpuinfo.lines() {
        if let Some(v) = line.strip_prefix("cpu MHz")
            && let Some(mhz) = v
                .split(':')
                .nth(1)
                .and_then(|s| s.trim().parse::<f64>().ok())
        {
            sum += mhz;
            count += 1;
        }
    }
    if count > 0 {
        Some((sum / count as f64) as u32)
    } else {
        None
    }
}

fn unescape_mount(s: &str) -> String {
    s.replace("\\040", " ")
        .replace("\\011", "\t")
        .replace("\\012", "\n")
        .replace("\\134", "\\")
}

fn read_mounts() -> Vec<MountInfo> {
    let content = std::fs::read_to_string("/proc/mounts").unwrap_or_default();
    let mut out = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let mut seen_devs = std::collections::HashSet::new();
    for line in content.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 3 {
            continue;
        }
        let fs = f[2].to_string();
        if !REAL_FS.contains(&fs.as_str()) {
            continue;
        }
        let mount = unescape_mount(f[1]);
        if !seen.insert(mount.clone()) {
            continue;
        }
        // systemd StateDirectory/LogsDirectory/PrivateTmp bind-mounts appear in
        // /proc/mounts with the same block device as /. Show one row per device
        // instead of duplicate filesystem usage for those paths.
        let dev = unescape_mount(f[0]);
        if !seen_devs.insert(dev.clone()) {
            continue;
        }
        let Ok(stat) = nix::sys::statvfs::statvfs(Path::new(&mount)) else {
            continue;
        };
        let block = stat.fragment_size().max(1);
        let total = stat.blocks().saturating_mul(block);
        if total == 0 {
            continue;
        }
        let used = total.saturating_sub(stat.blocks_free().saturating_mul(block));
        let avail = stat.blocks_available().saturating_mul(block);
        let used_pct = if total > 0 {
            used as f32 / total as f32 * 100.0
        } else {
            0.0
        };
        let files = stat.files();
        let inode_used_pct = if files > 0 {
            Some((files.saturating_sub(stat.files_free())) as f32 / files as f32 * 100.0)
        } else {
            None
        };
        out.push(MountInfo {
            mount,
            dev,
            fs,
            total,
            used,
            avail,
            used_pct: (used_pct * 10.0).round() / 10.0,
            inode_used_pct,
        });
    }
    out
}

fn is_physical_iface(name: &str) -> bool {
    !VIRTUAL_IFACE_PREFIXES.iter().any(|p| name.starts_with(p))
}

fn collect_nets(
    cur: &BTreeMap<String, NetDevStat>,
    prev: &BTreeMap<String, NetDevStat>,
    dt_s: f64,
    primary: &str,
) -> Vec<NetStats> {
    let mut out = Vec::new();
    for (name, c) in cur {
        if !is_physical_iface(name) {
            continue;
        }
        let (rx_bps, tx_bps) = match prev.get(name) {
            Some(p) if dt_s > 0.0 => (
                (c.rx_bytes.saturating_sub(p.rx_bytes) as f64 / dt_s) as u64,
                (c.tx_bytes.saturating_sub(p.tx_bytes) as f64 / dt_s) as u64,
            ),
            _ => (0, 0),
        };
        let sys = Path::new("/sys/class/net").join(name);
        let operstate = std::fs::read_to_string(sys.join("operstate"))
            .map(|s| s.trim().to_string())
            .unwrap_or_else(|_| "unknown".into());
        let speed_mbps = std::fs::read_to_string(sys.join("speed"))
            .ok()
            .and_then(|s| s.trim().parse::<i64>().ok())
            .filter(|v| *v > 0)
            .map(|v| v as u32);
        out.push(NetStats {
            name: name.clone(),
            rx_bps,
            tx_bps,
            rx_total: c.rx_bytes,
            tx_total: c.tx_bytes,
            rx_errs: c.rx_errs,
            tx_errs: c.tx_errs,
            rx_drops: c.rx_drops,
            tx_drops: c.tx_drops,
            operstate,
            speed_mbps,
        });
    }
    // Preferred interface first.
    out.sort_by(|a, b| {
        let pa = if !primary.is_empty() && a.name == primary {
            0
        } else {
            1
        };
        let pb = if !primary.is_empty() && b.name == primary {
            0
        } else {
            1
        };
        pa.cmp(&pb).then_with(|| a.name.cmp(&b.name))
    });
    out
}

fn collect_disks(
    cur: &BTreeMap<String, DiskStat>,
    names: &[String],
    prev: &BTreeMap<String, DiskStat>,
    dt_s: f64,
) -> Vec<DiskIo> {
    let mut out = Vec::new();
    for name in names {
        let Some(c) = cur.get(name) else { continue };
        let (read_bps, write_bps, read_iops, write_iops, util_pct, await_ms) = match prev.get(name)
        {
            Some(p) if dt_s > 0.0 => {
                let d_reads = c.reads.saturating_sub(p.reads);
                let d_writes = c.writes.saturating_sub(p.writes);
                let d_sectors_r = c.sectors_read.saturating_sub(p.sectors_read);
                let d_sectors_w = c.sectors_written.saturating_sub(p.sectors_written);
                let d_ms_io = c.ms_doing_io.saturating_sub(p.ms_doing_io);
                let d_ms_rw = c.ms_reading.saturating_sub(p.ms_reading)
                    + c.ms_writing.saturating_sub(p.ms_writing);
                let total_ios = d_reads + d_writes;
                let await_ms = if total_ios > 0 {
                    d_ms_rw as f32 / total_ios as f32
                } else {
                    0.0
                };
                (
                    (d_sectors_r * 512) as f64 / dt_s,
                    (d_sectors_w * 512) as f64 / dt_s,
                    d_reads as f64 / dt_s,
                    d_writes as f64 / dt_s,
                    (d_ms_io as f64 / (dt_s * 1000.0) * 100.0).min(100.0),
                    await_ms,
                )
            }
            _ => (0.0, 0.0, 0.0, 0.0, 0.0, 0.0),
        };
        out.push(DiskIo {
            dev: name.clone(),
            read_bps: read_bps as u64,
            write_bps: write_bps as u64,
            read_iops: (read_iops * 10.0).round() as f32 / 10.0,
            write_iops: (write_iops * 10.0).round() as f32 / 10.0,
            util_pct: (util_pct * 10.0).round() as f32 / 10.0,
            await_ms: (await_ms * 100.0).round() / 100.0,
        });
    }
    out
}

fn collect_sockets(sockstat: &str, sockstat6: &str, tcp: &str, tcp6: &str) -> SocketsStats {
    let mut map = BTreeMap::new();
    parse_sockstat(sockstat, &mut map);
    parse_sockstat(sockstat6, &mut map);
    let g = |k: &str| map.get(k).copied().unwrap_or(0);
    let (e4, l4) = parse_tcp_states(tcp);
    let (e6, l6) = parse_tcp_states(tcp6);
    SocketsStats {
        used: g("sockets.used") + g("sockets6.used"),
        tcp_inuse: g("tcp.inuse") + g("tcp6.inuse"),
        tcp_estab: e4 + e6,
        tcp_tw: g("tcp.tw") + g("tcp6.tw"),
        udp_inuse: g("udp.inuse") + g("udp6.inuse"),
        listening_ports: l4 + l6,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn collector_snapshot_has_real_host_data() {
        let c = Collector::new(String::new());
        let s1 = c.collect(1_000_000);
        std::thread::sleep(std::time::Duration::from_millis(120));
        let s2 = c.collect(1_120_000);
        assert!(!s2.hostname.is_empty());
        assert!(s2.mem.total > 0);
        assert!(
            !s2.cpu.cores_pct.is_empty(),
            "cores: {}",
            s2.cpu.cores_pct.len()
        );
        assert!(!s2.nets.is_empty(), "expected at least one physical NIC");
        assert!(
            s2.nets
                .iter()
                .all(|n| !n.name.starts_with("veth") && !n.name.starts_with("docker"))
        );
        assert!(s2.mounts.iter().any(|m| m.mount == "/"));
        assert!(s2.mounts.iter().all(|m| m.fs != "proc" && m.fs != "sysfs"));
        let mut devs = std::collections::HashSet::new();
        assert!(
            s2.mounts.iter().all(|m| devs.insert(m.dev.clone())),
            "one row per block device, no bind-mount duplicates"
        );
        assert!(s2.sockets.tcp_inuse > 0);
        assert_eq!(s2.temps.cores.len(), s2.cpu.cores_pct.len());
        if s2
            .sensors
            .iter()
            .any(|s| s.kind == "temp" && (s.chip == "coretemp" || s.chip == "k10temp"))
        {
            assert!(
                s2.temps.package_c.is_some() || s2.temps.max_c.is_some(),
                "coretemp sensors present but temps empty"
            );
        }
        assert!(s1.seq == 0 && s2.ts_ms == 1_120_000);
    }

    #[test]
    fn processes_scan_finds_current_process() {
        let c = Collector::new(String::new());
        let _ = c.collect(1_000_000);
        let (procs, total) = c.collect_processes(1_100_000);
        assert!(total > 5);
        let me = std::process::id();
        let p = procs
            .iter()
            .find(|p| p.pid == me)
            .expect("current process present");
        assert!(!p.name.is_empty());
        assert!(p.rss_bytes > 0);
        assert!(p.start_time > 0);
        assert!(!p.user.is_empty());
    }
}
