//! Pure parsers for Linux `/proc` and `/sys` files, unit-tested on fixtures.

use std::collections::BTreeMap;
use std::path::Path;

use trihelm_protocol::Sensor;

#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct CpuTimes {
    pub user: u64,
    pub nice: u64,
    pub system: u64,
    pub idle: u64,
    pub iowait: u64,
    pub irq: u64,
    pub softirq: u64,
    pub steal: u64,
    pub guest: u64,
    pub guest_nice: u64,
}

impl CpuTimes {
    pub fn total(&self) -> u64 {
        self.user
            + self.nice
            + self.system
            + self.idle
            + self.iowait
            + self.irq
            + self.softirq
            + self.steal
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct CpuPct {
    pub total: f32,
    pub user: f32,
    pub system: f32,
    pub iowait: f32,
    pub steal: f32,
}

/// Parse `/proc/stat`: aggregate `cpu` line plus per-core `cpuN` lines.
pub fn parse_stat(content: &str) -> (Option<CpuTimes>, Vec<CpuTimes>) {
    let mut total = None;
    let mut cores = Vec::new();
    for line in content.lines() {
        let mut parts = line.split_whitespace();
        let Some(name) = parts.next() else { continue };
        if !name.starts_with("cpu") {
            continue;
        }
        let vals: Vec<u64> = parts.filter_map(|v| v.parse().ok()).collect();
        if vals.len() < 8 {
            continue;
        }
        let t = CpuTimes {
            user: vals[0],
            nice: vals[1],
            system: vals[2],
            idle: vals[3],
            iowait: vals[4],
            irq: vals[5],
            softirq: vals[6],
            steal: vals[7],
            guest: vals.get(8).copied().unwrap_or(0),
            guest_nice: vals.get(9).copied().unwrap_or(0),
        };
        if name == "cpu" {
            total = Some(t);
        } else if name[3..].chars().all(|c| c.is_ascii_digit()) {
            cores.push(t);
        }
    }
    (total, cores)
}

/// Compute percentages from two CPU time samples.
pub fn cpu_pct(prev: &CpuTimes, cur: &CpuTimes) -> CpuPct {
    let dt = cur.total().saturating_sub(prev.total());
    if dt == 0 {
        return CpuPct::default();
    }
    let d = |a: u64, b: u64| b.saturating_sub(a) as f32;
    let d_total = dt as f32;
    let idle = d(prev.idle, cur.idle);
    let iowait = d(prev.iowait, cur.iowait);
    let busy = (d_total - idle - iowait).max(0.0);
    let pct = |x: f32| (x / d_total * 100.0).clamp(0.0, 100.0);
    CpuPct {
        total: pct(busy),
        user: pct(d(prev.user, cur.user) + d(prev.nice, cur.nice)),
        system: pct(d(prev.system, cur.system)
            + d(prev.irq, cur.irq)
            + d(prev.softirq, cur.softirq)),
        iowait: pct(iowait),
        steal: pct(d(prev.steal, cur.steal)),
    }
}

/// Parse `/proc/meminfo` into bytes (values are in kB in the file).
pub fn parse_meminfo(content: &str) -> BTreeMap<String, u64> {
    let mut map = BTreeMap::new();
    for line in content.lines() {
        let Some((key, rest)) = line.split_once(':') else {
            continue;
        };
        let Some(num) = rest.split_whitespace().next() else {
            continue;
        };
        if let Ok(kb) = num.parse::<u64>() {
            map.insert(key.to_string(), kb * 1024);
        }
    }
    map
}

pub fn parse_loadavg(content: &str) -> [f32; 3] {
    let vals: Vec<f32> = content
        .split_whitespace()
        .take(3)
        .filter_map(|v| v.parse().ok())
        .collect();
    [
        vals.first().copied().unwrap_or(0.0),
        vals.get(1).copied().unwrap_or(0.0),
        vals.get(2).copied().unwrap_or(0.0),
    ]
}

pub fn parse_uptime(content: &str) -> u64 {
    content
        .split_whitespace()
        .next()
        .and_then(|v| v.parse::<f64>().ok())
        .unwrap_or(0.0) as u64
}

#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct DiskStat {
    pub reads: u64,
    pub sectors_read: u64,
    pub ms_reading: u64,
    pub writes: u64,
    pub sectors_written: u64,
    pub ms_writing: u64,
    pub ms_doing_io: u64,
}

/// Parse `/proc/diskstats` (kernel 5.5+ field layout).
pub fn parse_diskstats(content: &str) -> BTreeMap<String, DiskStat> {
    let mut map = BTreeMap::new();
    for line in content.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 14 {
            continue;
        }
        let name = f[2].to_string();
        let num = |i: usize| f[i].parse::<u64>().unwrap_or(0);
        map.insert(
            name,
            DiskStat {
                reads: num(3),
                sectors_read: num(5),
                ms_reading: num(6),
                writes: num(7),
                sectors_written: num(9),
                ms_writing: num(10),
                ms_doing_io: num(12),
            },
        );
    }
    map
}

#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct NetDevStat {
    pub rx_bytes: u64,
    pub rx_packets: u64,
    pub rx_errs: u64,
    pub rx_drops: u64,
    pub tx_bytes: u64,
    pub tx_packets: u64,
    pub tx_errs: u64,
    pub tx_drops: u64,
}

/// Parse `/proc/net/dev`.
pub fn parse_netdev(content: &str) -> BTreeMap<String, NetDevStat> {
    let mut map = BTreeMap::new();
    for line in content.lines().skip(2) {
        let Some((iface, rest)) = line.split_once(':') else {
            continue;
        };
        let nums: Vec<u64> = rest
            .split_whitespace()
            .filter_map(|v| v.parse().ok())
            .collect();
        if nums.len() < 16 {
            continue;
        }
        map.insert(
            iface.trim().to_string(),
            NetDevStat {
                rx_bytes: nums[0],
                rx_packets: nums[1],
                rx_errs: nums[2],
                rx_drops: nums[3],
                tx_bytes: nums[8],
                tx_packets: nums[9],
                tx_errs: nums[10],
                tx_drops: nums[11],
            },
        );
    }
    map
}

/// Parse `/proc/net/sockstat` or `/proc/net/sockstat6` into `group.key -> value`.
pub fn parse_sockstat(content: &str, out: &mut BTreeMap<String, u32>) {
    for line in content.lines() {
        let Some((group, rest)) = line.split_once(':') else {
            continue;
        };
        let group = group.trim().to_ascii_lowercase();
        let toks: Vec<&str> = rest.split_whitespace().collect();
        let mut i = 0;
        while i + 1 < toks.len() {
            if let Ok(v) = toks[i + 1].parse::<u32>() {
                out.insert(format!("{group}.{}", toks[i]), v);
            }
            i += 2;
        }
    }
}

/// Parse `/proc/net/tcp{,6}` and count ESTABLISHED (01) and LISTEN (0A) sockets.
pub fn parse_tcp_states(content: &str) -> (u32, u32) {
    let mut estab = 0;
    let mut listen = 0;
    for line in content.lines().skip(1) {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 4 {
            continue;
        }
        match f[3] {
            "01" => estab += 1,
            "0A" => listen += 1,
            _ => {}
        }
    }
    (estab, listen)
}

#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct PsiLine {
    pub avg10: f32,
    pub avg60: f32,
    pub avg300: f32,
}

#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct PsiParsed {
    pub some: PsiLine,
    pub full: PsiLine,
}

/// Parse `/proc/pressure/{cpu,memory,io}`.
pub fn parse_pressure(content: &str) -> PsiParsed {
    let mut out = PsiParsed::default();
    for line in content.lines() {
        let mut parts = line.split_whitespace();
        let Some(kind) = parts.next() else { continue };
        let mut line_val = PsiLine::default();
        for p in parts {
            if let Some((k, v)) = p.split_once('=') {
                let val = v.parse::<f32>().unwrap_or(0.0);
                match k {
                    "avg10" => line_val.avg10 = val,
                    "avg60" => line_val.avg60 = val,
                    "avg300" => line_val.avg300 = val,
                    _ => {}
                }
            }
        }
        match kind {
            "some" => out.some = line_val,
            "full" => out.full = line_val,
            _ => {}
        }
    }
    out
}

/// Read all sensors from one hwmon directory (`/sys/class/hwmon/hwmonN`).
pub fn parse_hwmon_dir(dir: &Path) -> Vec<Sensor> {
    let chip = std::fs::read_to_string(dir.join("name"))
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| "hwmon".into());
    let mut sensors = Vec::new();
    let Ok(entries) = std::fs::read_dir(dir) else {
        return sensors;
    };
    for entry in entries.flatten() {
        let fname = entry.file_name().to_string_lossy().to_string();
        if let Some(rest) = fname
            .strip_prefix("temp")
            .and_then(|s| s.strip_suffix("_input"))
        {
            let Ok(raw) = std::fs::read_to_string(entry.path()) else {
                continue;
            };
            let Ok(milli) = raw.trim().parse::<f32>() else {
                continue;
            };
            let value = milli / 1000.0;
            // Bogus zero readings are common on nct6779; ignore them.
            if value == 0.0 || !(-40.0..=200.0).contains(&value) {
                continue;
            }
            let label = std::fs::read_to_string(dir.join(format!("temp{rest}_label")))
                .map(|s| s.trim().to_string())
                .ok()
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| format!("temp{rest}"));
            let crit = ["_crit", "_max"]
                .iter()
                .find_map(|suffix| {
                    std::fs::read_to_string(dir.join(format!("temp{rest}{suffix}"))).ok()
                })
                .and_then(|s| s.trim().parse::<f32>().ok())
                .map(|m| m / 1000.0)
                .filter(|c| (0.0..=200.0).contains(c));
            sensors.push(Sensor {
                id: format!("{chip}:temp{rest}"),
                chip: chip.clone(),
                label,
                kind: "temp".into(),
                value,
                unit: "°C".into(),
                crit,
            });
        } else if let Some(rest) = fname
            .strip_prefix("fan")
            .and_then(|s| s.strip_suffix("_input"))
        {
            let Ok(raw) = std::fs::read_to_string(entry.path()) else {
                continue;
            };
            let Ok(rpm) = raw.trim().parse::<f32>() else {
                continue;
            };
            if rpm <= 0.0 {
                continue;
            }
            sensors.push(Sensor {
                id: format!("{chip}:fan{rest}"),
                chip: chip.clone(),
                label: format!("fan{rest}"),
                kind: "fan".into(),
                value: rpm,
                unit: "RPM".into(),
                crit: None,
            });
        }
    }
    sensors.sort_by(|a, b| a.id.cmp(&b.id));
    sensors
}

/// Map coretemp labels to package/core temperatures.
pub fn map_core_temps(
    sensors: &[Sensor],
    core_count: usize,
) -> (Option<f32>, Option<f32>, Vec<Option<f32>>, Option<f32>) {
    let mut package = None;
    let mut package_crit = None;
    let mut cores = vec![None; core_count];
    let mut max = None;
    for s in sensors {
        if s.kind != "temp" {
            continue;
        }
        if s.chip == "coretemp" || s.chip == "k10temp" || s.chip == "zenpower" {
            if s.label.starts_with("Package") || s.label == "Tctl" || s.label == "Tdie" {
                package = Some(s.value);
                package_crit = s.crit;
            } else if let Some(num) = s
                .label
                .strip_prefix("Core ")
                .and_then(|n| n.trim().parse::<usize>().ok())
                && num < cores.len()
            {
                cores[num] = Some(s.value);
            }
        }
        max = Some(max.map_or(s.value, |m: f32| m.max(s.value)));
    }
    (package, package_crit, cores, max)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_stat_aggregate_and_cores() {
        let sample = "cpu  100 0 50 800 20 0 5 0 0 0\ncpu0 50 0 25 400 10 0 2 0 0 0\ncpu1 50 0 25 400 10 0 3 0 0 0\nintr 123\nctxt 456\n";
        let (total, cores) = parse_stat(sample);
        let total = total.unwrap();
        assert_eq!(total.user, 100);
        assert_eq!(total.idle, 800);
        assert_eq!(total.total(), 975);
        assert_eq!(cores.len(), 2);
        assert_eq!(cores[1].softirq, 3);
    }

    #[test]
    fn cpu_pct_uses_busy_over_total_and_handles_idle() {
        let prev = CpuTimes {
            user: 100,
            system: 50,
            idle: 800,
            iowait: 20,
            ..Default::default()
        };
        let cur = CpuTimes {
            user: 150,
            system: 70,
            idle: 850,
            iowait: 30,
            ..Default::default()
        };
        // dt = 130; busy = dt - Δidle(50) - Δiowait(10) = 70 → 53.85%.
        let p = cpu_pct(&prev, &cur);
        assert!((p.total - (70.0 / 130.0 * 100.0)).abs() < 0.01);
        assert!((p.user - (50.0 / 130.0 * 100.0)).abs() < 0.01);
        assert!((p.system - (20.0 / 130.0 * 100.0)).abs() < 0.01);
        assert!((p.iowait - (10.0 / 130.0 * 100.0)).abs() < 0.01);
        assert_eq!(cpu_pct(&cur, &cur).total, 0.0);
    }

    #[test]
    fn parses_meminfo_to_bytes() {
        let sample = "MemTotal:       32768000 kB\nMemAvailable:   16384000 kB\nCached:          4000000 kB\nSwapTotal:             0 kB\n";
        let m = parse_meminfo(sample);
        assert_eq!(m["MemTotal"], 32768000 * 1024);
        assert_eq!(m["MemAvailable"], 16384000 * 1024);
        assert_eq!(m["SwapTotal"], 0);
    }

    #[test]
    fn parses_loadavg_and_uptime() {
        assert_eq!(
            parse_loadavg("2.29 1.67 1.66 3/1206 12345\n"),
            [2.29, 1.67, 1.66]
        );
        assert_eq!(parse_uptime("12345.67 99999.00\n"), 12345);
    }

    #[test]
    fn parses_diskstats_and_computes_rates() {
        let sample = "   8       0 sda 100 10 2000 50 200 20 4000 100 0 120 150 0 0 0 0 0 0\n   8       1 sda1 50 5 1000 25 100 10 2000 50 0 60 75 0 0 0 0 0 0\n";
        let d = parse_diskstats(sample);
        let sda = d["sda"];
        assert_eq!(sda.reads, 100);
        assert_eq!(sda.sectors_read, 2000);
        assert_eq!(sda.writes, 200);
        assert_eq!(sda.sectors_written, 4000);
        assert_eq!(sda.ms_doing_io, 120);
        assert_eq!(sda.ms_reading, 50);
        assert_eq!(sda.ms_writing, 100);
    }

    #[test]
    fn parses_netdev_skipping_headers() {
        let sample = "Inter-|   Receive                                                |  Transmit\n face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n    lo: 1000 10 0 0 0 0 0 0 1000 10 0 0 0 0 0 0\n  enp1s0: 5000 50 1 2 0 0 0 0 7000 70 3 4 0 0 0 0\n";
        let n = parse_netdev(sample);
        assert_eq!(n.len(), 2);
        assert_eq!(n["enp1s0"].rx_bytes, 5000);
        assert_eq!(n["enp1s0"].rx_errs, 1);
        assert_eq!(n["enp1s0"].rx_drops, 2);
        assert_eq!(n["enp1s0"].tx_bytes, 7000);
        assert_eq!(n["enp1s0"].tx_errs, 3);
        assert_eq!(n["enp1s0"].tx_drops, 4);
    }

    #[test]
    fn parses_sockstat_and_tcp_states() {
        let mut out = BTreeMap::new();
        parse_sockstat(
            "sockets: used 475\nTCP: inuse 58 orphan 4 tw 16 alloc 62 mem 10\nUDP: inuse 3 mem 0\n",
            &mut out,
        );
        parse_sockstat("TCP6: inuse 5\nUDP6: inuse 2\n", &mut out);
        assert_eq!(out["sockets.used"], 475);
        assert_eq!(out["tcp.inuse"], 58);
        assert_eq!(out["tcp.tw"], 16);
        assert_eq!(out["udp.inuse"], 3);
        assert_eq!(out["tcp6.inuse"], 5);
        assert_eq!(out["udp6.inuse"], 2);

        let tcp = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n   0: 00000000:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 12345\n   1: 0100007F:1F90 0100007F:C350 01 00000000:00000000 00:00000000 00000000     0        0 12346\n   2: 0100007F:1F90 0100007F:C351 01 00000000:00000000 00:00000000 00000000     0        0 12347\n";
        assert_eq!(parse_tcp_states(tcp), (2, 1));
    }

    #[test]
    fn parses_pressure_files() {
        let p = parse_pressure(
            "some avg10=22.74 avg60=21.95 avg300=24.28 total=123456\nfull avg10=1.50 avg60=2.50 avg300=3.50 total=999\n",
        );
        assert!((p.some.avg10 - 22.74).abs() < 0.01);
        assert!((p.some.avg300 - 24.28).abs() < 0.01);
        assert!((p.full.avg10 - 1.5).abs() < 0.01);
        let cpu = parse_pressure("some avg10=5.00 avg60=4.00 avg300=3.00 total=10\n");
        assert_eq!(cpu.full.avg10, 0.0);
    }

    #[test]
    fn parses_hwmon_temp_and_fan() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("name"), "coretemp\n").unwrap();
        std::fs::write(dir.path().join("temp1_input"), "52000\n").unwrap();
        std::fs::write(dir.path().join("temp1_label"), "Package id 0\n").unwrap();
        std::fs::write(dir.path().join("temp1_crit"), "88000\n").unwrap();
        std::fs::write(dir.path().join("temp2_input"), "0\n").unwrap();
        std::fs::write(dir.path().join("fan1_input"), "435\n").unwrap();
        let sensors = parse_hwmon_dir(dir.path());
        assert_eq!(sensors.len(), 2, "zero temp is filtered: {sensors:?}");
        let pkg = sensors.iter().find(|s| s.kind == "temp").unwrap();
        assert_eq!(pkg.label, "Package id 0");
        assert_eq!(pkg.value, 52.0);
        assert_eq!(pkg.crit, Some(88.0));
        assert_eq!(pkg.unit, "°C");
        let fan = sensors.iter().find(|s| s.kind == "fan").unwrap();
        assert_eq!(fan.value, 435.0);
        assert_eq!(fan.unit, "RPM");
    }

    #[test]
    fn maps_core_temps_by_label() {
        let mk = |label: &str, value: f32, crit: Option<f32>| Sensor {
            id: label.into(),
            chip: "coretemp".into(),
            label: label.into(),
            kind: "temp".into(),
            value,
            unit: "°C".into(),
            crit,
        };
        let sensors = vec![
            mk("Package id 0", 52.0, Some(88.0)),
            mk("Core 0", 50.0, None),
            mk("Core 2", 55.0, None),
        ];
        let (pkg, crit, cores, max) = map_core_temps(&sensors, 4);
        assert_eq!(pkg, Some(52.0));
        assert_eq!(crit, Some(88.0));
        assert_eq!(cores, vec![Some(50.0), None, Some(55.0), None]);
        assert_eq!(max, Some(55.0));
    }
}
