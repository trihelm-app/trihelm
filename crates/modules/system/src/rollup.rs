//! SQLite rollups (1m / 1h) and history queries.

use std::collections::{BTreeMap, HashSet};

use sqlx::{Row, SqlitePool};
use trihelm_protocol::{
    HistoryRange, HistoryRequest, HistoryResponse, MAX_HISTORY_METRICS, MAX_HISTORY_POINTS,
    MonitorSnapshot, Series,
};

use crate::ring::Ring;

pub const METRIC_NAMES: &[&str] = &[
    "cpu.total",
    "cpu.user",
    "cpu.system",
    "cpu.iowait",
    "cpu.steal",
    "mem.used_pct",
    "mem.used",
    "mem.total",
    "swap.used_pct",
    "load1",
    "net.rx_bps",
    "net.tx_bps",
    "disk.read_bps",
    "disk.write_bps",
    "temp.max",
];

pub fn metric_unit(name: &str) -> &'static str {
    match name {
        "cpu.total" | "cpu.user" | "cpu.system" | "cpu.iowait" | "cpu.steal" | "mem.used_pct"
        | "swap.used_pct" => "%",
        "mem.used" | "mem.total" => "B",
        "load1" => "",
        "net.rx_bps" | "net.tx_bps" | "disk.read_bps" | "disk.write_bps" => "B/s",
        "temp.max" => "°C",
        _ => "",
    }
}

/// Extract scalar metrics from a snapshot.
pub fn metric_values(s: &MonitorSnapshot) -> BTreeMap<String, f64> {
    let mut m = BTreeMap::new();
    m.insert("cpu.total".into(), s.cpu.total_pct as f64);
    m.insert("cpu.user".into(), s.cpu.user_pct as f64);
    m.insert("cpu.system".into(), s.cpu.system_pct as f64);
    m.insert("cpu.iowait".into(), s.cpu.iowait_pct as f64);
    m.insert("cpu.steal".into(), s.cpu.steal_pct as f64);
    let mem_pct = if s.mem.total > 0 {
        s.mem.used as f64 / s.mem.total as f64 * 100.0
    } else {
        0.0
    };
    m.insert("mem.used_pct".into(), mem_pct);
    m.insert("mem.used".into(), s.mem.used as f64);
    m.insert("mem.total".into(), s.mem.total as f64);
    let swap_pct = if s.mem.swap_total > 0 {
        s.mem.swap_used as f64 / s.mem.swap_total as f64 * 100.0
    } else {
        0.0
    };
    m.insert("swap.used_pct".into(), swap_pct);
    m.insert("load1".into(), s.cpu.load[0] as f64);
    let rx: u64 = s.nets.iter().map(|n| n.rx_bps).sum();
    let tx: u64 = s.nets.iter().map(|n| n.tx_bps).sum();
    m.insert("net.rx_bps".into(), rx as f64);
    m.insert("net.tx_bps".into(), tx as f64);
    let dr: u64 = s.disks.iter().map(|d| d.read_bps).sum();
    let dw: u64 = s.disks.iter().map(|d| d.write_bps).sum();
    m.insert("disk.read_bps".into(), dr as f64);
    m.insert("disk.write_bps".into(), dw as f64);
    let temp = s
        .temps
        .max_c
        .or(s.cpu.temp_c)
        .map(|t| t as f64)
        .unwrap_or(0.0);
    m.insert("temp.max".into(), temp);
    m
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq)]
pub struct RollupData {
    pub ts_ms: i64,
    pub avg: BTreeMap<String, f64>,
    pub max: BTreeMap<String, f64>,
}

/// Aggregate a set of snapshots into one rollup row (avg and max per metric).
pub fn build_rollup(ts_ms: i64, samples: &[&MonitorSnapshot]) -> RollupData {
    let mut sums: BTreeMap<String, (f64, usize)> = BTreeMap::new();
    let mut maxs: BTreeMap<String, f64> = BTreeMap::new();
    for s in samples {
        for (k, v) in metric_values(s) {
            let e = sums.entry(k.clone()).or_insert((0.0, 0));
            e.0 += v;
            e.1 += 1;
            let m = maxs.entry(k).or_insert(f64::NEG_INFINITY);
            if v > *m {
                *m = v;
            }
        }
    }
    let avg = sums
        .into_iter()
        .map(|(k, (sum, n))| (k, if n > 0 { sum / n as f64 } else { 0.0 }))
        .collect();
    RollupData {
        ts_ms,
        avg,
        max: maxs,
    }
}

/// Aggregate 1m rollups into one 1h rollup row.
pub fn aggregate_rollups(ts_ms: i64, rows: &[RollupData]) -> RollupData {
    let mut sums: BTreeMap<String, (f64, usize)> = BTreeMap::new();
    let mut maxs: BTreeMap<String, f64> = BTreeMap::new();
    for r in rows {
        for (k, v) in &r.avg {
            let e = sums.entry(k.clone()).or_insert((0.0, 0));
            e.0 += *v;
            e.1 += 1;
        }
        for (k, v) in &r.max {
            let m = maxs.entry(k.clone()).or_insert(f64::NEG_INFINITY);
            if *v > *m {
                *m = *v;
            }
        }
    }
    let avg = sums
        .into_iter()
        .map(|(k, (sum, n))| (k, if n > 0 { sum / n as f64 } else { 0.0 }))
        .collect();
    RollupData {
        ts_ms,
        avg,
        max: maxs,
    }
}

fn table_for(range: HistoryRange) -> Option<&'static str> {
    match range {
        HistoryRange::M15 => None,
        HistoryRange::H1 | HistoryRange::H24 | HistoryRange::D7 => Some("metric_rollup_1m"),
        HistoryRange::D30 | HistoryRange::D90 => Some("metric_rollup_1h"),
    }
}

fn step_for(range: HistoryRange) -> &'static str {
    match range {
        HistoryRange::M15 => "1s",
        HistoryRange::H1 | HistoryRange::H24 | HistoryRange::D7 => "1m",
        HistoryRange::D30 | HistoryRange::D90 => "1h",
    }
}

pub async fn write_rollup(pool: &SqlitePool, table: &str, data: &RollupData) -> anyhow::Result<()> {
    let sql = match table {
        "metric_rollup_1m" => "INSERT OR REPLACE INTO metric_rollup_1m (ts_ms, data) VALUES (?, ?)",
        "metric_rollup_1h" => "INSERT OR REPLACE INTO metric_rollup_1h (ts_ms, data) VALUES (?, ?)",
        other => anyhow::bail!("unknown rollup table: {other}"),
    };
    let json = serde_json::to_string(data)?;
    sqlx::query(sql)
        .bind(data.ts_ms)
        .bind(json)
        .execute(pool)
        .await?;
    Ok(())
}

pub async fn read_rollups(
    pool: &SqlitePool,
    table: &str,
    from_ms: i64,
    to_ms: i64,
) -> anyhow::Result<Vec<RollupData>> {
    let sql = match table {
        "metric_rollup_1m" => {
            "SELECT ts_ms, data FROM metric_rollup_1m WHERE ts_ms >= ? AND ts_ms <= ? ORDER BY ts_ms ASC"
        }
        "metric_rollup_1h" => {
            "SELECT ts_ms, data FROM metric_rollup_1h WHERE ts_ms >= ? AND ts_ms <= ? ORDER BY ts_ms ASC"
        }
        other => anyhow::bail!("unknown rollup table: {other}"),
    };
    let rows = sqlx::query(sql)
        .bind(from_ms)
        .bind(to_ms)
        .fetch_all(pool)
        .await?;
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let ts: i64 = row.try_get("ts_ms")?;
        let data: String = row.try_get("data")?;
        match serde_json::from_str::<RollupData>(&data) {
            Ok(mut r) => {
                r.ts_ms = ts;
                out.push(r);
            }
            Err(_) => continue,
        }
    }
    Ok(out)
}

pub async fn prune(
    pool: &SqlitePool,
    now_ms: i64,
    days_1m: u32,
    days_1h: u32,
) -> anyhow::Result<()> {
    let cutoff_1m = now_ms - days_1m as i64 * 86_400_000;
    let cutoff_1h = now_ms - days_1h as i64 * 86_400_000;
    sqlx::query("DELETE FROM metric_rollup_1m WHERE ts_ms < ?")
        .bind(cutoff_1m)
        .execute(pool)
        .await?;
    sqlx::query("DELETE FROM metric_rollup_1h WHERE ts_ms < ?")
        .bind(cutoff_1h)
        .execute(pool)
        .await?;
    sqlx::query("DELETE FROM alert_events WHERE ts_ms < ?")
        .bind(now_ms - 90 * 86_400_000)
        .execute(pool)
        .await?;
    Ok(())
}

/// Upper bound for the raw requested metric list before deduplication (DoS guard).
const MAX_REQUESTED_METRICS: usize = 256;

/// Bound returned points deterministically by evenly sampling each series and keeping
/// the first and newest points. Total points never exceed `max_total`.
fn cap_total_points(series: &mut [Series], max_total: usize) {
    let total: usize = series.iter().map(|s| s.points.len()).sum();
    if total <= max_total {
        return;
    }
    let per_series = (max_total / series.len().max(1)).max(1);
    for s in series.iter_mut() {
        if s.points.len() <= per_series {
            continue;
        }
        if per_series == 1 {
            if let Some(last) = s.points.last().copied() {
                s.points.clear();
                s.points.push(last);
            }
            continue;
        }
        let n = s.points.len();
        let last_idx = n - 1;
        let mut sampled = Vec::with_capacity(per_series);
        for i in 0..per_series {
            let idx = i * last_idx / (per_series - 1);
            sampled.push(s.points[idx]);
        }
        s.points = sampled;
    }
}

/// Build a history response from the ring buffer (15m) or SQLite rollups.
pub async fn history(
    pool: &SqlitePool,
    ring: &Ring,
    req: &HistoryRequest,
    now_ms: u64,
) -> Result<HistoryResponse, String> {
    let range = HistoryRange::parse(&req.range)
        .ok_or_else(|| format!("неизвестный диапазон: {}", req.range))?;
    let metrics: Vec<String> = if req.metrics.is_empty() {
        METRIC_NAMES.iter().map(|s| s.to_string()).collect()
    } else {
        if req.metrics.len() > MAX_REQUESTED_METRICS {
            return Err(format!(
                "слишком много метрик (максимум {MAX_HISTORY_METRICS})"
            ));
        }
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        for m in &req.metrics {
            if !METRIC_NAMES.contains(&m.as_str()) {
                return Err(format!("неизвестная метрика: {m}"));
            }
            if seen.insert(m.as_str()) {
                if out.len() >= MAX_HISTORY_METRICS {
                    return Err(format!(
                        "слишком много метрик (максимум {MAX_HISTORY_METRICS})"
                    ));
                }
                out.push(m.clone());
            }
        }
        out
    };
    let from_ms = now_ms.saturating_sub(range.duration_ms());
    let step = step_for(range);
    let mut series: Vec<Series> = metrics
        .iter()
        .map(|m| Series {
            name: m.clone(),
            unit: metric_unit(m).into(),
            points: Vec::new(),
        })
        .collect();

    match table_for(range) {
        None => {
            for snap in ring.since(from_ms) {
                let vals = metric_values(snap);
                for (i, m) in metrics.iter().enumerate() {
                    if let Some(v) = vals.get(m) {
                        series[i].points.push([snap.ts_ms as f64, *v]);
                    }
                }
            }
        }
        Some(table) => {
            let rows = read_rollups(pool, table, from_ms as i64, now_ms as i64)
                .await
                .map_err(|e| format!("не удалось прочитать историю: {e}"))?;
            for r in rows {
                for (i, m) in metrics.iter().enumerate() {
                    if let Some(v) = r.avg.get(m) {
                        series[i].points.push([r.ts_ms as f64, *v]);
                    }
                }
            }
        }
    }
    cap_total_points(&mut series, MAX_HISTORY_POINTS);
    Ok(HistoryResponse {
        range: range.as_str().into(),
        step: step.into(),
        series,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage_test::test_pool;

    fn snap(ts_ms: u64, cpu: f32, mem_used: u64) -> MonitorSnapshot {
        MonitorSnapshot {
            ts_ms,
            cpu: trihelm_protocol::CpuStats {
                total_pct: cpu,
                ..Default::default()
            },
            mem: trihelm_protocol::MemStats {
                total: 1000,
                used: mem_used,
                ..Default::default()
            },
            ..Default::default()
        }
    }

    #[test]
    fn rollup_computes_avg_and_max() {
        let a = snap(1000, 10.0, 100);
        let b = snap(2000, 30.0, 300);
        let r = build_rollup(60_000, &[&a, &b]);
        assert_eq!(r.ts_ms, 60_000);
        assert!((r.avg["cpu.total"] - 20.0).abs() < 1e-9);
        assert!((r.max["cpu.total"] - 30.0).abs() < 1e-9);
        assert!((r.avg["mem.used_pct"] - 20.0).abs() < 1e-9);
        assert!((r.max["mem.used_pct"] - 30.0).abs() < 1e-9);
    }

    #[test]
    fn aggregate_1h_from_1m_rows() {
        let r1 = build_rollup(60_000, &[&snap(1000, 10.0, 100)]);
        let r2 = build_rollup(120_000, &[&snap(61000, 50.0, 500)]);
        let h = aggregate_rollups(3_600_000, &[r1, r2]);
        assert!((h.avg["cpu.total"] - 30.0).abs() < 1e-9);
        assert!((h.max["cpu.total"] - 50.0).abs() < 1e-9);
    }

    #[tokio::test]
    async fn writes_reads_and_prunes_rollups() {
        let pool = test_pool().await;
        let r = build_rollup(1_000_000, &[&snap(1_000_000, 12.0, 500)]);
        write_rollup(&pool, "metric_rollup_1m", &r).await.unwrap();
        write_rollup(
            &pool,
            "metric_rollup_1m",
            &build_rollup(500_000, &[&snap(500_000, 1.0, 1)]),
        )
        .await
        .unwrap();
        let rows = read_rollups(&pool, "metric_rollup_1m", 600_000, 2_000_000)
            .await
            .unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].ts_ms, 1_000_000);
        prune(&pool, 10 * 86_400_000, 7, 90).await.unwrap();
        let rows = read_rollups(&pool, "metric_rollup_1m", 0, i64::MAX)
            .await
            .unwrap();
        assert!(rows.is_empty());
    }

    #[tokio::test]
    async fn history_uses_ring_for_15m_and_rollups_for_long_ranges() {
        let pool = test_pool().await;
        let now = 2_000_000_000u64;
        let mut ring = Ring::new(10);
        ring.push(snap(now - 5000, 11.0, 100));
        ring.push(snap(now - 1000, 22.0, 200));
        let req = HistoryRequest {
            range: "15m".into(),
            metrics: vec!["cpu.total".into()],
        };
        let resp = history(&pool, &ring, &req, now).await.unwrap();
        assert_eq!(resp.step, "1s");
        assert_eq!(resp.series.len(), 1);
        assert_eq!(resp.series[0].points.len(), 2);
        assert_eq!(resp.series[0].points[1][1], 22.0);
        assert_eq!(resp.series[0].unit, "%");

        write_rollup(
            &pool,
            "metric_rollup_1m",
            &build_rollup((now - 120_000) as i64, &[&snap(now - 120_000, 33.0, 500)]),
        )
        .await
        .unwrap();
        let req = HistoryRequest {
            range: "1h".into(),
            metrics: vec!["cpu.total".into()],
        };
        let resp = history(&pool, &ring, &req, now).await.unwrap();
        assert_eq!(resp.step, "1m");
        assert_eq!(resp.series[0].points.len(), 1);
        assert_eq!(resp.series[0].points[0][1], 33.0);

        let req = HistoryRequest {
            range: "nope".into(),
            metrics: vec![],
        };
        assert!(history(&pool, &ring, &req, now).await.is_err());
    }

    #[tokio::test]
    async fn history_dedupes_rejects_unknown_and_oversized_metric_lists() {
        let pool = test_pool().await;
        let now = 2_000_000_000u64;
        let mut ring = Ring::new(10);
        ring.push(snap(now - 1000, 22.0, 200));

        let req = HistoryRequest {
            range: "15m".into(),
            metrics: vec![
                "cpu.total".into(),
                "mem.used_pct".into(),
                "cpu.total".into(),
            ],
        };
        let resp = history(&pool, &ring, &req, now).await.unwrap();
        let names: Vec<&str> = resp.series.iter().map(|s| s.name.as_str()).collect();
        assert_eq!(names, vec!["cpu.total", "mem.used_pct"]);
        assert_eq!(resp.series[0].points.len(), 1);

        let unknown = HistoryRequest {
            range: "15m".into(),
            metrics: vec!["cpu.total".into(), "bogus.metric".into()],
        };
        let err = history(&pool, &ring, &unknown, now).await.unwrap_err();
        assert!(err.contains("неизвестная метрика"), "err: {err}");

        let oversized = HistoryRequest {
            range: "15m".into(),
            metrics: vec!["cpu.total".into(); 1000],
        };
        let err = history(&pool, &ring, &oversized, now).await.unwrap_err();
        assert!(err.contains("слишком много метрик"), "err: {err}");

        let empty = HistoryRequest {
            range: "15m".into(),
            metrics: vec![],
        };
        let resp = history(&pool, &ring, &empty, now).await.unwrap();
        assert_eq!(resp.series.len(), METRIC_NAMES.len());
    }

    #[tokio::test]
    async fn history_caps_total_points_deterministically() {
        let pool = test_pool().await;
        let now = 2_000_000_000u64;
        let mut ring = Ring::new(900);
        for i in 0..900u64 {
            ring.push(snap(now - 1000 * (900 - i), (i % 100) as f32, i));
        }
        let req = HistoryRequest {
            range: "15m".into(),
            metrics: vec![],
        };
        let resp = history(&pool, &ring, &req, now).await.unwrap();
        let total: usize = resp.series.iter().map(|s| s.points.len()).sum();
        assert!(total > 0 && total <= MAX_HISTORY_POINTS, "total={total}");
        assert_eq!(resp.series.len(), METRIC_NAMES.len());
        // Deterministic across identical calls.
        let resp2 = history(&pool, &ring, &req, now).await.unwrap();
        assert_eq!(resp, resp2);

        // Long range over rollup rows with many metrics also obeys the cap and keeps
        // the first and newest point of each series.
        let first_ts = now - 700 * 60_000;
        let mut tx = pool.begin().await.unwrap();
        let mut values = BTreeMap::new();
        for m in METRIC_NAMES {
            values.insert((*m).to_string(), 1.0);
        }
        for i in 0..700u64 {
            let data = RollupData {
                ts_ms: (first_ts + i * 60_000) as i64,
                avg: values.clone(),
                max: values.clone(),
            };
            sqlx::query("INSERT INTO metric_rollup_1m (ts_ms, data) VALUES (?, ?)")
                .bind(data.ts_ms)
                .bind(serde_json::to_string(&data).unwrap())
                .execute(&mut *tx)
                .await
                .unwrap();
        }
        tx.commit().await.unwrap();
        let req = HistoryRequest {
            range: "24h".into(),
            metrics: METRIC_NAMES.iter().map(|s| s.to_string()).collect(),
        };
        let resp = history(&pool, &ring, &req, now).await.unwrap();
        let total: usize = resp.series.iter().map(|s| s.points.len()).sum();
        assert!(total <= MAX_HISTORY_POINTS, "total={total}");
        assert_eq!(resp.series.len(), METRIC_NAMES.len());
        assert_eq!(resp.series[0].points[0][0], first_ts as f64);
        assert_eq!(
            resp.series[0].points.last().unwrap()[0],
            (first_ts + 699 * 60_000) as f64
        );
        let resp2 = history(&pool, &ring, &req, now).await.unwrap();
        assert_eq!(resp, resp2);
    }
}
