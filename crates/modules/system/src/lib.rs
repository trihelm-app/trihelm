//! System monitoring module: 1 Hz snapshots, process table, history rollups and alerts.

pub mod alerts;
pub mod collect;
pub mod parse;
pub mod processes;
pub mod ring;
pub mod rollup;

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use alert_engine::AlertEngine;
use async_trait::async_trait;
use collect::Collector;
use parking_lot::Mutex;
use ring::Ring;
use rollup::{aggregate_rollups, build_rollup, history, prune, read_rollups, write_rollup};
use serde_json::Value;
use sqlx::SqlitePool;
use trihelm_core::{
    CallContext, ConfirmKind, Handler, MethodSpec, Module, ModuleCtx, ModuleRegistry,
};
use trihelm_protocol::{
    AlertEvent, AlertsResponse, HistoryRequest, ModuleManifest, MonitorSnapshot, PermissionSpec,
    ProcessInfo, ProcessSignalRequest, ProcessSignalResponse, ProcessesRequest, ProcessesResponse,
    RpcError, UiContribution, now_ms,
};

// Re-export under a short alias so the type name does not clash with the module `alerts`.
use alerts as alert_engine;

#[derive(Debug, Clone)]
pub struct SystemConfig {
    pub interval_ms: u64,
    pub ring_len: usize,
    pub history_1m_days: u32,
    pub history_1h_days: u32,
    pub proc_limit: u32,
    pub primary_iface: String,
}

impl Default for SystemConfig {
    fn default() -> Self {
        Self {
            interval_ms: 1000,
            ring_len: 900,
            history_1m_days: 7,
            history_1h_days: 90,
            proc_limit: 200,
            primary_iface: String::new(),
        }
    }
}

pub struct SystemModule {
    config: SystemConfig,
    collector: Arc<Collector>,
    ring: Arc<Mutex<Ring>>,
    procs: Arc<Mutex<(u64, u32, Vec<ProcessInfo>)>>,
    alerts: Arc<Mutex<AlertEngine>>,
    latest: Arc<Mutex<Option<MonitorSnapshot>>>,
    pool: SqlitePool,
    seq: Arc<AtomicU64>,
    ncpu: usize,
}

impl SystemModule {
    pub fn new(config: SystemConfig, pool: SqlitePool) -> Self {
        let collector = Arc::new(Collector::new(config.primary_iface.clone()));
        let ncpu = collector.ncpu();
        let ring = Arc::new(Mutex::new(Ring::new(config.ring_len)));
        let alerts = Arc::new(Mutex::new(AlertEngine::new(ncpu)));
        Self {
            procs: Arc::new(Mutex::new((0, 0, Vec::new()))),
            latest: Arc::new(Mutex::new(None)),
            ring,
            alerts,
            collector,
            config,
            pool,
            seq: Arc::new(AtomicU64::new(0)),
            ncpu,
        }
    }

    pub fn config(&self) -> &SystemConfig {
        &self.config
    }

    pub fn ncpu(&self) -> usize {
        self.ncpu
    }

    /// Collect one snapshot + process list, push to the ring and evaluate alerts.
    /// Returns the snapshot and alert transitions.
    pub fn sample_once(&self, now_ms: u64) -> (MonitorSnapshot, Vec<AlertEvent>) {
        let mut snap = self.collector.collect(now_ms);
        let seq = self.seq.fetch_add(1, Ordering::SeqCst) + 1;
        snap.seq = seq;
        let (procs, total) = self.collector.collect_processes(now_ms);
        *self.procs.lock() = (now_ms, total, procs);
        let transitions = self.alerts.lock().evaluate(&snap, now_ms);
        self.ring.lock().push(snap.clone());
        *self.latest.lock() = Some(snap.clone());
        (snap, transitions)
    }

    pub fn latest(&self) -> Option<MonitorSnapshot> {
        self.latest.lock().clone()
    }

    pub fn active_alerts(&self) -> Vec<AlertEvent> {
        self.alerts.lock().active()
    }

    pub fn recent_alerts(&self) -> Vec<AlertEvent> {
        self.alerts.lock().recent()
    }

    pub fn processes(&self, req: &ProcessesRequest) -> ProcessesResponse {
        let (ts_ms, total, procs) = self.procs.lock().clone();
        let filtered = processes::sort_filter(procs, req);
        ProcessesResponse {
            ts_ms,
            total,
            procs: filtered,
        }
    }

    /// Maintain 1m and 1h rollups for the interval that just ended at `now_ms`.
    pub async fn maintain_rollups(&self, now_ms: u64) -> anyhow::Result<()> {
        let minute = now_ms / 60_000;
        let prev_minute = minute - 1;
        let minute_start = prev_minute * 60_000;
        let minute_end = minute * 60_000;
        let samples: Vec<MonitorSnapshot> = {
            let ring = self.ring.lock();
            ring.iter()
                .filter(|s| s.ts_ms >= minute_start && s.ts_ms < minute_end)
                .cloned()
                .collect()
        };
        if samples.is_empty() {
            return Ok(());
        }
        let refs: Vec<&MonitorSnapshot> = samples.iter().collect();
        let data = build_rollup(minute_start as i64, &refs);
        // Avoid rewriting the same minute repeatedly when maintain runs every tick.
        let existing = read_rollups(
            &self.pool,
            "metric_rollup_1m",
            minute_start as i64,
            minute_start as i64,
        )
        .await?;
        if existing.is_empty() {
            write_rollup(&self.pool, "metric_rollup_1m", &data).await?;
        }
        // Hour rollup: aggregate the previous hour of 1m rows once per hour.
        if minute.is_multiple_of(60) {
            let hour_start = (prev_minute / 60) * 3_600_000;
            let hour_end = hour_start + 3_600_000;
            let rows = read_rollups(
                &self.pool,
                "metric_rollup_1m",
                hour_start as i64,
                (hour_end - 1) as i64,
            )
            .await?;
            if !rows.is_empty() {
                let h = aggregate_rollups(hour_start as i64, &rows);
                write_rollup(&self.pool, "metric_rollup_1h", &h).await?;
            }
            let _ = prune(
                &self.pool,
                now_ms as i64,
                self.config.history_1m_days,
                self.config.history_1h_days,
            )
            .await;
        }
        Ok(())
    }

    /// Persist alert transitions into `alert_events` (best effort).
    pub async fn persist_alerts(&self, events: &[AlertEvent]) {
        for ev in events {
            let _ = sqlx::query(
                "INSERT INTO alert_events (ts_ms, rule, severity, active, value, threshold, title, message) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            )
            .bind(now_ms() as i64)
            .bind(&ev.rule)
            .bind(&ev.severity)
            .bind(if ev.active { 1i64 } else { 0i64 })
            .bind(ev.value as f64)
            .bind(ev.threshold as f64)
            .bind(&ev.title)
            .bind(&ev.message)
            .execute(&self.pool)
            .await;
        }
    }

    pub async fn history(
        &self,
        req: &HistoryRequest,
        now_ms: u64,
    ) -> Result<trihelm_protocol::HistoryResponse, RpcError> {
        let ring = self.ring.lock().clone();
        history(&self.pool, &ring, req, now_ms)
            .await
            .map_err(RpcError::invalid_params)
    }
}

#[async_trait]
impl Module for SystemModule {
    fn manifest(&self) -> ModuleManifest {
        ModuleManifest {
            id: "system".into(),
            version: trihelm_protocol::VERSION.into(),
            protocol_min: trihelm_protocol::PROTOCOL_VERSION,
            permissions: vec![
                PermissionSpec {
                    id: "monitor.read".into(),
                    description: "Просмотр метрик и процессов".into(),
                },
                PermissionSpec {
                    id: "monitor.control".into(),
                    description: "Управление процессами (сигналы)".into(),
                },
            ],
            ui: Some(UiContribution {
                screen: "monitor".into(),
                title: "Монитор".into(),
                icon: "activity".into(),
                order: 20,
            }),
        }
    }

    fn register(&self, reg: &mut ModuleRegistry) -> anyhow::Result<()> {
        // Handlers need shared ownership; SystemModule is cheap to wrap via a helper struct.
        let handles = SystemHandles {
            collector: self.collector.clone(),
            ring: self.ring.clone(),
            procs: self.procs.clone(),
            alerts: self.alerts.clone(),
            latest: self.latest.clone(),
            pool: self.pool.clone(),
            config: self.config.clone(),
            seq: self.seq.clone(),
        };
        let h = Arc::new(handles);
        let h1 = h.clone();
        reg.register(MethodSpec {
            name: "monitor.snapshot.get",
            permission: "monitor.read",
            mutating: false,
            confirm: ConfirmKind::None,
            audit: false,
            handler: Handler::new(move |ctx, params| {
                let h = h1.clone();
                async move { h.rpc_snapshot(ctx, params) }
            }),
        });
        let h2 = h.clone();
        reg.register(MethodSpec {
            name: "monitor.processes.list",
            permission: "monitor.read",
            mutating: false,
            confirm: ConfirmKind::None,
            audit: false,
            handler: Handler::new(move |ctx, params| {
                let h = h2.clone();
                async move { h.rpc_processes(ctx, params) }
            }),
        });
        let h3 = h.clone();
        reg.register(MethodSpec {
            name: "monitor.process.signal",
            permission: "monitor.control",
            mutating: true,
            confirm: ConfirmKind::StepUp,
            audit: true,
            handler: Handler::new(move |ctx, params| {
                let h = h3.clone();
                async move { h.rpc_signal(ctx, params) }
            }),
        });
        let h4 = h.clone();
        reg.register(MethodSpec {
            name: "monitor.history.get",
            permission: "monitor.read",
            mutating: false,
            confirm: ConfirmKind::None,
            audit: false,
            handler: Handler::new(move |ctx, params| {
                let h = h4.clone();
                async move { h.rpc_history(ctx, params).await }
            }),
        });
        let h5 = h;
        reg.register(MethodSpec {
            name: "monitor.alerts.list",
            permission: "monitor.read",
            mutating: false,
            confirm: ConfirmKind::None,
            audit: false,
            handler: Handler::new(move |ctx, params| {
                let h = h5.clone();
                async move { h.rpc_alerts(ctx, params) }
            }),
        });
        Ok(())
    }

    async fn start(&self, ctx: ModuleCtx) -> anyhow::Result<()> {
        let h = Arc::new(SystemHandles {
            collector: self.collector.clone(),
            ring: self.ring.clone(),
            procs: self.procs.clone(),
            alerts: self.alerts.clone(),
            latest: self.latest.clone(),
            pool: self.pool.clone(),
            config: self.config.clone(),
            seq: self.seq.clone(),
        });
        let events = ctx.events.clone();
        let mut shutdown = ctx.shutdown.clone();
        let interval_ms = self.config.interval_ms.max(100);
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_millis(interval_ms));
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tokio::select! {
                    _ = tick.tick() => {
                        let now = now_ms();
                        let (snap, transitions) = h.sample_once(now);
                        for ev in &transitions {
                            events.publish("monitor", "monitor.alert", serde_json::to_value(ev).unwrap_or(Value::Null));
                        }
                        if !transitions.is_empty() {
                            h.persist_alerts(&transitions).await;
                        }
                        events.publish("monitor", "monitor.tick", serde_json::to_value(&snap).unwrap_or(Value::Null));
                        if let Err(e) = h.maintain_rollups(now).await {
                            tracing::warn!("rollup maintenance failed: {e}");
                        }
                    }
                    _ = shutdown.changed() => {
                        if *shutdown.borrow() { break; }
                    }
                }
            }
        });
        Ok(())
    }

    async fn stop(&self) -> anyhow::Result<()> {
        Ok(())
    }
}

/// Shared handle bundle used by RPC handlers and the sampling loop.
struct SystemHandles {
    collector: Arc<Collector>,
    ring: Arc<Mutex<Ring>>,
    procs: Arc<Mutex<(u64, u32, Vec<ProcessInfo>)>>,
    alerts: Arc<Mutex<AlertEngine>>,
    latest: Arc<Mutex<Option<MonitorSnapshot>>>,
    pool: SqlitePool,
    config: SystemConfig,
    seq: Arc<AtomicU64>,
}

impl SystemHandles {
    fn sample_once(&self, now_ms: u64) -> (MonitorSnapshot, Vec<AlertEvent>) {
        let mut snap = self.collector.collect(now_ms);
        let seq = self.seq.fetch_add(1, Ordering::SeqCst) + 1;
        snap.seq = seq;
        let (procs, total) = self.collector.collect_processes(now_ms);
        *self.procs.lock() = (now_ms, total, procs);
        let transitions = self.alerts.lock().evaluate(&snap, now_ms);
        self.ring.lock().push(snap.clone());
        *self.latest.lock() = Some(snap.clone());
        (snap, transitions)
    }

    fn latest(&self) -> Option<MonitorSnapshot> {
        self.latest.lock().clone()
    }

    fn processes(&self, req: &ProcessesRequest) -> ProcessesResponse {
        let (ts_ms, total, procs) = self.procs.lock().clone();
        let filtered = processes::sort_filter(procs, req);
        ProcessesResponse {
            ts_ms,
            total,
            procs: filtered,
        }
    }

    fn active_alerts(&self) -> Vec<AlertEvent> {
        self.alerts.lock().active()
    }

    fn recent_alerts(&self) -> Vec<AlertEvent> {
        self.alerts.lock().recent()
    }

    async fn persist_alerts(&self, events: &[AlertEvent]) {
        for ev in events {
            let _ = sqlx::query(
                "INSERT INTO alert_events (ts_ms, rule, severity, active, value, threshold, title, message) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            )
            .bind(now_ms() as i64)
            .bind(&ev.rule)
            .bind(&ev.severity)
            .bind(if ev.active { 1i64 } else { 0i64 })
            .bind(ev.value as f64)
            .bind(ev.threshold as f64)
            .bind(&ev.title)
            .bind(&ev.message)
            .execute(&self.pool)
            .await;
        }
    }

    async fn maintain_rollups(&self, now_ms: u64) -> anyhow::Result<()> {
        let minute = now_ms / 60_000;
        let prev_minute = minute - 1;
        let minute_start = prev_minute * 60_000;
        let minute_end = minute * 60_000;
        let samples: Vec<MonitorSnapshot> = {
            let ring = self.ring.lock();
            ring.iter()
                .filter(|s| s.ts_ms >= minute_start && s.ts_ms < minute_end)
                .cloned()
                .collect()
        };
        if samples.is_empty() {
            return Ok(());
        }
        let refs: Vec<&MonitorSnapshot> = samples.iter().collect();
        let data = build_rollup(minute_start as i64, &refs);
        let existing = read_rollups(
            &self.pool,
            "metric_rollup_1m",
            minute_start as i64,
            minute_start as i64,
        )
        .await?;
        if existing.is_empty() {
            write_rollup(&self.pool, "metric_rollup_1m", &data).await?;
        }
        if minute.is_multiple_of(60) {
            let hour_start = (prev_minute / 60) * 3_600_000;
            let hour_end = hour_start + 3_600_000;
            let rows = read_rollups(
                &self.pool,
                "metric_rollup_1m",
                hour_start as i64,
                (hour_end - 1) as i64,
            )
            .await?;
            if !rows.is_empty() {
                let h = aggregate_rollups(hour_start as i64, &rows);
                write_rollup(&self.pool, "metric_rollup_1h", &h).await?;
            }
            let _ = prune(
                &self.pool,
                now_ms as i64,
                self.config.history_1m_days,
                self.config.history_1h_days,
            )
            .await;
        }
        Ok(())
    }

    fn rpc_snapshot(&self, _ctx: CallContext, _params: Value) -> Result<Value, RpcError> {
        serde_json::to_value(self.latest().unwrap_or_default())
            .map_err(|e| RpcError::internal(e.to_string()))
    }

    fn rpc_processes(&self, _ctx: CallContext, params: Value) -> Result<Value, RpcError> {
        let mut req: ProcessesRequest =
            serde_json::from_value(params).map_err(|e| RpcError::invalid_params(e.to_string()))?;
        if req.limit == 0 {
            req.limit = self.config.proc_limit;
        }
        serde_json::to_value(self.processes(&req)).map_err(|e| RpcError::internal(e.to_string()))
    }

    fn rpc_signal(&self, _ctx: CallContext, params: Value) -> Result<Value, RpcError> {
        let req: ProcessSignalRequest =
            serde_json::from_value(params).map_err(|e| RpcError::invalid_params(e.to_string()))?;
        let sig = processes::send_signal(req.pid, req.start_time, &req.signal)?;
        serde_json::to_value(ProcessSignalResponse {
            pid: req.pid,
            signal: sig,
        })
        .map_err(|e| RpcError::internal(e.to_string()))
    }

    fn rpc_alerts(&self, _ctx: CallContext, _params: Value) -> Result<Value, RpcError> {
        let resp = AlertsResponse {
            active: self.active_alerts(),
            recent: self.recent_alerts(),
        };
        serde_json::to_value(resp).map_err(|e| RpcError::internal(e.to_string()))
    }

    async fn rpc_history(&self, _ctx: CallContext, params: Value) -> Result<Value, RpcError> {
        let req: HistoryRequest =
            serde_json::from_value(params).map_err(|e| RpcError::invalid_params(e.to_string()))?;
        let ring = self.ring.lock().clone();
        let resp = history(&self.pool, &ring, &req, now_ms())
            .await
            .map_err(RpcError::invalid_params)?;
        serde_json::to_value(resp).map_err(|e| RpcError::internal(e.to_string()))
    }
}

#[cfg(test)]
pub(crate) mod storage_test {
    use sqlx::SqlitePool;
    use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions};

    pub async fn test_pool() -> SqlitePool {
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(
                SqliteConnectOptions::new()
                    .filename(":memory:")
                    .journal_mode(SqliteJournalMode::Wal),
            )
            .await
            .unwrap();
        for sql in [
            "CREATE TABLE IF NOT EXISTS metric_rollup_1m (ts_ms INTEGER PRIMARY KEY, data TEXT NOT NULL)",
            "CREATE TABLE IF NOT EXISTS metric_rollup_1h (ts_ms INTEGER PRIMARY KEY, data TEXT NOT NULL)",
            "CREATE TABLE IF NOT EXISTS alert_events (id INTEGER PRIMARY KEY AUTOINCREMENT, ts_ms INTEGER NOT NULL, rule TEXT NOT NULL, severity TEXT NOT NULL, active INTEGER NOT NULL, value REAL NOT NULL, threshold REAL NOT NULL, title TEXT NOT NULL, message TEXT NOT NULL)",
        ] {
            sqlx::query(sql).execute(&pool).await.unwrap();
        }
        pool
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn module_samples_real_host_and_registers_methods() {
        let pool = storage_test::test_pool().await;
        let m = SystemModule::new(SystemConfig::default(), pool.clone());
        let mut reg = ModuleRegistry::new();
        m.register(&mut reg).unwrap();
        for name in [
            "monitor.snapshot.get",
            "monitor.processes.list",
            "monitor.process.signal",
            "monitor.history.get",
            "monitor.alerts.list",
        ] {
            assert!(reg.contains(name), "missing {name}");
        }
        let base = now_ms();
        let (s1, _) = m.sample_once(base - 1000);
        let (s2, _) = m.sample_once(base);
        assert!(s1.seq >= 1 && s2.seq == s1.seq + 1);
        assert!(s2.mem.total > 0);
        assert!(m.latest().is_some());

        let ctx = trihelm_core::owner_ctx(false);
        let snap = reg
            .call("monitor.snapshot.get", ctx.clone(), serde_json::json!(null))
            .await
            .unwrap();
        assert!(!snap["cpu"]["cores_pct"].as_array().unwrap().is_empty());
        let procs = reg
            .call(
                "monitor.processes.list",
                ctx.clone(),
                serde_json::json!({"limit": 5, "sort": "mem"}),
            )
            .await
            .unwrap();
        assert_eq!(procs["procs"].as_array().unwrap().len(), 5);
        assert!(procs["total"].as_u64().unwrap() > 5);
        // Signal is StepUp-protected.
        let err = reg
            .call(
                "monitor.process.signal",
                ctx.clone(),
                serde_json::json!({"pid": 1, "start_time": 1, "signal": "SIGTERM"}),
            )
            .await
            .unwrap_err();
        assert_eq!(err.code, trihelm_protocol::ERR_STEP_UP_REQUIRED);
        // History from ring.
        let hist = reg
            .call(
                "monitor.history.get",
                ctx,
                serde_json::json!({"range": "15m", "metrics": ["cpu.total"]}),
            )
            .await
            .unwrap();
        assert_eq!(hist["step"], "1s");
        assert!(!hist["series"][0]["points"].as_array().unwrap().is_empty());
    }

    #[tokio::test]
    async fn rollup_writes_minute_row_from_ring() {
        let pool = storage_test::test_pool().await;
        let m = SystemModule::new(
            SystemConfig {
                ring_len: 10,
                ..Default::default()
            },
            pool.clone(),
        );
        m.sample_once(60_500);
        m.sample_once(61_000);
        m.maintain_rollups(120_000).await.unwrap();
        let rows = read_rollups(&pool, "metric_rollup_1m", 60_000, 60_000)
            .await
            .unwrap();
        assert_eq!(rows.len(), 1);
        assert!(rows[0].avg.contains_key("cpu.total"));
        // Second call does not duplicate or error.
        m.maintain_rollups(120_000).await.unwrap();
        let rows = read_rollups(&pool, "metric_rollup_1m", 60_000, 60_000)
            .await
            .unwrap();
        assert_eq!(rows.len(), 1);
    }
}
