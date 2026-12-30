//! Append-only audit log: SQLite table plus a JSONL file.

use std::fs::OpenOptions;
use std::io::Write;
use std::path::PathBuf;
use std::sync::Arc;

use parking_lot::Mutex;
use sqlx::SqlitePool;
use trihelm_core::{AuditEvent, AuditSink};

pub struct AuditStore {
    pool: SqlitePool,
    jsonl_path: Option<PathBuf>,
    file_lock: Mutex<()>,
}

impl AuditStore {
    pub fn new(pool: SqlitePool, jsonl_path: Option<PathBuf>) -> Arc<Self> {
        if let Some(p) = &jsonl_path
            && let Some(parent) = p.parent()
        {
            let _ = std::fs::create_dir_all(parent);
        }
        Arc::new(Self {
            pool,
            jsonl_path,
            file_lock: Mutex::new(()),
        })
    }

    fn append_jsonl(&self, event: &AuditEvent) {
        let Some(path) = &self.jsonl_path else {
            return;
        };
        let _guard = self.file_lock.lock();
        let mut file = match OpenOptions::new().create(true).append(true).open(path) {
            Ok(file) => file,
            Err(e) => {
                tracing::error!(
                    path = %path.display(),
                    error = %e,
                    "не удалось открыть файл аудита"
                );
                return;
            }
        };
        let line = match serde_json::to_string(event) {
            Ok(line) => line,
            Err(e) => {
                tracing::error!(error = %e, "не удалось сериализовать событие аудита");
                return;
            }
        };
        if let Err(e) = writeln!(file, "{line}") {
            tracing::error!(
                path = %path.display(),
                error = %e,
                "не удалось записать событие аудита в JSONL"
            );
        }
    }

    /// Record an event. Writes are best-effort to JSONL and awaited in SQLite via spawn.
    pub fn record_sync(&self, event: &AuditEvent) {
        self.append_jsonl(event);
        let pool = self.pool.clone();
        let event = event.clone();
        // Audit must not be dropped silently: use a blocking task on the current runtime if any.
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                if let Err(e) = insert_event(&pool, &event).await {
                    tracing::error!(
                        method = %event.method,
                        error = %e,
                        "не удалось сохранить событие аудита в БД"
                    );
                }
            });
        }
    }

    pub async fn insert(&self, event: &AuditEvent) -> anyhow::Result<()> {
        self.append_jsonl(event);
        insert_event(&self.pool, event).await
    }

    pub async fn list(&self, limit: u32, before_id: Option<i64>) -> anyhow::Result<Vec<AuditRow>> {
        let limit = limit.clamp(1, 1000) as i64;
        let rows = match before_id {
            Some(before) => {
                sqlx::query_as::<_, AuditRow>(
                    "SELECT id, ts_ms, actor, device_id, method, params_summary, result, error, duration_ms, remote_addr \
                     FROM audit_events WHERE id < ? ORDER BY id DESC LIMIT ?",
                )
                .bind(before)
                .bind(limit)
                .fetch_all(&self.pool)
                .await?
            }
            None => {
                sqlx::query_as::<_, AuditRow>(
                    "SELECT id, ts_ms, actor, device_id, method, params_summary, result, error, duration_ms, remote_addr \
                     FROM audit_events ORDER BY id DESC LIMIT ?",
                )
                .bind(limit)
                .fetch_all(&self.pool)
                .await?
            }
        };
        Ok(rows)
    }
}

impl AuditSink for AuditStore {
    fn record(&self, event: AuditEvent) {
        self.record_sync(&event);
    }
}

async fn insert_event(pool: &SqlitePool, event: &AuditEvent) -> anyhow::Result<()> {
    sqlx::query(
        "INSERT INTO audit_events (ts_ms, actor, device_id, method, params_summary, result, error, duration_ms, remote_addr) \
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(event.ts_ms as i64)
    .bind(&event.actor)
    .bind(&event.device_id)
    .bind(&event.method)
    .bind(&event.params_summary)
    .bind(&event.result)
    .bind(&event.error)
    .bind(event.duration_ms as i64)
    .bind(&event.remote_addr)
    .execute(pool)
    .await?;
    Ok(())
}

#[derive(Debug, Clone, sqlx::FromRow, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct AuditRow {
    pub id: i64,
    pub ts_ms: i64,
    pub actor: String,
    pub device_id: Option<String>,
    pub method: String,
    pub params_summary: Option<String>,
    pub result: String,
    pub error: Option<String>,
    pub duration_ms: i64,
    pub remote_addr: Option<String>,
}

impl AuditRow {
    pub fn into_event(self) -> AuditEvent {
        AuditEvent {
            ts_ms: self.ts_ms.max(0) as u64,
            actor: self.actor,
            device_id: self.device_id,
            method: self.method,
            params_summary: self.params_summary,
            result: self.result,
            error: self.error,
            duration_ms: self.duration_ms.max(0) as u64,
            remote_addr: self.remote_addr,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::open_db;

    fn ev(method: &str) -> AuditEvent {
        AuditEvent {
            ts_ms: 1000,
            actor: "admin".into(),
            device_id: Some("d1".into()),
            method: method.into(),
            params_summary: None,
            result: "ok".into(),
            error: None,
            duration_ms: 5,
            remote_addr: None,
        }
    }

    #[tokio::test]
    async fn records_to_db_and_jsonl_and_lists_newest_first() {
        let dir = tempfile::tempdir().unwrap();
        let pool = open_db(&dir.path().join("a.db")).await.unwrap();
        let jsonl = dir.path().join("audit.jsonl");
        let store = AuditStore::new(pool, Some(jsonl.clone()));
        store.insert(&ev("first")).await.unwrap();
        store.insert(&ev("second")).await.unwrap();
        let rows = store.list(10, None).await.unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].method, "second");
        let rows = store.list(10, Some(rows[0].id)).await.unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].method, "first");
        let text = std::fs::read_to_string(&jsonl).unwrap();
        assert!(text.contains("\"method\":\"first\""));
    }

    #[tokio::test]
    async fn insert_reports_db_errors_and_still_appends_jsonl() {
        let dir = tempfile::tempdir().unwrap();
        let pool = open_db(&dir.path().join("b.db")).await.unwrap();
        let jsonl = dir.path().join("audit.jsonl");
        let store = AuditStore::new(pool.clone(), Some(jsonl.clone()));
        pool.close().await;
        assert!(store.insert(&ev("after-close")).await.is_err());
        let text = std::fs::read_to_string(&jsonl).unwrap();
        assert!(text.contains("\"method\":\"after-close\""));
    }
}
