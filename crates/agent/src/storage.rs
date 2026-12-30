//! SQLite storage and schema migrations for the agent.

use std::path::Path;
use std::time::Duration;

use sqlx::SqlitePool;
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteSynchronous};

/// Open (creating if missing) the Trihelm database and apply schema migrations.
pub async fn open_db(path: &Path) -> anyhow::Result<SqlitePool> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let opts = SqliteConnectOptions::new()
        .filename(path)
        .create_if_missing(true)
        .journal_mode(SqliteJournalMode::Wal)
        .synchronous(SqliteSynchronous::Normal)
        .foreign_keys(true)
        .busy_timeout(Duration::from_secs(5));
    let pool = SqlitePoolOptions::new()
        .max_connections(5)
        .connect_with(opts)
        .await?;
    migrate(&pool).await?;
    Ok(pool)
}

pub async fn migrate(pool: &SqlitePool) -> anyhow::Result<()> {
    let statements = [
        r#"CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL UNIQUE,
            role TEXT NOT NULL DEFAULT 'viewer',
            password_hash TEXT NOT NULL DEFAULT '',
            totp_secret_enc BLOB NOT NULL,
            totp_last_step INTEGER NOT NULL DEFAULT 0,
            created_at INTEGER NOT NULL,
            auth_source TEXT NOT NULL DEFAULT 'local',
            oidc_sub TEXT
        )"#,
        r#"CREATE TABLE IF NOT EXISTS recovery_codes (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            code_hmac TEXT NOT NULL,
            used_at INTEGER
        )"#,
        r#"CREATE TABLE IF NOT EXISTS devices (
            id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            refresh_hmac TEXT NOT NULL,
            prev_refresh_hmac TEXT,
            created_at INTEGER NOT NULL,
            last_seen_at INTEGER NOT NULL,
            refresh_expires_at INTEGER NOT NULL,
            auth_time INTEGER NOT NULL,
            elevated_until INTEGER NOT NULL DEFAULT 0,
            revoked_at INTEGER
        )"#,
        r#"CREATE TABLE IF NOT EXISTS refresh_history (
            token_hmac TEXT PRIMARY KEY,
            device_id TEXT NOT NULL,
            used_at INTEGER NOT NULL
        )"#,
        r#"CREATE TABLE IF NOT EXISTS sessions (
            token_hmac TEXT PRIMARY KEY,
            device_id TEXT NOT NULL REFERENCES devices(id),
            created_at INTEGER NOT NULL,
            expires_at INTEGER NOT NULL,
            revoked_at INTEGER
        )"#,
        r#"CREATE TABLE IF NOT EXISTS pairing_codes (
            code_hmac TEXT PRIMARY KEY,
            created_at INTEGER NOT NULL,
            expires_at INTEGER NOT NULL,
            attempts INTEGER NOT NULL DEFAULT 0,
            used_at INTEGER
        )"#,
        r#"CREATE TABLE IF NOT EXISTS mfa_tickets (
            ticket_hmac TEXT PRIMARY KEY,
            created_at INTEGER NOT NULL,
            expires_at INTEGER NOT NULL,
            attempts INTEGER NOT NULL DEFAULT 0,
            used_at INTEGER
        )"#,
        r#"CREATE TABLE IF NOT EXISTS ws_tickets (
            ticket_hmac TEXT PRIMARY KEY,
            purpose TEXT NOT NULL,
            session_id TEXT,
            device_id TEXT NOT NULL,
            expires_at INTEGER NOT NULL,
            used_at INTEGER
        )"#,
        r#"CREATE TABLE IF NOT EXISTS account_lockout (
            username TEXT PRIMARY KEY,
            failures INTEGER NOT NULL DEFAULT 0,
            locked_until INTEGER NOT NULL DEFAULT 0,
            last_failure_at INTEGER NOT NULL DEFAULT 0
        )"#,
        r#"CREATE TABLE IF NOT EXISTS audit_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ts_ms INTEGER NOT NULL,
            actor TEXT NOT NULL,
            device_id TEXT,
            method TEXT NOT NULL,
            params_summary TEXT,
            result TEXT NOT NULL,
            error TEXT,
            duration_ms INTEGER NOT NULL,
            remote_addr TEXT
        )"#,
        r#"CREATE INDEX IF NOT EXISTS audit_events_ts ON audit_events(ts_ms DESC)"#,
        r#"CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON audit_events
           BEGIN SELECT RAISE(ABORT, 'audit_events is append-only'); END"#,
        r#"CREATE TRIGGER IF NOT EXISTS audit_no_delete BEFORE DELETE ON audit_events
           BEGIN SELECT RAISE(ABORT, 'audit_events is append-only'); END"#,
        r#"CREATE TABLE IF NOT EXISTS settings (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL
        )"#,
        r#"CREATE TABLE IF NOT EXISTS metric_rollup_1m (
            ts_ms INTEGER PRIMARY KEY,
            data TEXT NOT NULL
        )"#,
        r#"CREATE TABLE IF NOT EXISTS metric_rollup_1h (
            ts_ms INTEGER PRIMARY KEY,
            data TEXT NOT NULL
        )"#,
        r#"CREATE TABLE IF NOT EXISTS alert_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ts_ms INTEGER NOT NULL,
            rule TEXT NOT NULL,
            severity TEXT NOT NULL,
            active INTEGER NOT NULL,
            value REAL NOT NULL,
            threshold REAL NOT NULL,
            title TEXT NOT NULL,
            message TEXT NOT NULL
        )"#,
        r#"CREATE TABLE IF NOT EXISTS api_tokens (
            id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            token_hmac TEXT NOT NULL UNIQUE,
            prefix TEXT NOT NULL,
            scopes TEXT NOT NULL,
            elevated INTEGER NOT NULL DEFAULT 0,
            created_at INTEGER NOT NULL,
            expires_at INTEGER,
            last_used_at INTEGER,
            revoked_at INTEGER
        )"#,
        r#"CREATE TABLE IF NOT EXISTS fleet_join_tokens (
            token_hmac TEXT PRIMARY KEY,
            created_at INTEGER NOT NULL,
            expires_at INTEGER NOT NULL,
            used_at INTEGER
        )"#,
        r#"CREATE TABLE IF NOT EXISTS teams (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL UNIQUE COLLATE NOCASE,
            created_at INTEGER NOT NULL
        )"#,
        r#"CREATE TABLE IF NOT EXISTS team_members (
            team_id INTEGER NOT NULL,
            user_id INTEGER NOT NULL,
            PRIMARY KEY (team_id, user_id)
        )"#,
        r#"CREATE TABLE IF NOT EXISTS team_nodes (
            team_id INTEGER NOT NULL,
            node_id TEXT NOT NULL,
            PRIMARY KEY (team_id, node_id)
        )"#,
        r#"CREATE TABLE IF NOT EXISTS fleet_nodes (
            id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            token_hmac TEXT NOT NULL UNIQUE,
            created_at INTEGER NOT NULL,
            last_seen_at INTEGER NOT NULL,
            version TEXT,
            protocol INTEGER,
            capabilities TEXT NOT NULL DEFAULT '{}',
            modules TEXT NOT NULL DEFAULT '[]',
            revoked_at INTEGER
        )"#,
        r#"CREATE TABLE IF NOT EXISTS fleet_health (
            node_id TEXT NOT NULL,
            ts_ms INTEGER NOT NULL,
            online INTEGER NOT NULL,
            cpu_pct REAL,
            mem_used INTEGER,
            mem_total INTEGER,
            uptime_s INTEGER,
            PRIMARY KEY (node_id, ts_ms)
        )"#,
        r#"CREATE INDEX IF NOT EXISTS idx_fleet_health_ts ON fleet_health(ts_ms)"#,
        r#"CREATE TABLE IF NOT EXISTS policies (
            id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            kind TEXT NOT NULL,
            target TEXT NOT NULL,
            scope TEXT,
            enabled INTEGER NOT NULL DEFAULT 1,
            created_at_ms INTEGER NOT NULL,
            updated_at_ms INTEGER NOT NULL
        )"#,
    ];
    for sql in statements {
        sqlx::query(sql).execute(pool).await?;
    }
    migrate_multiuser(pool).await?;
    Ok(())
}

/// Upgrade pre-RBAC databases: the original `users` table enforced a single row via
/// `CHECK (id = 1)`, and devices/pairing codes were implicitly owned by that owner.
async fn migrate_multiuser(pool: &SqlitePool) -> anyhow::Result<()> {
    let sql: Option<(String,)> =
        sqlx::query_as("SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'users'")
            .fetch_optional(pool)
            .await?;
    let needs_rebuild = sql
        .as_ref()
        .map(|(s,)| s.contains("CHECK (id = 1)") || !s.contains("auth_source"))
        .unwrap_or(false);
    if needs_rebuild {
        let mut tx = pool.begin().await?;
        sqlx::query("ALTER TABLE users RENAME TO users_legacy")
            .execute(&mut *tx)
            .await?;
        sqlx::query(
            "CREATE TABLE users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE,
                role TEXT NOT NULL DEFAULT 'viewer',
                password_hash TEXT NOT NULL DEFAULT '',
                totp_secret_enc BLOB NOT NULL,
                totp_last_step INTEGER NOT NULL DEFAULT 0,
                created_at INTEGER NOT NULL,
                auth_source TEXT NOT NULL DEFAULT 'local',
                oidc_sub TEXT
            )",
        )
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "INSERT INTO users (id, username, role, password_hash, totp_secret_enc, totp_last_step, created_at, auth_source, oidc_sub) \
             SELECT id, username, role, password_hash, totp_secret_enc, totp_last_step, created_at, 'local', NULL FROM users_legacy",
        )
        .execute(&mut *tx)
        .await?;
        sqlx::query("DROP TABLE users_legacy")
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
    }
    sqlx::query("CREATE UNIQUE INDEX IF NOT EXISTS users_oidc_sub ON users(oidc_sub) WHERE oidc_sub IS NOT NULL")
        .execute(pool)
        .await?;
    let devices_has_user: (i64,) =
        sqlx::query_as("SELECT COUNT(*) FROM pragma_table_info('devices') WHERE name = 'user_id'")
            .fetch_one(pool)
            .await?;
    if devices_has_user.0 == 0 {
        sqlx::query("ALTER TABLE devices ADD COLUMN user_id INTEGER NOT NULL DEFAULT 1")
            .execute(pool)
            .await?;
    }
    let pairing_has_user: (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM pragma_table_info('pairing_codes') WHERE name = 'user_id'",
    )
    .fetch_one(pool)
    .await?;
    if pairing_has_user.0 == 0 {
        sqlx::query("ALTER TABLE pairing_codes ADD COLUMN user_id INTEGER NOT NULL DEFAULT 1")
            .execute(pool)
            .await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn schema_creates_and_audit_is_append_only() {
        let dir = tempfile::tempdir().unwrap();
        let pool = open_db(&dir.path().join("test.db")).await.unwrap();
        sqlx::query("INSERT INTO audit_events (ts_ms, actor, method, result, duration_ms) VALUES (1, 'a', 'm', 'ok', 0)")
            .execute(&pool)
            .await
            .unwrap();
        let upd = sqlx::query("UPDATE audit_events SET actor = 'b' WHERE id = 1")
            .execute(&pool)
            .await;
        assert!(upd.is_err(), "audit update must be rejected by trigger");
        let del = sqlx::query("DELETE FROM audit_events WHERE id = 1")
            .execute(&pool)
            .await;
        assert!(del.is_err(), "audit delete must be rejected by trigger");
        let count: (i64,) = sqlx::query_as("SELECT COUNT(*) FROM audit_events")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(count.0, 1);
    }
}
