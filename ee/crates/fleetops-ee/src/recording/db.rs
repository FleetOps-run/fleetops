//! The `ee_exec_sessions` and `ee_exec_chunks` tables
//! (`1000013_session_recording.sql`).

use super::Session;
use fleetops_api::recording::SessionStart;
use fleetops_core::{Error, Result};
use fleetops_store::Store;
use futures_util::{stream::BoxStream, StreamExt};
use sqlx::Row;

fn db_err(e: sqlx::Error) -> Error {
    Error::Internal(format!("database: {e}"))
}

const COLS: &str = "id, audit_id, user_id, environment_id, target_type, target_id, container,
    command, cols, rows, started_at, ended_at, exit_code, out_bytes, text_bytes, chunks,
    status, transcript_status";

fn session_from(r: &sqlx::sqlite::SqliteRow) -> Result<Session> {
    Ok(Session {
        id: r.get("id"),
        audit_id: r.get("audit_id"),
        user_id: r.get("user_id"),
        environment_id: r.get("environment_id"),
        target_type: r.get("target_type"),
        target_id: r.get("target_id"),
        container: r.get("container"),
        command: serde_json::from_str(r.get::<String, _>("command").as_str())
            .map_err(|e| Error::Internal(format!("recording command: {e}")))?,
        cols: r.get("cols"),
        rows: r.get("rows"),
        started_at: r.get("started_at"),
        ended_at: r.get("ended_at"),
        exit_code: r.get("exit_code"),
        out_bytes: r.get("out_bytes"),
        text_bytes: r.get("text_bytes"),
        chunks: r.get("chunks"),
        status: r.get("status"),
        transcript_status: r.get("transcript_status"),
    })
}

pub async fn create(store: &Store, s: &SessionStart) -> Result<i64> {
    let command = serde_json::to_string(&s.command)
        .map_err(|e| Error::Internal(format!("recording command: {e}")))?;
    let r = sqlx::query(
        "INSERT INTO ee_exec_sessions (audit_id, user_id, environment_id, target_type,
            target_id, container, command, cols, rows, started_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(s.audit_id)
    .bind(s.user_id)
    .bind(s.environment_id)
    .bind(s.target_type)
    .bind(&s.target_id)
    .bind(&s.container)
    .bind(command)
    .bind(s.cols as i64)
    .bind(s.rows as i64)
    .bind(s.started_at)
    .execute(store.pool())
    .await
    .map_err(db_err)?;
    Ok(r.last_insert_rowid())
}

/// Adds chunk `seq` and the bytes it accounts for. `events` may be empty
/// when only transcript bytes are added (no chunk row is written then).
pub async fn append_chunk(
    store: &Store,
    id: i64,
    seq: i64,
    events: &str,
    out_bytes_add: i64,
    text_bytes_add: i64,
) -> Result<()> {
    let mut tx = store.pool().begin().await.map_err(db_err)?;
    let added = if events.is_empty() {
        0
    } else {
        sqlx::query("INSERT INTO ee_exec_chunks (session_id, seq, events) VALUES (?, ?, ?)")
            .bind(id)
            .bind(seq)
            .bind(events)
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
        1
    };
    sqlx::query(
        "UPDATE ee_exec_sessions SET out_bytes = out_bytes + ?, text_bytes = text_bytes + ?,
            chunks = chunks + ? WHERE id = ?",
    )
    .bind(out_bytes_add)
    .bind(text_bytes_add)
    .bind(added)
    .bind(id)
    .execute(&mut *tx)
    .await
    .map_err(db_err)?;
    tx.commit().await.map_err(db_err)
}

pub async fn finish(
    store: &Store,
    id: i64,
    ended_at: i64,
    exit_code: Option<i64>,
    status: &str,
    transcript_status: &str,
) -> Result<()> {
    sqlx::query(
        "UPDATE ee_exec_sessions SET ended_at = ?, exit_code = ?, status = ?,
            transcript_status = ? WHERE id = ?",
    )
    .bind(ended_at)
    .bind(exit_code)
    .bind(status)
    .bind(transcript_status)
    .bind(id)
    .execute(store.pool())
    .await
    .map_err(db_err)?;
    Ok(())
}

pub async fn get(store: &Store, id: i64) -> Result<Option<Session>> {
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT {COLS} FROM ee_exec_sessions WHERE id = ?"
    )))
    .bind(id)
    .fetch_optional(store.pool())
    .await
    .map_err(db_err)?
    .as_ref()
    .map(session_from)
    .transpose()
}

pub async fn by_audit(store: &Store, audit_id: i64) -> Result<Option<Session>> {
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT {COLS} FROM ee_exec_sessions WHERE audit_id = ?"
    )))
    .bind(audit_id)
    .fetch_optional(store.pool())
    .await
    .map_err(db_err)?
    .as_ref()
    .map(session_from)
    .transpose()
}

pub async fn open_sessions(store: &Store) -> Result<Vec<Session>> {
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT {COLS} FROM ee_exec_sessions WHERE ended_at IS NULL ORDER BY id"
    )))
    .fetch_all(store.pool())
    .await
    .map_err(db_err)?
    .iter()
    .map(session_from)
    .collect()
}

/// The session's chunks, in order, one row at a time.
pub fn chunks(store: &Store, id: i64) -> BoxStream<'static, Result<String>> {
    let pool = store.pool().clone();
    futures_util::stream::try_unfold(-1i64, move |after| {
        let pool = pool.clone();
        async move {
            let row: Option<(i64, String)> = sqlx::query_as(
                "SELECT seq, events FROM ee_exec_chunks WHERE session_id = ? AND seq > ?
                 ORDER BY seq LIMIT 1",
            )
            .bind(id)
            .bind(after)
            .fetch_optional(&pool)
            .await
            .map_err(db_err)?;
            Ok(row.map(|(seq, events)| (events, seq)))
        }
    })
    .boxed()
}
