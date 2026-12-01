use crate::{db_err, Store};
use fleetops_core::{Error, Result};
use serde::Serialize;
use serde_json::Value;
use std::{future::Future, sync::OnceLock};
use utoipa::ToSchema;

tokio::task_local! {
    /// The API token the request on this task authenticated with.
    static CREDENTIAL: OnceLock<(i64, String)>;
}

/// Runs `f` with room to record the API token behind it (one request).
pub async fn with_credential_scope<F: Future>(f: F) -> F::Output {
    CREDENTIAL.scope(OnceLock::new(), f).await
}

/// Tags every audit row written later in this scope with the token; does
/// nothing outside a scope.
pub fn set_credential(id: i64, name: &str) {
    let _ = CREDENTIAL.try_with(|c| c.set((id, name.to_string())));
}

fn credential() -> Option<(i64, String)> {
    CREDENTIAL.try_with(|c| c.get().cloned()).ok().flatten()
}

/// `f` with this task's API token carried over: wrap work a request hands
/// to `tokio::spawn`, so the audit rows it writes still name the token.
pub fn carry_credential<F: Future>(f: F) -> impl Future<Output = F::Output> {
    let cell = OnceLock::new();
    if let Some(c) = credential() {
        let _ = cell.set(c);
    }
    CREDENTIAL.scope(cell, f)
}

pub struct NewAudit<'a> {
    pub ts: i64,
    pub user_id: Option<i64>,
    pub environment_id: Option<i64>,
    pub action: &'a str,
    pub target_type: Option<&'a str>,
    pub target_id: Option<&'a str>,
    pub result: &'a str,
    pub detail: Option<Value>,
}

#[derive(Debug, Clone, PartialEq, Serialize, ToSchema)]
pub struct AuditEntry {
    pub id: i64,
    pub ts: i64,
    pub user_id: Option<i64>,
    pub username: Option<String>,
    /// The API token the action came through; `null` for a browser session.
    pub token_name: Option<String>,
    pub environment_id: Option<i64>,
    pub action: String,
    pub target_type: Option<String>,
    pub target_id: Option<String>,
    pub result: String,
    pub detail: Option<Value>,
}

#[derive(sqlx::FromRow)]
struct AuditRow {
    id: i64,
    ts: i64,
    user_id: Option<i64>,
    username: Option<String>,
    token_name: Option<String>,
    environment_id: Option<i64>,
    action: String,
    target_type: Option<String>,
    target_id: Option<String>,
    result: String,
    detail: Option<String>,
}

impl TryFrom<AuditRow> for AuditEntry {
    type Error = Error;

    fn try_from(r: AuditRow) -> Result<Self> {
        let detail = r
            .detail
            .map(|d| serde_json::from_str(&d))
            .transpose()
            .map_err(|e| Error::Internal(format!("corrupt audit detail: {e}")))?;
        Ok(AuditEntry {
            id: r.id,
            ts: r.ts,
            user_id: r.user_id,
            username: r.username,
            token_name: r.token_name,
            environment_id: r.environment_id,
            action: r.action,
            target_type: r.target_type,
            target_id: r.target_id,
            result: r.result,
            detail,
        })
    }
}

/// Which audit entries a list keeps; every field left out keeps all.
#[derive(Debug, Clone, Default)]
pub struct AuditFilter {
    pub user_id: Option<i64>,
    /// An action, or a prefix of one ending in `.` (`container.` keeps every container action).
    pub action: Option<String>,
    pub environment_id: Option<i64>,
    /// Unix seconds, inclusive.
    pub since: Option<i64>,
    /// Only entries whose result is not `success`.
    pub failed: bool,
    /// Include `exec.transcript` rows. Without it they are left out, unless
    /// `action` is set.
    pub transcripts: bool,
}

/// A user or environment deleted since the action began is recorded as
/// gone (NULL), as `ON DELETE SET NULL` does for rows already written.
async fn insert_audit_row<'e, E>(db: E, a: &NewAudit<'_>) -> Result<i64>
where
    E: sqlx::Executor<'e, Database = sqlx::Sqlite>,
{
    let token = credential();
    sqlx::query_scalar(
        "INSERT INTO audit_log (ts, user_id, environment_id, action, target_type, target_id, result, detail, token_id, token_name)
         VALUES (?, (SELECT id FROM users WHERE id = ?), (SELECT id FROM environments WHERE id = ?),
                 ?, ?, ?, ?, ?, ?, ?) RETURNING id",
    )
    .bind(a.ts)
    .bind(a.user_id)
    .bind(a.environment_id)
    .bind(a.action)
    .bind(a.target_type)
    .bind(a.target_id)
    .bind(a.result)
    .bind(a.detail.as_ref().map(Value::to_string))
    .bind(token.as_ref().map(|t| t.0))
    .bind(token.map(|t| t.1))
    .fetch_one(db)
    .await
    .map_err(db_err)
}

impl Store {
    /// The id of every audit entry written from now on; a slow reader skips ahead.
    pub fn audit_feed(&self) -> tokio::sync::broadcast::Receiver<i64> {
        self.audit_tx.subscribe()
    }

    pub async fn insert_audit(&self, a: &NewAudit<'_>) -> Result<i64> {
        let id = insert_audit_row(&self.pool, a).await?;
        // Nobody listening is not an error.
        let _ = self.audit_tx.send(id);
        Ok(id)
    }

    /// Several rows in one transaction (all or none), announced once
    /// committed. For writers that would otherwise commit row by row.
    pub async fn insert_audit_batch(&self, rows: &[NewAudit<'_>]) -> Result<Vec<i64>> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        let mut ids = Vec::with_capacity(rows.len());
        for a in rows {
            ids.push(insert_audit_row(&mut *tx, a).await?);
        }
        tx.commit().await.map_err(db_err)?;
        for id in &ids {
            let _ = self.audit_tx.send(*id);
        }
        Ok(ids)
    }

    /// Every entry, newest first, below `before_id` (transcripts included).
    pub async fn list_audit(&self, limit: i64, before_id: Option<i64>) -> Result<Vec<AuditEntry>> {
        let all = AuditFilter {
            transcripts: true,
            ..AuditFilter::default()
        };
        self.list_audit_filtered(limit, before_id, &all).await
    }

    /// Newest first, below `before_id`, keeping only what `f` matches.
    pub async fn list_audit_filtered(
        &self,
        limit: i64,
        before_id: Option<i64>,
        f: &AuditFilter,
    ) -> Result<Vec<AuditEntry>> {
        // A prefix ends in `.`; otherwise the action must match exactly.
        let (exact, prefix) = match f.action.as_deref() {
            Some(a) if a.ends_with('.') => (None, Some(format!("{}%", a.replace(['%', '_'], "")))),
            Some(a) => (Some(a.to_string()), None),
            None => (None, None),
        };
        let rows: Vec<AuditRow> = sqlx::query_as(
            "SELECT a.id, a.ts, a.user_id, u.username, a.token_name, a.environment_id, a.action,
                    a.target_type, a.target_id, a.result, a.detail
             FROM audit_log a LEFT JOIN users u ON u.id = a.user_id
             WHERE (? IS NULL OR a.id < ?)
               AND (? IS NULL OR a.user_id = ?)
               AND (? IS NULL OR a.action = ?)
               AND (? IS NULL OR a.action LIKE ?)
               AND (? IS NULL OR a.environment_id = ?)
               AND (? IS NULL OR a.ts >= ?)
               AND (? = 0 OR a.result <> 'success')
               AND (? = 1 OR a.action <> 'exec.transcript')
             ORDER BY a.id DESC LIMIT ?",
        )
        .bind(before_id)
        .bind(before_id)
        .bind(f.user_id)
        .bind(f.user_id)
        .bind(&exact)
        .bind(&exact)
        .bind(&prefix)
        .bind(&prefix)
        .bind(f.environment_id)
        .bind(f.environment_id)
        .bind(f.since)
        .bind(f.since)
        .bind(f.failed)
        .bind(f.transcripts || f.action.is_some())
        .bind(limit)
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)?;
        rows.into_iter().map(AuditEntry::try_from).collect()
    }

    /// Rows with `id > after_id` and `from <= ts < to`, oldest first: one
    /// page of an export.
    pub async fn audit_range(
        &self,
        from: Option<i64>,
        to: Option<i64>,
        after_id: i64,
        limit: i64,
    ) -> Result<Vec<AuditEntry>> {
        let rows: Vec<AuditRow> = sqlx::query_as(
            "SELECT a.id, a.ts, a.user_id, u.username, a.token_name, a.environment_id, a.action,
                    a.target_type, a.target_id, a.result, a.detail
             FROM audit_log a LEFT JOIN users u ON u.id = a.user_id
             WHERE a.id > ? AND (? IS NULL OR a.ts >= ?) AND (? IS NULL OR a.ts < ?)
             ORDER BY a.id ASC LIMIT ?",
        )
        .bind(after_id)
        .bind(from)
        .bind(from)
        .bind(to)
        .bind(to)
        .bind(limit)
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)?;
        rows.into_iter().map(AuditEntry::try_from).collect()
    }

    pub async fn prune_audit(&self, older_than_ts: i64) -> Result<u64> {
        let res = sqlx::query("DELETE FROM audit_log WHERE ts < ?")
            .bind(older_than_ts)
            .execute(&self.pool)
            .await
            .map_err(db_err)?;
        Ok(res.rows_affected())
    }
}

#[cfg(test)]
mod range_tests {
    use crate::{NewAudit, Store};

    async fn row(s: &Store, ts: i64) -> i64 {
        s.insert_audit(&NewAudit {
            ts,
            user_id: None,
            environment_id: None,
            action: "x",
            target_type: None,
            target_id: None,
            result: "success",
            detail: None,
        })
        .await
        .unwrap()
    }

    #[tokio::test]
    async fn audit_range_pages_ascending_within_bounds() {
        let s = Store::in_memory().await.unwrap();
        for ts in [10, 20, 30, 40] {
            row(&s, ts).await;
        }
        let all = s.audit_range(None, None, 0, 10).await.unwrap();
        assert_eq!(
            all.iter().map(|e| e.ts).collect::<Vec<_>>(),
            vec![10, 20, 30, 40]
        );
        let mid = s.audit_range(Some(20), Some(40), 0, 10).await.unwrap();
        assert_eq!(mid.iter().map(|e| e.ts).collect::<Vec<_>>(), vec![20, 30]);
        let page = s.audit_range(None, None, all[1].id, 1).await.unwrap();
        assert_eq!(page.len(), 1);
        assert_eq!(page[0].ts, 30);
    }
}

#[cfg(test)]
mod credential_tests {
    use super::{set_credential, with_credential_scope};
    use crate::{NewAudit, Store};

    async fn row(s: &Store) -> i64 {
        s.insert_audit(&NewAudit {
            ts: 1,
            user_id: None,
            environment_id: None,
            action: "x",
            target_type: None,
            target_id: None,
            result: "success",
            detail: None,
        })
        .await
        .unwrap()
    }

    #[tokio::test]
    async fn credential_scope_tags_rows() {
        let s = Store::in_memory().await.unwrap();
        let tagged = with_credential_scope(async {
            set_credential(7, "ci");
            row(&s).await
        })
        .await;
        set_credential(8, "outside"); // no scope: ignored
        let plain = row(&s).await;
        let rows = s.list_audit(10, None).await.unwrap();
        let get = |id| rows.iter().find(|r| r.id == id).unwrap();
        assert_eq!(get(tagged).token_name.as_deref(), Some("ci"));
        assert_eq!(get(plain).token_name, None);
    }
}

#[cfg(test)]
mod writer_tests {
    use crate::{NewAudit, Store};

    fn new(action: &str, user: Option<i64>, env: Option<i64>) -> NewAudit<'_> {
        NewAudit {
            ts: 1,
            user_id: user,
            environment_id: env,
            action,
            target_type: None,
            target_id: None,
            result: "success",
            detail: None,
        }
    }

    #[tokio::test]
    async fn a_gone_user_or_environment_still_gets_its_row() {
        let s = Store::in_memory().await.unwrap();
        let id = s
            .insert_audit(&new("exec.session.end", Some(999), Some(999)))
            .await
            .unwrap();
        let row = s.list_audit(1, None).await.unwrap().remove(0);
        assert_eq!((row.id, row.user_id, row.environment_id), (id, None, None));
    }

    #[tokio::test]
    async fn list_audit_is_every_row_including_transcripts() {
        let s = Store::in_memory().await.unwrap();
        let id = s
            .insert_audit(&new("exec.transcript", None, None))
            .await
            .unwrap();
        assert_eq!(s.list_audit(1, None).await.unwrap()[0].id, id);
    }

    #[tokio::test]
    async fn batch_inserts_in_order_and_announces_each() {
        let s = Store::in_memory().await.unwrap();
        let mut rx = s.audit_feed();
        let ids = s
            .insert_audit_batch(&[new("a", None, None), new("b", Some(999), None)])
            .await
            .unwrap();
        assert_eq!(ids.len(), 2);
        assert!(ids[0] < ids[1]);
        assert_eq!(rx.recv().await.unwrap(), ids[0]);
        assert_eq!(rx.recv().await.unwrap(), ids[1]);
        let rows = s.list_audit(2, None).await.unwrap();
        assert_eq!(rows[0].action, "b");
    }
}
