//! What Enterprise adds to `GET /metrics`: scan, notification and audit
//! forwarding backlogs. Each is one small query.

use async_trait::async_trait;
use fleetops_api::metrics::{Exposition, MetricsExtra};
use fleetops_api::AppState;

pub struct EeMetrics;

async fn counts(s: &AppState, sql: &'static str) -> Vec<(String, i64)> {
    sqlx::query_as(sql)
        .fetch_all(s.store.pool())
        .await
        .unwrap_or_default()
}

#[async_trait]
impl MetricsExtra for EeMetrics {
    async fn render(&self, s: &AppState, out: &mut Exposition) {
        let scans = counts(
            s,
            "SELECT status, COUNT(*) FROM ee_scans WHERE status IN ('queued', 'running') GROUP BY status",
        )
        .await;
        out.family(
            "fleetops_scans",
            "gauge",
            "Image scans waiting or running, by status.",
        );
        for st in ["queued", "running"] {
            let n = scans.iter().find(|(k, _)| k == st).map_or(0, |(_, n)| *n);
            out.sample("fleetops_scans", &[("status", st)], n as f64);
        }

        let deliveries = counts(
            s,
            "SELECT status, COUNT(*) FROM ee_notify_deliveries GROUP BY status",
        )
        .await;
        out.family(
            "fleetops_notification_deliveries",
            "gauge",
            "Notification deliveries kept (30 days), by status.",
        );
        for st in ["queued", "sent", "failed"] {
            let n = deliveries
                .iter()
                .find(|(k, _)| k == st)
                .map_or(0, |(_, n)| *n);
            out.sample(
                "fleetops_notification_deliveries",
                &[("status", st)],
                n as f64,
            );
        }

        if let (Ok(sinks), Ok(last)) = (
            crate::siem::db::list(&s.store).await,
            crate::notify::db::last_audit_id(&s.store).await,
        ) {
            out.family(
                "fleetops_audit_sink_backlog",
                "gauge",
                "Audit entries an enabled forwarding sink has yet to send.",
            );
            for sink in sinks.iter().filter(|k| k.enabled) {
                out.sample(
                    "fleetops_audit_sink_backlog",
                    &[("sink", &sink.name)],
                    (last - sink.cursor).max(0) as f64,
                );
            }
        }
    }
}
