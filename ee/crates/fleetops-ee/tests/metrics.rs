mod common;

use common::*;
use fleetops_api::ApiConfig;
use fleetops_core::now_unix;

#[tokio::test]
async fn enterprise_adds_its_backlogs() {
    let k = key();
    let ee = ee_app_with(
        &k,
        None,
        ApiConfig {
            metrics_token: Some("scrape".into()),
            ..ApiConfig::default()
        },
    )
    .await;
    let admin = ee.admin().await;
    let r = ee
        .install(&admin, &license(&k, now_unix() + 86_400, None, &[]))
        .await;
    assert!(r.status.is_success(), "{}", r.text);
    let r = ee.send_bearer("GET", "/metrics", None, "scrape").await;
    assert_eq!(r.status, 200, "{}", r.text);
    for line in [
        "edition=\"enterprise\"} 1",
        "fleetops_scans{status=\"queued\"} 0",
        "fleetops_notification_deliveries{status=\"failed\"} 0",
        "# TYPE fleetops_audit_sink_backlog gauge",
    ] {
        assert!(r.text.contains(line), "{line}\n{}", r.text);
    }
}
