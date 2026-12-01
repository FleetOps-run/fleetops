mod common;

use axum::http::StatusCode;
use common::*;
use fleetops_api::recording::SessionStart;
use fleetops_core::now_unix;
use fleetops_ee::recording::db;
use fleetops_store::NewAudit;
use serde_json::{json, Value};

const BASE: &str = "/api/v1/ee/recordings";
const DAY: i64 = 86_400;

fn body(v: Value) -> Option<(&'static str, String)> {
    Some(("application/json", v.to_string()))
}

struct Fx {
    ee: Ee,
    admin: Session,
    key: ed25519_dalek::SigningKey,
}

async fn fx(licensed: bool) -> Fx {
    let key = key();
    let ee = ee_app(&key, None).await;
    let admin = ee.admin().await;
    if licensed {
        let r = ee
            .install(&admin, &license(&key, now_unix() + 30 * DAY, None, &[]))
            .await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    }
    Fx { ee, admin, key }
}

/// A finished recording of "hi\n"; returns (audit id, session id).
async fn recording(f: &Fx) -> (i64, i64) {
    let audit_id =
        f.ee.store
            .insert_audit(&NewAudit {
                ts: now_unix(),
                user_id: Some(1),
                environment_id: None,
                action: "container.exec",
                target_type: Some("container"),
                target_id: Some("web"),
                result: "success",
                detail: None,
            })
            .await
            .unwrap();
    let id = db::create(
        &f.ee.store,
        &SessionStart {
            audit_id,
            user_id: 1,
            environment_id: 1,
            target_type: "container",
            target_id: "web".into(),
            container: None,
            command: vec!["sh".into()],
            cols: 80,
            rows: 24,
            started_at: 1_795_800_000,
        },
    )
    .await
    .unwrap();
    db::append_chunk(
        &f.ee.store,
        id,
        0,
        "[0.5,\"o\",\"hi\\r\\n\"]\n[0.6,\"r\",\"100x30\"]",
        4,
        3,
    )
    .await
    .unwrap();
    db::finish(
        &f.ee.store,
        id,
        1_795_800_010,
        Some(0),
        "complete",
        "complete",
    )
    .await
    .unwrap();
    (audit_id, id)
}

#[tokio::test]
async fn non_admin_gets_403() {
    let f = fx(true).await;
    let (_, id) = recording(&f).await;
    f.ee.user(&f.admin, "bob").await;
    let bob = f.ee.login("bob").await;
    for path in [
        format!("{BASE}/{id}"),
        format!("{BASE}/{id}/cast"),
        format!("{BASE}/settings"),
    ] {
        let r = f.ee.send("GET", &path, None, Some(&bob)).await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "{path}");
    }
}

#[tokio::test]
async fn by_audit_id_404_without_recording() {
    let f = fx(true).await;
    let (audit_id, id) = recording(&f).await;
    let r =
        f.ee.send(
            "GET",
            &format!("{BASE}?audit_id={audit_id}"),
            None,
            Some(&f.admin),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let v = r.json();
    assert_eq!(v["id"], id);
    assert_eq!(v["username"], "admin");
    assert_eq!(v["status"], "complete");
    assert_eq!(v["command"], json!(["sh"]));
    let r =
        f.ee.send(
            "GET",
            &format!("{BASE}?audit_id={}", audit_id + 100),
            None,
            Some(&f.admin),
        )
        .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn view_is_audited() {
    let f = fx(true).await;
    let (_, id) = recording(&f).await;
    let r =
        f.ee.send("GET", &format!("{BASE}/{id}"), None, Some(&f.admin))
            .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let r =
        f.ee.send(
            "GET",
            &format!("{BASE}/{id}/cast?for=replay"),
            None,
            Some(&f.admin),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let actions = f.ee.actions().await;
    assert_eq!(
        actions
            .iter()
            .filter(|a| *a == "exec.recording.view")
            .count(),
        1
    );
    assert!(!actions.contains(&"exec.recording.download".to_string()));
    let r =
        f.ee.send("GET", &format!("{BASE}/999"), None, Some(&f.admin))
            .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn cast_is_valid_asciicast() {
    let f = fx(true).await;
    let (_, id) = recording(&f).await;
    let r =
        f.ee.send("GET", &format!("{BASE}/{id}/cast"), None, Some(&f.admin))
            .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(r.headers["content-type"], "application/x-asciicast");
    assert_eq!(
        r.headers["content-disposition"],
        format!("attachment; filename=\"session-{id}.cast\"")
    );
    let mut lines = r.text.lines();
    let h: Value = serde_json::from_str(lines.next().unwrap()).unwrap();
    assert_eq!(
        (h["version"].as_i64(), h["width"].as_i64()),
        (Some(2), Some(80))
    );
    let events: Vec<Value> = lines.map(|l| serde_json::from_str(l).unwrap()).collect();
    assert_eq!(events.len(), 2);
    for e in &events {
        assert!(
            e[0].is_number()
                && ["o", "r", "m"].contains(&e[1].as_str().unwrap())
                && e[2].is_string()
        );
    }
    assert!(f
        .ee
        .actions()
        .await
        .contains(&"exec.recording.download".to_string()));
}

#[tokio::test]
async fn reads_work_without_license() {
    let f = fx(true).await;
    let (audit_id, id) = recording(&f).await;
    let r =
        f.ee.send("DELETE", "/api/v1/ee/license", None, Some(&f.admin))
            .await;
    assert!(r.status.is_success(), "{}", r.text);
    for path in [
        format!("{BASE}?audit_id={audit_id}"),
        format!("{BASE}/{id}"),
        format!("{BASE}/{id}/cast"),
    ] {
        let r = f.ee.send("GET", &path, None, Some(&f.admin)).await;
        assert_eq!(r.status, StatusCode::OK, "{path}: {}", r.text);
    }
}

#[tokio::test]
async fn settings_put_needs_license_and_bounds() {
    let f = fx(false).await;
    let r =
        f.ee.send("GET", &format!("{BASE}/settings"), None, Some(&f.admin))
            .await;
    assert_eq!(
        r.json(),
        json!({"max_bytes": 52_428_800u64, "transcript_max_bytes": 209_715_200u64})
    );
    let good = json!({"max_bytes": 1u64 << 20, "transcript_max_bytes": 4u64 << 30});
    let r =
        f.ee.send(
            "PUT",
            &format!("{BASE}/settings"),
            body(good.clone()),
            Some(&f.admin),
        )
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.text);
    f.ee.install(&f.admin, &license(&f.key, now_unix() + 30 * DAY, None, &[]))
        .await;
    for bad in [
        json!({"max_bytes": (1u64 << 20) - 1, "transcript_max_bytes": 1u64 << 20}),
        json!({"max_bytes": (1u64 << 30) + 1, "transcript_max_bytes": 1u64 << 20}),
        json!({"max_bytes": 1u64 << 20, "transcript_max_bytes": (4u64 << 30) + 1}),
    ] {
        let r =
            f.ee.send(
                "PUT",
                &format!("{BASE}/settings"),
                body(bad.clone()),
                Some(&f.admin),
            )
            .await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{bad}");
    }
    let r =
        f.ee.send(
            "PUT",
            &format!("{BASE}/settings"),
            body(good.clone()),
            Some(&f.admin),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(r.json(), good);
    assert!(f
        .ee
        .actions()
        .await
        .contains(&"recording.settings.update".to_string()));
}
