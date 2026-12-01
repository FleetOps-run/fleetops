mod common;

use common::*;
use fleetops_store::NewAudit;

async fn seed(t: &TestApp) {
    for action in [
        "container.exec",
        "exec.transcript",
        "exec.transcript",
        "exec.session.end",
    ] {
        t.store
            .insert_audit(&NewAudit {
                ts: fleetops_core::now_unix(),
                user_id: None,
                environment_id: None,
                action,
                target_type: Some("container"),
                target_id: Some("c1"),
                result: "success",
                detail: None,
            })
            .await
            .unwrap();
    }
}

async fn actions(t: &TestApp, admin: &Session, query: &str) -> Vec<String> {
    let r = t
        .send(req(
            "GET",
            &format!("/api/v1/audit{query}"),
            None,
            Some(admin),
        ))
        .await;
    r.json
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["action"].as_str().unwrap().to_string())
        .filter(|a| a.starts_with("exec.") || a == "container.exec")
        .collect()
}

#[tokio::test]
async fn transcripts_hidden_by_default() {
    let t = app().await;
    let admin = t.with_local().await;
    seed(&t).await;
    assert_eq!(
        actions(&t, &admin, "").await,
        ["exec.session.end", "container.exec"]
    );
}

#[tokio::test]
async fn transcripts_shown_when_asked() {
    let t = app().await;
    let admin = t.with_local().await;
    seed(&t).await;
    assert_eq!(
        actions(&t, &admin, "?transcripts=true").await,
        [
            "exec.session.end",
            "exec.transcript",
            "exec.transcript",
            "container.exec"
        ]
    );
}

#[tokio::test]
async fn explicit_action_filter_shows_them() {
    let t = app().await;
    let admin = t.with_local().await;
    seed(&t).await;
    assert_eq!(
        actions(&t, &admin, "?action=exec.transcript").await,
        ["exec.transcript", "exec.transcript"]
    );
}
