mod common;

use common::*;
use fleetops_api::recording::{RecordingHandle, SessionRecorder, SessionStart};
use fleetops_api::ApiConfig;
use fleetops_ee::recording::{db, writer, EeRecorder, Settings};
use fleetops_store::{AuditEntry, AuditFilter, NewAudit, Store};
use futures_util::TryStreamExt;
use serde_json::Value;
use std::time::Duration;

const FLUSH: Duration = Duration::from_millis(20);

async fn licensed(config: ApiConfig) -> Ee {
    let k = key();
    let ee = ee_app_with(&k, None, config).await;
    let admin = ee.admin().await;
    let r = ee
        .install(&admin, &license(&k, i64::MAX / 2, None, &[]))
        .await;
    assert!(r.status.is_success(), "{}", r.text);
    // Audit rows reference the session's environment (id 1).
    assert_eq!(env_row(&ee.store).await, 1);
    ee
}

/// The environment row audit entries point at; the registry is not needed.
async fn env_row(s: &Store) -> i64 {
    s.create_environment("e1", "docker-local", "unix:///stub.sock", 0)
        .await
        .unwrap()
        .id
}

async fn start_row(s: &Store) -> i64 {
    s.insert_audit(&NewAudit {
        ts: fleetops_core::now_unix(),
        user_id: None,
        environment_id: None,
        action: "container.exec",
        target_type: Some("container"),
        target_id: Some("c1"),
        result: "success",
        detail: None,
    })
    .await
    .unwrap()
}

async fn begin(ee: &Ee) -> (RecordingHandle, i64) {
    let audit_id = start_row(&ee.store).await;
    let h = EeRecorder::new(FLUSH)
        .start(
            &ee.state,
            SessionStart {
                audit_id,
                user_id: 1,
                environment_id: 1,
                target_type: "container",
                target_id: "c1".into(),
                container: None,
                command: vec!["sh".into()],
                cols: 80,
                rows: 24,
                started_at: fleetops_core::now_unix(),
            },
        )
        .await
        .expect("licensed: recorded");
    (h, audit_id)
}

async fn rows(s: &Store, action: &str) -> Vec<AuditEntry> {
    let f = AuditFilter {
        action: Some(action.into()),
        ..Default::default()
    };
    let mut v = s.list_audit_filtered(500, None, &f).await.unwrap();
    v.reverse();
    v
}

/// The session's `exec.session.end` row, once written.
async fn end_row(s: &Store) -> Value {
    for _ in 0..200 {
        if let Some(e) = rows(s, "exec.session.end").await.pop() {
            return e.detail.unwrap();
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("no exec.session.end row");
}

fn transcript(rs: &[AuditEntry]) -> String {
    rs.iter()
        .filter_map(|e| e.detail.as_ref()?["text"].as_str().map(str::to_string))
        .collect()
}

/// The `o` event text of a recording, in order.
async fn replayed(s: &Store, session: i64) -> String {
    let chunks: Vec<String> = db::chunks(s, session).try_collect().await.unwrap();
    let mut out = String::new();
    for c in chunks {
        for line in c.lines() {
            let v: Value = serde_json::from_str(line).unwrap();
            if v[1] == "o" {
                out.push_str(v[2].as_str().unwrap());
            }
        }
    }
    out
}

#[tokio::test]
async fn records_output_and_transcript() {
    let ee = licensed(ApiConfig::default()).await;
    let (h, audit_id) = begin(&ee).await;
    h.output(b"$ ls\n");
    h.resize(100, 30);
    h.output(b"bin etc\n");
    h.output(b"$ exit\n");
    h.end(Some(0));
    let end = end_row(&ee.store).await;
    let session = end["session"].as_i64().unwrap();
    assert_eq!(end["start_audit_id"], audit_id);
    assert_eq!(end["status"], "complete");
    assert_eq!(end["transcript_status"], "complete");
    assert_eq!(end["exit_code"], 0);
    assert_eq!(end["replay_url"], Value::Null);
    assert_eq!(
        replayed(&ee.store, session).await,
        "$ ls\nbin etc\n$ exit\n"
    );
    let ts = rows(&ee.store, "exec.transcript").await;
    assert_eq!(transcript(&ts), "$ ls\nbin etc\n$ exit\n");
    for (i, e) in ts.iter().enumerate() {
        let d = e.detail.as_ref().unwrap();
        assert_eq!(
            (d["session"].as_i64(), d["seq"].as_i64()),
            (Some(session), Some(i as i64))
        );
        assert_eq!(e.target_id.as_deref(), Some("c1"));
    }
    let s = db::get(&ee.store, session).await.unwrap().unwrap();
    assert_eq!(s.status.as_deref(), Some("complete"));
    assert!(s.ended_at.is_some());
}

#[tokio::test]
async fn channel_close_without_end_is_complete_null_exit() {
    let ee = licensed(ApiConfig::default()).await;
    let (h, _) = begin(&ee).await;
    h.output(b"top\n");
    drop(h);
    let end = end_row(&ee.store).await;
    assert_eq!(end["status"], "complete");
    assert_eq!(end["exit_code"], Value::Null);
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(
        rows(&ee.store, "exec.session.end").await.len(),
        1,
        "exactly one end row"
    );
}

#[tokio::test]
async fn dropped_bytes_mark_gap() {
    let ee = licensed(ApiConfig::default()).await;
    let audit_id = start_row(&ee.store).await;
    // A one-slot channel, filled before the writer reads: the rest drops.
    let (h, rx, dropped) = RecordingHandle::new(1);
    let session = db::create(
        &ee.store,
        &SessionStart {
            audit_id,
            user_id: 1,
            environment_id: 1,
            target_type: "container",
            target_id: "c1".into(),
            container: None,
            command: vec![],
            cols: 80,
            rows: 24,
            started_at: 0,
        },
    )
    .await
    .unwrap();
    h.output(b"one\n");
    h.output(b"two\n");
    h.output(b"three\n");
    assert!(dropped.load(std::sync::atomic::Ordering::SeqCst) > 0);
    let start = db::get(&ee.store, session).await.unwrap().unwrap();
    let task = tokio::spawn(writer::run(
        ee.store.clone(),
        None,
        start,
        rx,
        dropped,
        Settings::default(),
        FLUSH,
    ));
    // Let the writer empty the one slot before each send, so they fit.
    let drain = || tokio::time::sleep(Duration::from_millis(100));
    drain().await;
    h.output(b"four\n");
    drain().await;
    h.end(Some(0));
    task.await.unwrap();
    let end = end_row(&ee.store).await;
    assert_eq!(end["status"], "gap");
    assert_eq!(end["transcript_status"], "gap");
    let text = replayed(&ee.store, session).await;
    assert!(
        text.starts_with("one\n") && text.ends_with("four\n"),
        "{text:?}"
    );
}

#[tokio::test]
async fn recording_cap_stops_chunks_not_transcripts() {
    let ee = licensed(ApiConfig::default()).await;
    Settings {
        max_bytes: 1024,
        transcript_max_bytes: 1 << 20,
    }
    .save(&ee.store)
    .await
    .unwrap();
    let (h, _) = begin(&ee).await;
    let line = format!("{}\n", "a".repeat(99));
    for _ in 0..100 {
        h.output(line.as_bytes());
        tokio::task::yield_now().await;
    }
    h.end(Some(0));
    let end = end_row(&ee.store).await;
    assert_eq!(end["status"], "capped");
    assert_eq!(end["transcript_status"], "complete");
    let session = end["session"].as_i64().unwrap();
    assert_eq!(replayed(&ee.store, session).await.len(), 1024);
    let chunks: Vec<String> = db::chunks(&ee.store, session).try_collect().await.unwrap();
    assert!(chunks.concat().contains("\"m\",\"capped\""));
    assert_eq!(
        transcript(&rows(&ee.store, "exec.transcript").await),
        line.repeat(100)
    );
}

#[tokio::test]
async fn transcript_cap_writes_capped_row() {
    let ee = licensed(ApiConfig::default()).await;
    Settings {
        max_bytes: 1 << 20,
        transcript_max_bytes: 10_000,
    }
    .save(&ee.store)
    .await
    .unwrap();
    let (h, _) = begin(&ee).await;
    let line = format!("{}\n", "b".repeat(999));
    for _ in 0..30 {
        h.output(line.as_bytes());
        tokio::task::yield_now().await;
    }
    h.end(Some(0));
    let end = end_row(&ee.store).await;
    assert_eq!(end["transcript_status"], "capped");
    assert_eq!(end["status"], "complete");
    let ts = rows(&ee.store, "exec.transcript").await;
    assert!(transcript(&ts).len() <= 10_000);
    let last = ts.last().unwrap().detail.clone().unwrap();
    assert_eq!(last["capped"], true);
    assert_eq!(
        ts.iter()
            .filter(|e| e.detail.as_ref().unwrap()["capped"] == true)
            .count(),
        1
    );
}

#[tokio::test]
async fn unlicensed_start_returns_none() {
    let ee = ee_app(&key(), None).await;
    env_row(&ee.store).await;
    let audit_id = start_row(&ee.store).await;
    let h = EeRecorder::new(FLUSH)
        .start(
            &ee.state,
            SessionStart {
                audit_id,
                user_id: 1,
                environment_id: 1,
                target_type: "container",
                target_id: "c1".into(),
                container: None,
                command: vec![],
                cols: 80,
                rows: 24,
                started_at: 0,
            },
        )
        .await;
    assert!(h.is_none());
    assert!(db::by_audit(&ee.store, audit_id).await.unwrap().is_none());
}

#[tokio::test]
async fn license_lapse_mid_session_keeps_recording() {
    let ee = licensed(ApiConfig::default()).await;
    let (h, _) = begin(&ee).await;
    h.output(b"before\n");
    let admin = ee.login("admin").await;
    let r = ee
        .send("DELETE", "/api/v1/ee/license", None, Some(&admin))
        .await;
    assert!(r.status.is_success(), "{}", r.text);
    h.output(b"after\n");
    h.end(Some(0));
    let end = end_row(&ee.store).await;
    let session = end["session"].as_i64().unwrap();
    assert_eq!(replayed(&ee.store, session).await, "before\nafter\n");
}

#[tokio::test]
async fn close_interrupted_marks_and_writes_end_row() {
    let ee = licensed(ApiConfig::default()).await;
    let audit_id = start_row(&ee.store).await;
    let session = db::create(
        &ee.store,
        &SessionStart {
            audit_id,
            user_id: 1,
            environment_id: 1,
            target_type: "container",
            target_id: "c1".into(),
            container: None,
            command: vec![],
            cols: 80,
            rows: 24,
            started_at: 0,
        },
    )
    .await
    .unwrap();
    assert_eq!(writer::close_interrupted(&ee.store, None).await.unwrap(), 1);
    let s = db::get(&ee.store, session).await.unwrap().unwrap();
    assert_eq!(s.status.as_deref(), Some("interrupted"));
    assert_eq!(s.transcript_status.as_deref(), Some("interrupted"));
    let end = end_row(&ee.store).await;
    assert_eq!(end["session"], session);
    assert_eq!(end["status"], "interrupted");
    assert_eq!(writer::close_interrupted(&ee.store, None).await.unwrap(), 0);
}

#[tokio::test]
async fn replay_url_uses_public_url() {
    let config = ApiConfig {
        public_url: Some(format!("{PUBLIC_URL}/")),
        ..Default::default()
    };
    let ee = licensed(config).await;
    let (h, _) = begin(&ee).await;
    h.end(None);
    let end = end_row(&ee.store).await;
    assert_eq!(
        end["replay_url"],
        format!("{PUBLIC_URL}/admin/recordings/{}", end["session"])
    );
}

#[tokio::test]
async fn end_on_a_full_channel_keeps_the_exit_code() {
    let ee = licensed(ApiConfig::default()).await;
    let audit_id = start_row(&ee.store).await;
    let (h, rx, dropped) = RecordingHandle::new(1);
    let session = db::create(
        &ee.store,
        &SessionStart {
            audit_id,
            user_id: 1,
            environment_id: 1,
            target_type: "container",
            target_id: "c1".into(),
            container: None,
            command: vec![],
            cols: 80,
            rows: 24,
            started_at: 0,
        },
    )
    .await
    .unwrap();
    h.output(b"bye\n");
    h.end(Some(3));
    drop(h);
    let start = db::get(&ee.store, session).await.unwrap().unwrap();
    writer::run(
        ee.store.clone(),
        None,
        start,
        rx,
        dropped,
        Settings::default(),
        FLUSH,
    )
    .await;
    let end = end_row(&ee.store).await;
    assert_eq!(end["exit_code"], 3);
    assert_eq!(end["status"], "complete", "nothing was lost");
}

#[tokio::test]
async fn user_deleted_mid_session_still_gets_its_summary() {
    let ee = licensed(ApiConfig::default()).await;
    let admin = ee.login("admin").await;
    let uid = ee.user(&admin, "mallory").await.json()["id"]
        .as_i64()
        .unwrap();
    let audit_id = start_row(&ee.store).await;
    let h = EeRecorder::new(FLUSH)
        .start(
            &ee.state,
            SessionStart {
                audit_id,
                user_id: uid,
                environment_id: 1,
                target_type: "container",
                target_id: "c1".into(),
                container: None,
                command: vec!["sh".into()],
                cols: 80,
                rows: 24,
                started_at: fleetops_core::now_unix(),
            },
        )
        .await
        .unwrap();
    h.output(b"$ whoami\nmallory\n");
    ee.store.delete_user(uid).await.unwrap();
    h.output(b"$ exit\n");
    h.end(Some(0));
    let end = end_row(&ee.store).await;
    assert_eq!(end["transcript_status"], "complete");
    let ts = rows(&ee.store, "exec.transcript").await;
    assert_eq!(transcript(&ts), "$ whoami\nmallory\n$ exit\n");
}
