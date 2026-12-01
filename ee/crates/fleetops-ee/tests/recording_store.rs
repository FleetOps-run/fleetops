use fleetops_api::recording::SessionStart;
use fleetops_ee::recording::{db, Settings};
use fleetops_store::{NewAudit, Store};
use futures_util::TryStreamExt;

async fn store() -> Store {
    let s = Store::in_memory().await.unwrap();
    fleetops_ee::db::migrate(s.pool()).await.unwrap();
    s
}

async fn start_row(s: &Store, ts: i64) -> i64 {
    s.insert_audit(&NewAudit {
        ts,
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

fn start(audit_id: i64, started_at: i64) -> SessionStart {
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
        started_at,
    }
}

#[tokio::test]
async fn create_append_finish_roundtrip() {
    let s = store().await;
    let a = start_row(&s, 100).await;
    let id = db::create(&s, &start(a, 100)).await.unwrap();
    db::append_chunk(&s, id, 0, "[0.1,\"o\",\"a\"]", 1, 1)
        .await
        .unwrap();
    db::append_chunk(&s, id, 1, "[0.2,\"o\",\"b\"]", 2, 3)
        .await
        .unwrap();
    db::finish(&s, id, 110, Some(0), "complete", "complete")
        .await
        .unwrap();

    let got = db::get(&s, id).await.unwrap().unwrap();
    assert_eq!(got.audit_id, a);
    assert_eq!(got.command, vec!["sh".to_string()]);
    assert_eq!((got.out_bytes, got.text_bytes, got.chunks), (3, 4, 2));
    assert_eq!((got.ended_at, got.exit_code), (Some(110), Some(0)));
    assert_eq!(got.status.as_deref(), Some("complete"));
    assert_eq!(got.transcript_status.as_deref(), Some("complete"));
    assert_eq!(db::by_audit(&s, a).await.unwrap().unwrap().id, id);
    assert!(db::open_sessions(&s).await.unwrap().is_empty());

    let chunks: Vec<String> = db::chunks(&s, id).try_collect().await.unwrap();
    assert_eq!(chunks, vec!["[0.1,\"o\",\"a\"]", "[0.2,\"o\",\"b\"]"]);
}

#[tokio::test]
async fn open_sessions_lists_unfinished() {
    let s = store().await;
    let a = start_row(&s, 100).await;
    let id = db::create(&s, &start(a, 100)).await.unwrap();
    let open = db::open_sessions(&s).await.unwrap();
    assert_eq!(open.iter().map(|x| x.id).collect::<Vec<_>>(), vec![id]);
}

#[tokio::test]
async fn pruning_start_audit_row_cascades() {
    let s = store().await;
    let a = start_row(&s, 100).await;
    let id = db::create(&s, &start(a, 100)).await.unwrap();
    db::append_chunk(&s, id, 0, "x", 1, 1).await.unwrap();
    s.prune_audit(200).await.unwrap();
    for (table, q) in [
        ("ee_exec_sessions", "SELECT COUNT(*) FROM ee_exec_sessions"),
        ("ee_exec_chunks", "SELECT COUNT(*) FROM ee_exec_chunks"),
    ] {
        let n: i64 = sqlx::query_scalar(q).fetch_one(s.pool()).await.unwrap();
        assert_eq!(n, 0, "{table}");
    }
}

#[tokio::test]
async fn settings_default_and_save() {
    let s = store().await;
    let d = Settings::load(&s).await.unwrap();
    assert_eq!(d.max_bytes, 52_428_800);
    assert_eq!(d.transcript_max_bytes, 209_715_200);
    let n = Settings {
        max_bytes: 1 << 20,
        transcript_max_bytes: 2 << 20,
    };
    n.save(&s).await.unwrap();
    assert_eq!(Settings::load(&s).await.unwrap(), n);
}
