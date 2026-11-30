mod common;

use async_trait::async_trait;
use common::*;
use fleetops_core::env::{EnvKind, Environment};
use fleetops_core::{now_unix, Result};
use fleetops_ee::notify::{
    db::{self as ndb, NewDestination, RuleRow},
    model::{DestinationKind, DestinationSecrets, OpsEvent, RuleKind, SmtpConfig},
    notifier::{Notifier, STARTUP_GRACE},
    ops::{self, OFFLINE_AFTER, REPEAT_AFTER},
    send::Transport,
};
use fleetops_ee::scan::{
    config::Effective,
    inventory::Inventory,
    model::{ImageUse, ScanTarget, Severity},
    runner::Runner,
};
use fleetops_store::NewAudit;
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};

struct NoRunner;
#[async_trait]
impl Runner for NoRunner {
    async fn prepare(&self, _: &Arc<dyn Environment>, _: &str, _: &Effective) -> Result<()> {
        Ok(())
    }
    async fn scan(
        &self,
        _: &Arc<dyn Environment>,
        _: &ScanTarget,
        _: &Effective,
        _: i64,
    ) -> Result<Vec<u8>> {
        Ok(b"{}".to_vec())
    }
    async fn cleanup_orphans(&self, _: &Arc<dyn Environment>) -> Result<()> {
        Ok(())
    }
}
struct NoInventory;
#[async_trait]
impl Inventory for NoInventory {
    async fn uses(&self, _: &Arc<dyn Environment>) -> Result<Vec<ImageUse>> {
        Ok(vec![])
    }
}

#[derive(Default)]
struct FakeTransport {
    posts: Mutex<Vec<(String, Value)>>,
}

#[async_trait]
impl Transport for FakeTransport {
    async fn post_json(&self, url: &str, body: &Value, _h: &[(String, String)]) -> Result<()> {
        self.posts
            .lock()
            .unwrap()
            .push((url.to_string(), body.clone()));
        Ok(())
    }
    async fn send_mail(
        &self,
        _: &SmtpConfig,
        _: &[String],
        _: &str,
        _: &str,
        _: &str,
    ) -> Result<()> {
        Ok(())
    }
}

struct Fx {
    ee: Ee,
    t: Arc<FakeTransport>,
    n: Arc<Notifier>,
    dest: i64,
}

async fn fx() -> Fx {
    let k = key();
    let t = Arc::new(FakeTransport::default());
    let ee = ee_notify_app(
        &k,
        StubEnvs::default(),
        (Arc::new(NoRunner), Arc::new(NoInventory)),
        t.clone(),
    )
    .await;
    let admin = ee.admin().await;
    let r = ee
        .install(&admin, &license(&k, now_unix() + 86_400, None, &[]))
        .await;
    assert!(r.status.is_success(), "{}", r.text);
    let dest = ndb::create_destination(
        &ee.store,
        &NewDestination {
            name: "ops".into(),
            kind: DestinationKind::Slack,
            host: Some("hooks.slack.com".into()),
            recipients: vec![],
            secrets: DestinationSecrets {
                url: Some("https://hooks.slack.com/ops".into()),
                ..Default::default()
            },
        },
        0,
    )
    .await
    .unwrap();
    let n = Notifier::new(Some(t.clone()));
    Fx { ee, t, n, dest }
}

impl Fx {
    async fn rule(&self, name: &str, kind: RuleKind, envs: Vec<i64>, events: Vec<OpsEvent>) {
        ndb::create_rule(
            &self.ee.store,
            &RuleRow {
                name: name.into(),
                enabled: true,
                kind,
                envs,
                min_severity: Severity::Low,
                fixable_only: false,
                running_only: false,
                events,
                destinations: vec![self.dest],
            },
            0,
        )
        .await
        .unwrap();
    }

    /// An agent environment whose agent has enrolled and connected once.
    async fn agent_env(&self, name: &str) -> i64 {
        let s = &self.ee.store;
        let id = s
            .create_agent_environment(
                name,
                EnvKind::DockerAgent,
                &format!("join-{name}"),
                i64::MAX,
                0,
            )
            .await
            .unwrap()
            .id;
        assert!(s
            .enroll_agent(id, &format!("join-{name}"), &format!("key-{name}"), 1)
            .await
            .unwrap());
        s.record_agent_seen(id, 1, Some("1.6.1"), None, None)
            .await
            .unwrap();
        id
    }

    async fn audit(
        &self,
        env: Option<i64>,
        action: &str,
        target: &str,
        result: &str,
        detail: Value,
    ) {
        self.ee
            .store
            .insert_audit(&NewAudit {
                ts: now_unix(),
                user_id: None,
                environment_id: env,
                action,
                target_type: Some("stack"),
                target_id: Some(target),
                result,
                detail: Some(detail),
            })
            .await
            .unwrap();
    }

    async fn rules(&self) -> Vec<fleetops_ee::notify::model::Rule> {
        ndb::list_rules(&self.ee.store).await.unwrap()
    }

    /// Titles of every queued or sent delivery, oldest first.
    async fn titles(&self) -> Vec<String> {
        let mut d = ndb::recent_deliveries(&self.ee.store, 100).await.unwrap();
        d.sort_by_key(|d| d.id);
        d.into_iter().map(|d| d.title).collect()
    }

    async fn agents(&self, now: i64, up: bool) {
        let rules = self.rules().await;
        ops::agent_pass(&self.ee.state, &rules, now, false, &|_| up)
            .await
            .unwrap();
    }
}

#[tokio::test]
async fn agent_offline_alerts_once_after_the_grace_then_back_online() {
    let x = fx().await;
    let env = x.agent_env("edge").await;
    x.rule("ops", RuleKind::Ops, vec![], vec![OpsEvent::AgentOffline])
        .await;
    x.agents(1_000, false).await;
    x.agents(1_000 + OFFLINE_AFTER - 1, false).await;
    assert!(x.titles().await.is_empty(), "a short outage stays quiet");
    x.agents(1_000 + OFFLINE_AFTER, false).await;
    x.agents(1_000 + OFFLINE_AFTER + 60, false).await;
    assert_eq!(x.titles().await, ["Agent offline: edge"], "once");
    x.agents(1_000 + 3_600, true).await;
    assert_eq!(
        x.titles().await,
        [
            "Agent offline: edge",
            "Agent back online: edge (offline 1 h)"
        ]
    );
    assert!(ndb::agents_down(&x.ee.store).await.unwrap().is_empty());
    let _ = env;
}

#[tokio::test]
async fn a_blip_that_reconnects_says_nothing() {
    let x = fx().await;
    x.agent_env("edge").await;
    x.rule("ops", RuleKind::Ops, vec![], vec![OpsEvent::AgentOffline])
        .await;
    x.agents(1_000, false).await;
    x.agents(1_100, true).await;
    x.agents(1_000 + OFFLINE_AFTER * 2, true).await;
    assert!(x.titles().await.is_empty());
}

#[tokio::test]
async fn agent_alerts_follow_rule_scope_and_events() {
    let x = fx().await;
    let edge = x.agent_env("edge").await;
    let core = x.agent_env("core").await;
    x.rule(
        "edge only",
        RuleKind::Ops,
        vec![edge],
        vec![OpsEvent::AgentOffline],
    )
    .await;
    x.rule(
        "deploys",
        RuleKind::Ops,
        vec![],
        vec![OpsEvent::DeployFailed],
    )
    .await;
    x.rule("cves", RuleKind::Cve, vec![], vec![]).await;
    x.agents(0, false).await;
    x.agents(OFFLINE_AFTER, false).await;
    assert_eq!(x.titles().await, ["Agent offline: edge"]);
    let _ = core;
}

#[tokio::test]
async fn unenrolled_agents_are_not_watched() {
    let x = fx().await;
    x.ee.store
        .create_agent_environment("new", EnvKind::DockerAgent, "join", i64::MAX, 0)
        .await
        .unwrap();
    x.rule("ops", RuleKind::Ops, vec![], vec![OpsEvent::AgentOffline])
        .await;
    x.agents(0, false).await;
    x.agents(OFFLINE_AFTER * 2, false).await;
    assert!(x.titles().await.is_empty());
}

#[tokio::test]
async fn notifier_waits_out_startup_then_sends_offline() {
    let x = fx().await;
    x.agent_env("edge").await;
    x.rule("ops", RuleKind::Ops, vec![], vec![OpsEvent::AgentOffline])
        .await;
    // Down since before this server started.
    ndb::set_agent_down(
        &x.ee.store,
        &ndb::AgentDown {
            env_id: x.ee.store.list_agents().await.unwrap()[0].environment_id,
            down_since: 0,
            alerted_at: None,
        },
    )
    .await
    .unwrap();
    x.n.tick(&x.ee.state, 10_000).await;
    assert!(
        x.t.posts.lock().unwrap().is_empty(),
        "agents get time to reconnect"
    );
    x.n.tick(&x.ee.state, 10_000 + STARTUP_GRACE).await;
    let posts = x.t.posts.lock().unwrap().clone();
    assert_eq!(posts.len(), 1);
    assert_eq!(posts[0].1["text"], "Agent offline: edge");
}

#[tokio::test]
async fn audit_failures_alert_from_when_it_started() {
    let x = fx().await;
    let prod = x.ee.env("prod", "docker-local").await;
    let dev = x.ee.env("dev", "docker-local").await;
    x.rule(
        "prod ops",
        RuleKind::Ops,
        vec![prod],
        vec![OpsEvent::DeployFailed, OpsEvent::BackupFailed],
    )
    .await;
    x.rule("cves", RuleKind::Cve, vec![], vec![]).await;
    // Before the first pass: history, never sent.
    x.audit(Some(prod), "stack.deploy", "old", "failure", json!({}))
        .await;
    let rules = x.rules().await;
    ops::audit_pass(&x.ee.state, &rules, 100).await.unwrap();

    x.audit(Some(prod), "stack.deploy", "web", "success", json!({}))
        .await;
    x.audit(
        Some(prod),
        "stack.deploy",
        "web",
        "failure",
        json!({"error": "pull failed"}),
    )
    .await;
    x.audit(Some(dev), "stack.deploy", "web", "failure", json!({}))
        .await;
    x.audit(Some(prod), "stack.rollback", "api", "failure", json!({}))
        .await;
    x.audit(
        None,
        "backup.scheduled",
        "b.tar",
        "failure",
        json!({"error": "S3 denied"}),
    )
    .await;
    x.audit(None, "backup.scheduled", "c.tar", "skipped", json!({}))
        .await;
    ops::audit_pass(&x.ee.state, &rules, 200).await.unwrap();
    assert_eq!(
        x.titles().await,
        [
            "Deploy failed: web on prod",
            "Rollback failed: api on prod",
            "Scheduled backup failed",
        ]
    );
    // Read once.
    ops::audit_pass(&x.ee.state, &rules, 300).await.unwrap();
    assert_eq!(x.titles().await.len(), 3);
}

#[tokio::test]
async fn failing_git_sync_is_one_message_an_hour() {
    let x = fx().await;
    let prod = x.ee.env("prod", "docker-local").await;
    x.rule("ops", RuleKind::Ops, vec![], vec![OpsEvent::DeployFailed])
        .await;
    let rules = x.rules().await;
    ops::audit_pass(&x.ee.state, &rules, 0).await.unwrap();
    let detail = json!({"error": "authentication failed", "by": "git"});
    let sync = || {
        x.audit(
            Some(prod),
            "stack.git.sync",
            "web",
            "failure",
            detail.clone(),
        )
    };
    sync().await;
    ops::audit_pass(&x.ee.state, &rules, 1_000).await.unwrap();
    sync().await;
    ops::audit_pass(&x.ee.state, &rules, 1_000 + 300)
        .await
        .unwrap();
    assert_eq!(x.titles().await, ["Git sync failed: web on prod"]);
    sync().await;
    ops::audit_pass(&x.ee.state, &rules, 1_000 + REPEAT_AFTER)
        .await
        .unwrap();
    assert_eq!(x.titles().await.len(), 2);
}

#[tokio::test]
async fn delivered_ops_message_reaches_slack_and_webhook_format() {
    let x = fx().await;
    let prod = x.ee.env("prod", "docker-local").await;
    x.rule("ops", RuleKind::Ops, vec![], vec![OpsEvent::DeployFailed])
        .await;
    x.n.tick(&x.ee.state, 0).await; // starts the cursor
    x.audit(
        Some(prod),
        "stack.deploy",
        "web",
        "failure",
        json!({"error": "boom", "revision": 3}),
    )
    .await;
    x.n.tick(&x.ee.state, 15).await;
    let posts = x.t.posts.lock().unwrap().clone();
    assert_eq!(posts.len(), 1);
    assert_eq!(posts[0].1["text"], "Deploy failed: web on prod");
    let section = posts[0].1["blocks"][1]["text"]["text"].as_str().unwrap();
    assert!(section.contains("Error: boom"), "{section}");
    assert!(section.contains("Revision: 3"), "{section}");
}
