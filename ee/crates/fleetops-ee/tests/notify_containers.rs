mod common;

use async_trait::async_trait;
use common::*;
use fleetops_core::env::Environment;
use fleetops_core::{now_unix, Result};
use fleetops_ee::notify::{
    containers::{ContainerSource, Observed, State, Watch, POLL_SECS},
    db::{self as ndb, NewDestination, RuleRow},
    model::{DestinationKind, DestinationSecrets, OpsEvent, RuleKind, SmtpConfig},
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
    Fx { ee, dest }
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
}

#[derive(Default)]
struct FakeSource {
    now: Mutex<Vec<Observed>>,
    calls: Mutex<Vec<String>>,
}

#[async_trait]
impl ContainerSource for FakeSource {
    async fn list(&self, env: &Arc<dyn Environment>) -> Result<Vec<Observed>> {
        self.calls.lock().unwrap().push(env.name().to_string());
        Ok(self.now.lock().unwrap().clone())
    }
}

fn ctr(name: &str, project: Option<&str>, state: State) -> Observed {
    Observed {
        key: format!("/{name}-id"),
        group: project.map_or(name.to_string(), |p| format!("{p}/{name}")),
        name: name.into(),
        node: None,
        image: Some("app:1".into()),
        id: Some(format!("{name}-id-0123456789")),
        project: project.map(Into::into),
        state,
    }
}

struct Cx {
    x: Fx,
    src: FakeSource,
    w: Watch,
    t0: i64,
    step: Mutex<i64>,
}

/// A rule on prod, or with `all`, on every environment (prod and dev).
async fn cx(all: bool) -> Cx {
    let x = fx().await;
    let prod = x.ee.env("prod", "docker-local").await;
    x.ee.env("dev", "docker-local").await;
    let envs = if all { vec![] } else { vec![prod] };
    x.rule("ops", RuleKind::Ops, envs, vec![OpsEvent::ContainerFailed])
        .await;
    Cx {
        x,
        src: FakeSource::default(),
        w: Watch::default(),
        t0: now_unix(),
        step: Mutex::new(0),
    }
}

impl Cx {
    fn set(&self, v: Vec<Observed>) {
        *self.src.now.lock().unwrap() = v;
    }
    /// One look, a poll interval after the last.
    async fn look(&self) {
        let n = {
            let mut s = self.step.lock().unwrap();
            *s += 1;
            *s
        };
        let rules = self.x.rules().await;
        self.w
            .pass(&self.x.ee.state, &rules, self.t0 + n * POLL_SECS, &self.src)
            .await
            .unwrap();
    }
}

#[tokio::test]
async fn first_look_is_silent_then_a_crash_alerts_once() {
    let c = cx(false).await;
    c.set(vec![
        ctr("web", None, State::Running),
        ctr("old", None, State::Restarting(Some(1))),
    ]);
    c.look().await;
    assert!(c.x.titles().await.is_empty(), "the existing state");
    c.set(vec![
        ctr("web", None, State::Exited(Some(1))),
        ctr("old", None, State::Restarting(Some(1))),
    ]);
    c.look().await;
    assert_eq!(
        c.x.titles().await,
        ["Container failing on prod: web — exited with code 1"]
    );
    // Restarted and crashed again within the hour: held back.
    c.set(vec![ctr("web", None, State::Running)]);
    c.look().await;
    c.set(vec![ctr("web", None, State::Exited(Some(1)))]);
    c.look().await;
    assert_eq!(c.x.titles().await.len(), 1);
}

#[tokio::test]
async fn failures_in_one_look_are_one_message() {
    let c = cx(false).await;
    c.set(vec![
        ctr("a", None, State::Running),
        ctr("b", None, State::Running),
    ]);
    c.look().await;
    c.set(vec![
        ctr("a", None, State::Unhealthy),
        ctr("b", None, State::Restarting(Some(2))),
    ]);
    c.look().await;
    assert_eq!(c.x.titles().await, ["2 containers failing on prod"]);
}

#[tokio::test]
async fn a_stop_or_deploy_in_fleetops_is_not_a_crash() {
    let c = cx(false).await;
    c.set(vec![
        ctr("api", Some("shop"), State::Running),
        ctr("db", None, State::Running),
    ]);
    c.look().await;
    let prod = Some(c.x.ee.store.list_environments().await.unwrap()[0].id);
    c.x.audit(prod, "stack.deploy", "shop", "success", json!({}))
        .await;
    c.x.audit(prod, "container.kill", "db", "success", json!({}))
        .await;
    c.set(vec![
        ctr("api", Some("shop"), State::Exited(Some(137))),
        ctr("db", None, State::Exited(Some(137))),
    ]);
    c.look().await;
    assert!(c.x.titles().await.is_empty());
}

#[tokio::test]
async fn only_environments_a_rule_watches_are_listed() {
    let c = cx(false).await;
    c.look().await;
    c.look().await;
    assert_eq!(*c.src.calls.lock().unwrap(), ["prod", "prod"]);
}

#[tokio::test]
async fn listed_once_a_minute() {
    let c = cx(true).await;
    let rules = c.x.rules().await;
    let t = c.t0;
    for at in [t, t + 15, t + 30, t + POLL_SECS] {
        c.w.pass(&c.x.ee.state, &rules, at, &c.src).await.unwrap();
    }
    // Two environments, twice each.
    assert_eq!(c.src.calls.lock().unwrap().len(), 4);
}
