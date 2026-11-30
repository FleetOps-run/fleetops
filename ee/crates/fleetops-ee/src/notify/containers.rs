//! Container alerts: once a minute, every environment some rule watches is
//! listed, and containers or pods that started failing since the last look
//! are sent. The first look after a start is the existing state: recorded,
//! not sent.

use super::db;
use super::model::{ContainerLine, Message, OpsEvent, Rule, RuleRef, LIST_MAX};
use crate::scan::inventory::is_scanner;
use async_trait::async_trait;
use fleetops_api::AppState;
use fleetops_core::docker::{ContainerSummary, DockerOps};
use fleetops_core::env::{EnvKind, Environment};
use fleetops_core::kube::KubeKind;
use fleetops_core::{Error, Result};
use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// How often each watched environment is listed.
pub const POLL_SECS: i64 = 60;
/// A container or workload is told about at most this often per rule.
pub const REPEAT_AFTER: i64 = 3_600;
/// A failure this soon after someone stopped, restarted or redeployed it in
/// FleetOps is theirs, not a crash.
pub const ACTION_GRACE: i64 = 2 * POLL_SECS + 30;
/// One environment's listing may take this long.
const LIST_TIMEOUT: Duration = Duration::from_secs(20);
/// Environments listed at once.
const PARALLEL: usize = 4;

/// Pod reasons that mean a pod is failing.
const BAD_POD: &[&str] = &[
    "CrashLoopBackOff",
    "OOMKilled",
    "Error",
    "ImagePullBackOff",
    "ErrImagePull",
    "CreateContainerConfigError",
    "CreateContainerError",
    "RunContainerError",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum State {
    Running,
    Unhealthy,
    Restarting(Option<i64>),
    Exited(Option<i64>),
    /// A pod's waiting or terminated reason from [`BAD_POD`].
    Bad(String),
    /// Created, paused, completed, pending...
    Other,
}

/// One container or pod as listed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Observed {
    /// Unique in its environment: `<node>/<id>`, or `<namespace>/<pod>`.
    pub key: String,
    /// What repeats are held back on: a service, compose service or
    /// workload, so a crash loop that recreates containers is one alert.
    pub group: String,
    pub name: String,
    pub node: Option<String>,
    pub image: Option<String>,
    /// The container id, for matching what someone did in FleetOps.
    pub id: Option<String>,
    /// Its compose project (a FleetOps stack), when it has one.
    pub project: Option<String>,
    pub state: State,
}

/// Lists an environment's containers or pods; faked in tests.
#[async_trait]
pub trait ContainerSource: Send + Sync {
    async fn list(&self, env: &Arc<dyn Environment>) -> Result<Vec<Observed>>;
}

/// `Exited (137) 2 minutes ago` → 137.
fn code_in(status: &str) -> Option<i64> {
    let s = status.split_once('(')?.1;
    s.split_once(')')?.0.trim().parse().ok()
}

pub fn docker_state(c: &ContainerSummary) -> State {
    match c.state.as_str() {
        "running" if c.status.contains("(unhealthy)") => State::Unhealthy,
        "running" => State::Running,
        "restarting" => State::Restarting(code_in(&c.status)),
        "exited" | "dead" => State::Exited(code_in(&c.status)),
        _ => State::Other,
    }
}

pub fn docker_observed(node: &str, containers: &[ContainerSummary]) -> Vec<Observed> {
    containers
        .iter()
        .filter(|c| !is_scanner(c))
        .map(|c| {
            let name = c.name.trim_start_matches('/').to_string();
            let group = c
                .labels
                .get("com.docker.swarm.service.name")
                .cloned()
                .or_else(|| {
                    Some(format!(
                        "{}/{}",
                        c.compose_project.as_ref()?,
                        c.compose_service.as_ref()?
                    ))
                })
                .unwrap_or_else(|| name.clone());
            Observed {
                key: format!("{node}/{}", c.id),
                group,
                name,
                node: (!node.is_empty()).then(|| node.to_string()),
                image: Some(c.image.clone()),
                id: Some(c.id.clone()),
                project: c.compose_project.clone(),
                state: docker_state(c),
            }
        })
        .collect()
}

/// `web-7d4b9c8f6d-x2k9p` → `web`: the pod's workload, near enough.
pub fn workload_of(pod: &str) -> &str {
    let hashy = |s: &str, lens: &[usize]| {
        lens.contains(&s.len())
            && s.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
    };
    let mut name = pod;
    if let Some((rest, last)) = name.rsplit_once('-') {
        if hashy(last, &[5]) {
            name = rest;
            if let Some((rest, rs)) = name.rsplit_once('-') {
                if hashy(rs, &[8, 9, 10]) {
                    name = rest;
                }
            }
        } else if last.bytes().all(|b| b.is_ascii_digit()) && !last.is_empty() {
            // A StatefulSet's ordinal.
            name = rest;
        }
    }
    name
}

/// Reads environments through their Docker, Swarm and Kubernetes APIs.
pub struct LiveSource;

async fn docker_list(node: &str, d: &dyn DockerOps) -> Result<Vec<Observed>> {
    Ok(docker_observed(node, &d.list_containers().await?))
}

#[async_trait]
impl ContainerSource for LiveSource {
    async fn list(&self, env: &Arc<dyn Environment>) -> Result<Vec<Observed>> {
        match env.kind() {
            k if k.is_kube() => {
                let kube = env
                    .kube()
                    .ok_or_else(|| Error::Invalid("not a Kubernetes environment".into()))?;
                let list = kube.list(KubeKind::Pods, None).await?;
                Ok(list
                    .rows
                    .into_iter()
                    .map(|r| {
                        let ns = r.namespace.unwrap_or_default();
                        let state = if BAD_POD.contains(&r.status.as_str()) {
                            State::Bad(r.status.clone())
                        } else if r.status == "Running" {
                            State::Running
                        } else {
                            State::Other
                        };
                        Observed {
                            key: format!("{ns}/{}", r.name),
                            group: format!("{ns}/{}", workload_of(&r.name)),
                            name: format!("{ns}/{}", r.name),
                            node: r.columns.get("node").filter(|n| !n.is_empty()).cloned(),
                            image: None,
                            id: None,
                            project: None,
                            state,
                        }
                    })
                    .collect())
            }
            EnvKind::SwarmAgent => {
                let swarm = env
                    .swarm()
                    .ok_or_else(|| Error::Invalid("not a swarm".into()))?;
                let mut out = Vec::new();
                for n in swarm.nodes().await? {
                    let Some(d) = env.node(&n.id) else { continue };
                    // An unreachable node is the agent alert's business.
                    if let Ok(o) = docker_list(&n.hostname, d.as_ref()).await {
                        out.extend(o);
                    }
                }
                Ok(out)
            }
            _ => {
                let d = env
                    .docker()
                    .ok_or_else(|| Error::Invalid("not a Docker environment".into()))?;
                docker_list("", d.as_ref()).await
            }
        }
    }
}

/// What is wrong with `now`, given how it was (`None`: not seen before,
/// taken as running). `None` when nothing new is wrong.
pub fn problem(before: Option<&State>, now: &State) -> Option<String> {
    let before = before.unwrap_or(&State::Running);
    match now {
        State::Exited(code) if matches!(before, State::Running | State::Unhealthy) => {
            match code {
                // A clean exit, or one that honoured SIGTERM: a stop.
                Some(0) | Some(143) => None,
                Some(137) => Some("killed (exit 137: out of memory, or killed)".into()),
                Some(c) => Some(format!("exited with code {c}")),
                None => Some("exited".into()),
            }
        }
        State::Restarting(code) if !matches!(before, State::Restarting(_)) => Some(match code {
            Some(c) => format!("restarting (exit {c})"),
            None => "restarting".into(),
        }),
        State::Unhealthy if *before != State::Unhealthy => Some("unhealthy".into()),
        State::Bad(r) if !matches!(before, State::Bad(b) if b == r) => Some(r.clone()),
        _ => None,
    }
}

/// One failure found on a look.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Failure {
    pub group: String,
    pub line: ContainerLine,
    pub id: Option<String>,
    pub project: Option<String>,
}

/// Compares one look with the last: the failures, newest state recorded
/// in `seen`. With no last look, everything is recorded and nothing sent.
pub fn compare(
    seen: Option<&HashMap<String, State>>,
    now: &[Observed],
) -> (HashMap<String, State>, Vec<Failure>) {
    let mut next = HashMap::with_capacity(now.len());
    let mut out = Vec::new();
    for o in now {
        if let Some(prev) = seen {
            if let Some(p) = problem(prev.get(&o.key), &o.state) {
                out.push(Failure {
                    group: o.group.clone(),
                    line: ContainerLine {
                        name: o.name.clone(),
                        node: o.node.clone(),
                        image: o.image.clone(),
                        problem: p,
                    },
                    id: o.id.clone(),
                    project: o.project.clone(),
                });
            }
        }
        next.insert(o.key.clone(), o.state.clone());
    }
    out.sort_by(|a, b| a.line.name.cmp(&b.line.name));
    (next, out)
}

/// Whether someone did something in FleetOps that explains `f`: acted on
/// the container, or deployed its stack.
fn explained(f: &Failure, recent: &[(String, String)]) -> bool {
    recent.iter().any(|(action, target)| {
        if action.starts_with("container.") {
            let by_id =
                f.id.as_deref()
                    .is_some_and(|id| target.len() >= 12 && id.starts_with(target.as_str()));
            by_id || *target == f.line.name
        } else if action.starts_with("stack.") {
            f.project.as_deref() == Some(target.as_str())
        } else {
            false
        }
    })
}

async fn list_one(
    source: &dyn ContainerSource,
    e: &Arc<dyn Environment>,
) -> (Arc<dyn Environment>, Result<Vec<Observed>>) {
    let r = match tokio::time::timeout(LIST_TIMEOUT, source.list(e)).await {
        Ok(r) => r,
        Err(_) => Err(Error::Internal("listing timed out".into())),
    };
    (e.clone(), r)
}

/// The last look at each environment, kept in memory: a restart starts over
/// with a silent first look.
#[derive(Default)]
pub struct Watch {
    seen: Mutex<HashMap<i64, Look>>,
}

/// When an environment was last looked at, and each object's state then.
type Look = (i64, HashMap<String, State>);

impl Watch {
    /// Lists every environment a rule watches for failing containers whose
    /// last look is [`POLL_SECS`] old, and queues what started failing.
    pub async fn pass(
        &self,
        s: &AppState,
        rules: &[Rule],
        now: i64,
        source: &dyn ContainerSource,
    ) -> Result<()> {
        let envs: Vec<Arc<dyn Environment>> = s
            .store
            .list_environments()
            .await?
            .into_iter()
            .filter(|e| {
                rules
                    .iter()
                    .any(|r| r.wants(OpsEvent::ContainerFailed, Some(e.id)))
            })
            .filter_map(|e| s.envs.get_by_id(e.id))
            .collect();
        {
            // Forget environments no rule watches any more.
            let mut seen = self.seen.lock().unwrap();
            seen.retain(|id, _| envs.iter().any(|e| e.id() == *id));
        }
        let due: Vec<Arc<dyn Environment>> = {
            let seen = self.seen.lock().unwrap();
            envs.into_iter()
                .filter(|e| {
                    seen.get(&e.id())
                        .is_none_or(|(at, _)| now - at >= POLL_SECS)
                })
                .collect()
        };
        let mut looks = Vec::with_capacity(due.len());
        for chunk in due.chunks(PARALLEL) {
            looks.extend(
                futures_util::future::join_all(chunk.iter().map(|e| list_one(source, e))).await,
            );
        }
        for (env, listed) in looks {
            let Ok(listed) = listed else {
                // Unreachable: keep the last look, try again next time.
                continue;
            };
            let failures = {
                let mut seen = self.seen.lock().unwrap();
                let (next, failures) = compare(seen.get(&env.id()).map(|(_, m)| m), &listed);
                seen.insert(env.id(), (now, next));
                failures
            };
            if failures.is_empty() {
                continue;
            }
            let recent: Vec<(String, String)> = s
                .store
                .audit_range(Some(now - ACTION_GRACE), None, 0, 1_000)
                .await?
                .into_iter()
                .filter(|a| a.environment_id == Some(env.id()))
                .filter_map(|a| Some((a.action, a.target_id?)))
                .collect();
            let failures: Vec<Failure> = failures
                .into_iter()
                .filter(|f| !explained(f, &recent))
                .collect();
            for rule in rules
                .iter()
                .filter(|r| r.wants(OpsEvent::ContainerFailed, Some(env.id())))
            {
                let mut fresh: BTreeMap<String, Vec<ContainerLine>> = BTreeMap::new();
                for f in &failures {
                    let key = format!("ctr:{}:{}", env.id(), f.group);
                    if !fresh.contains_key(&key)
                        && db::ops_sent_since(&s.store, rule.id, &key, now - REPEAT_AFTER).await?
                    {
                        continue;
                    }
                    fresh.entry(key).or_default().push(f.line.clone());
                }
                if fresh.is_empty() {
                    continue;
                }
                let keys: Vec<String> = fresh.keys().cloned().collect();
                let mut items: Vec<ContainerLine> = fresh.into_values().flatten().collect();
                items.sort_by(|a, b| a.name.cmp(&b.name));
                let more = items.len().saturating_sub(LIST_MAX) as u32;
                items.truncate(LIST_MAX);
                let m = Message::ContainerFailed {
                    rule: RuleRef {
                        id: rule.id,
                        name: rule.name.clone(),
                    },
                    env: env.name().to_string(),
                    kube: env.kind().is_kube(),
                    items,
                    more,
                };
                db::enqueue_ops(&s.store, rule, &keys, &m, now).await?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn summary(name: &str, state: &str, status: &str) -> ContainerSummary {
        ContainerSummary {
            id: format!("{name}0123456789abcdef"),
            name: format!("/{name}"),
            image: "app:1".into(),
            image_id: "sha256:x".into(),
            state: state.into(),
            status: status.into(),
            created: 0,
            ports: vec![],
            labels: Default::default(),
            compose_project: None,
            compose_service: None,
            volumes: vec![],
        }
    }

    #[test]
    fn docker_states_come_from_state_and_status() {
        let st = |s, t| docker_state(&summary("a", s, t));
        assert_eq!(st("running", "Up 3 minutes"), State::Running);
        assert_eq!(st("running", "Up 3 minutes (unhealthy)"), State::Unhealthy);
        assert_eq!(
            st("restarting", "Restarting (1) 4 seconds ago"),
            State::Restarting(Some(1))
        );
        assert_eq!(
            st("exited", "Exited (137) 2 minutes ago"),
            State::Exited(Some(137))
        );
        assert_eq!(st("created", "Created"), State::Other);
    }

    #[test]
    fn only_new_trouble_is_a_problem() {
        let r = State::Running;
        assert_eq!(
            problem(Some(&r), &State::Exited(Some(1))).unwrap(),
            "exited with code 1"
        );
        assert!(
            problem(Some(&r), &State::Exited(Some(0))).is_none(),
            "clean stop"
        );
        assert!(
            problem(Some(&r), &State::Exited(Some(143))).is_none(),
            "SIGTERM stop"
        );
        assert!(
            problem(Some(&State::Other), &State::Exited(Some(1))).is_none(),
            "wasn't running"
        );
        assert!(problem(Some(&State::Exited(Some(1))), &State::Exited(Some(1))).is_none());
        assert!(problem(
            Some(&State::Restarting(Some(1))),
            &State::Restarting(Some(1))
        )
        .is_none());
        assert_eq!(
            problem(None, &State::Restarting(None)).unwrap(),
            "restarting",
            "new and looping"
        );
        assert_eq!(problem(Some(&r), &State::Unhealthy).unwrap(), "unhealthy");
        let crash = State::Bad("CrashLoopBackOff".into());
        assert_eq!(problem(Some(&r), &crash).unwrap(), "CrashLoopBackOff");
        assert!(problem(Some(&crash), &crash).is_none());
        assert_eq!(
            problem(Some(&crash), &State::Bad("OOMKilled".into())).unwrap(),
            "OOMKilled"
        );
    }

    #[test]
    fn first_look_records_without_sending() {
        let o = docker_observed("", &[summary("web", "restarting", "Restarting (1)")]);
        let (seen, f) = compare(None, &o);
        assert!(f.is_empty());
        let (_, f) = compare(Some(&seen), &o);
        assert!(f.is_empty(), "still the same loop");
        let mut prev = seen;
        prev.clear();
        let (_, f) = compare(Some(&prev), &o);
        assert_eq!(
            f[0].line.problem, "restarting (exit 1)",
            "new since the last look"
        );
    }

    #[test]
    fn groups_follow_service_then_compose_then_name() {
        let mut a = summary("web.1.abc", "running", "Up");
        a.labels
            .insert("com.docker.swarm.service.name".into(), "shop_web".into());
        let mut b = summary("shop-api-1", "running", "Up");
        b.compose_project = Some("shop".into());
        b.compose_service = Some("api".into());
        let c = summary("solo", "running", "Up");
        let o = docker_observed("n1", &[a, b, c]);
        let g: Vec<&str> = o.iter().map(|o| o.group.as_str()).collect();
        assert_eq!(g, ["shop_web", "shop/api", "solo"]);
        assert_eq!(o[0].node.as_deref(), Some("n1"));
        assert_eq!(o[2].name, "solo");
    }

    #[test]
    fn pod_names_map_to_their_workload() {
        assert_eq!(workload_of("web-7d4b9c8f6d-x2k9p"), "web");
        assert_eq!(workload_of("agent-x2k9p"), "agent");
        assert_eq!(workload_of("db-0"), "db");
        assert_eq!(workload_of("standalone"), "standalone");
        assert_eq!(workload_of("my-app"), "my-app");
    }

    #[test]
    fn what_someone_did_explains_a_failure() {
        let f = Failure {
            group: "shop/api".into(),
            line: ContainerLine {
                name: "shop-api-1".into(),
                node: None,
                image: None,
                problem: "killed".into(),
            },
            id: Some("0123456789abcdef0123".into()),
            project: Some("shop".into()),
        };
        let r = |a: &str, t: &str| vec![(a.to_string(), t.to_string())];
        assert!(explained(&f, &r("container.stop", "0123456789ab")));
        assert!(explained(&f, &r("container.kill", "shop-api-1")));
        assert!(explained(&f, &r("stack.deploy", "shop")));
        assert!(!explained(&f, &r("stack.deploy", "other")));
        assert!(
            !explained(&f, &r("container.stop", "0123")),
            "too short to match an id"
        );
        assert!(!explained(&f, &r("image.pull", "shop-api-1")));
    }
}
