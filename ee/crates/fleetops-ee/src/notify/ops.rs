//! Operations alerts: agents that stay offline, failed scheduled backups,
//! and failed stack deploys. Agents are judged on their live connection;
//! backups and deploys are read from the audit log, from a cursor that
//! starts at its end, so turning this on never replays history.

use super::db::{self, AgentDown};
use super::model::{Message, OpsEvent, Rule, RuleRef};
use fleetops_api::AppState;
use fleetops_core::env::EnvKind;
use fleetops_core::Result;
use fleetops_store::{AuditEntry, EnvironmentRecord};
use serde_json::Value;
use std::collections::HashMap;
use std::str::FromStr;

/// An agent disconnected this long is offline. Shorter outages (a restart,
/// an upgrade, a network blip) stay quiet.
pub const OFFLINE_AFTER: i64 = 300;
/// A git sync that keeps failing is told about at most this often per rule.
pub const REPEAT_AFTER: i64 = 3_600;
/// Audit entries read per batch, and batches per pass.
const BATCH: i64 = 500;
const MAX_BATCHES: usize = 20;

fn rref(r: &Rule) -> RuleRef {
    RuleRef {
        id: r.id,
        name: r.name.clone(),
    }
}

fn text(v: Option<&Value>, key: &str) -> Option<String> {
    v?.get(key)?
        .as_str()
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

/// What one audit entry is to operations alerts: its event, environment,
/// the key repeats are held back on (git syncs only), and the message for
/// a rule.
struct Alert {
    event: OpsEvent,
    env: Option<i64>,
    repeat_key: Option<String>,
    message: Box<dyn Fn(RuleRef) -> Message + Send>,
}

fn classify(e: &AuditEntry, env_names: &HashMap<i64, String>) -> Option<Alert> {
    if e.result != "failure" {
        return None;
    }
    let d = e.detail.as_ref();
    match e.action.as_str() {
        "backup.scheduled" => {
            let (error, target, trigger) =
                (text(d, "error"), text(d, "target"), text(d, "trigger"));
            Some(Alert {
                event: OpsEvent::BackupFailed,
                env: None,
                repeat_key: None,
                message: Box::new(move |rule| Message::BackupFailed {
                    rule,
                    error: error.clone(),
                    target: target.clone(),
                    trigger: trigger.clone(),
                }),
            })
        }
        "stack.deploy" | "stack.rollback" | "stack.git.sync" => {
            let env_id = e.environment_id?;
            let env = env_names
                .get(&env_id)
                .cloned()
                .unwrap_or_else(|| env_id.to_string());
            let stack = e.target_id.clone().unwrap_or_default();
            let action = match e.action.as_str() {
                "stack.rollback" => "rollback",
                "stack.git.sync" => "git sync",
                _ => "deploy",
            }
            .to_string();
            // A failing repository fails every poll: hold repeats back.
            let repeat_key =
                (e.action == "stack.git.sync").then(|| format!("git:{env_id}:{stack}"));
            let error = text(d, "error");
            let revision = d.and_then(|d| d.get("revision")).and_then(Value::as_i64);
            let commit = text(d, "commit");
            let by = text(d, "by").or_else(|| e.username.clone());
            Some(Alert {
                event: OpsEvent::DeployFailed,
                env: Some(env_id),
                repeat_key,
                message: Box::new(move |rule| Message::DeployFailed {
                    rule,
                    env: env.clone(),
                    stack: stack.clone(),
                    action: action.clone(),
                    error: error.clone(),
                    revision,
                    commit: commit.clone(),
                    by: by.clone(),
                }),
            })
        }
        _ => None,
    }
}

/// Reads the audit entries written since the last pass and queues an alert
/// for each failure a rule wants. The cursor moves even with no rules.
pub async fn audit_pass(s: &AppState, rules: &[Rule], now: i64) -> Result<()> {
    let Some(mut cursor) = db::ops_cursor(&s.store).await? else {
        let last = db::last_audit_id(&s.store).await?;
        return db::set_ops_cursor(&s.store, last).await;
    };
    let names: HashMap<i64, String> = s
        .store
        .list_environments()
        .await?
        .into_iter()
        .map(|r| (r.id, r.name))
        .collect();
    for _ in 0..MAX_BATCHES {
        let rows = s.store.audit_range(None, None, cursor, BATCH).await?;
        let Some(last) = rows.last().map(|r| r.id) else {
            break;
        };
        for e in &rows {
            let Some(a) = classify(e, &names) else {
                continue;
            };
            for rule in rules.iter().filter(|r| r.wants(a.event, a.env)) {
                if let Some(k) = &a.repeat_key {
                    if db::ops_sent_since(&s.store, rule.id, k, now - REPEAT_AFTER).await? {
                        continue;
                    }
                }
                let m = (a.message)(rref(rule));
                let keys: Vec<String> = a.repeat_key.iter().cloned().collect();
                db::enqueue_ops(&s.store, rule, &keys, &m, now).await?;
            }
        }
        cursor = last;
        db::set_ops_cursor(&s.store, cursor).await?;
        if (rows.len() as i64) < BATCH {
            break;
        }
    }
    Ok(())
}

/// Whether FleetOps reaches `env` through its agent now. A swarm is reached
/// through a manager: workers alone are not.
pub fn agent_connected(s: &AppState, env: &EnvironmentRecord) -> bool {
    if env.kind == EnvKind::SwarmAgent.as_str() {
        s.agents
            .nodes(env.id)
            .iter()
            .any(|(_, n)| n.info.host.swarm.as_ref().is_some_and(|c| c.manager))
    } else {
        s.agents.get(env.id).is_some()
    }
}

/// Agent environments worth watching: ones whose agent has connected at
/// least once and still holds a key.
async fn watched(s: &AppState) -> Result<Vec<EnvironmentRecord>> {
    let agents: HashMap<i64, _> = s
        .store
        .list_agents()
        .await?
        .into_iter()
        .map(|a| (a.environment_id, a))
        .collect();
    let mut out = Vec::new();
    for env in s.store.list_environments().await? {
        let Ok(kind) = EnvKind::from_str(&env.kind) else {
            continue;
        };
        if !kind.is_agent() {
            continue;
        }
        let ok = if kind == EnvKind::SwarmAgent {
            s.store
                .list_swarm_agents(env.id)
                .await?
                .iter()
                .any(|n| n.last_seen_at.is_some())
        } else {
            agents
                .get(&env.id)
                .is_some_and(|a| a.enrolled && a.last_seen_at.is_some())
        };
        if ok {
            out.push(env);
        }
    }
    Ok(out)
}

/// One look at every watched agent: start the clock on one that dropped,
/// alert on one down for [`OFFLINE_AFTER`] (unless `quiet`: the server has
/// only just started and agents are still coming back), and say so when
/// an alerted one is back.
pub async fn agent_pass(
    s: &AppState,
    rules: &[Rule],
    now: i64,
    quiet: bool,
    connected: &(dyn Fn(&EnvironmentRecord) -> bool + Sync),
) -> Result<()> {
    let envs = watched(s).await?;
    let mut down: HashMap<i64, AgentDown> = db::agents_down(&s.store)
        .await?
        .into_iter()
        .map(|d| (d.env_id, d))
        .collect();
    for env in &envs {
        let was = down.remove(&env.id);
        if connected(env) {
            if let Some(d) = was {
                if d.alerted_at.is_some() {
                    for rule in rules
                        .iter()
                        .filter(|r| r.wants(OpsEvent::AgentOffline, Some(env.id)))
                    {
                        let m = Message::AgentOnline {
                            rule: rref(rule),
                            env: env.name.clone(),
                            down_secs: now - d.down_since,
                        };
                        db::enqueue_ops(&s.store, rule, &[], &m, now).await?;
                    }
                }
                db::clear_agent_down(&s.store, env.id).await?;
            }
            continue;
        }
        let d = match was {
            Some(d) => d,
            None => {
                let d = AgentDown {
                    env_id: env.id,
                    down_since: now,
                    alerted_at: None,
                };
                db::set_agent_down(&s.store, &d).await?;
                d
            }
        };
        if d.alerted_at.is_some() || quiet || now - d.down_since < OFFLINE_AFTER {
            continue;
        }
        let last_seen_at = s
            .store
            .get_agent(env.id)
            .await?
            .and_then(|a| a.last_seen_at);
        let reason = s.agents.offline_reason(env.id);
        for rule in rules
            .iter()
            .filter(|r| r.wants(OpsEvent::AgentOffline, Some(env.id)))
        {
            let m = Message::AgentOffline {
                rule: rref(rule),
                env: env.name.clone(),
                since: d.down_since,
                last_seen_at,
                reason: reason.clone(),
            };
            db::enqueue_ops(&s.store, rule, &[], &m, now).await?;
        }
        // Marked even with no rule that wants it, so a rule made later
        // doesn't get an old outage.
        db::set_agent_down(
            &s.store,
            &AgentDown {
                alerted_at: Some(now),
                ..d
            },
        )
        .await?;
    }
    // No longer watched (deleted, or its key revoked): forget it.
    for d in down.into_values() {
        db::clear_agent_down(&s.store, d.env_id).await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn entry(action: &str, result: &str, detail: Value) -> AuditEntry {
        AuditEntry {
            id: 1,
            ts: 0,
            user_id: Some(1),
            username: Some("ana".into()),
            token_name: None,
            environment_id: Some(7),
            action: action.into(),
            target_type: Some("stack".into()),
            target_id: Some("web".into()),
            result: result.into(),
            detail: Some(detail),
        }
    }

    fn rule() -> RuleRef {
        RuleRef {
            id: 1,
            name: "ops".into(),
        }
    }

    #[test]
    fn only_failures_of_known_actions_alert() {
        let names = HashMap::from([(7, "prod".to_string())]);
        assert!(classify(&entry("stack.deploy", "success", json!({})), &names).is_none());
        assert!(classify(&entry("container.stop", "failure", json!({})), &names).is_none());
        let a = classify(
            &entry(
                "stack.deploy",
                "failure",
                json!({"error": "pull failed", "revision": 4}),
            ),
            &names,
        )
        .unwrap();
        assert_eq!(
            (a.event, a.env, a.repeat_key),
            (OpsEvent::DeployFailed, Some(7), None)
        );
        assert_eq!(
            (a.message)(rule()),
            Message::DeployFailed {
                rule: rule(),
                env: "prod".into(),
                stack: "web".into(),
                action: "deploy".into(),
                error: Some("pull failed".into()),
                revision: Some(4),
                commit: None,
                by: Some("ana".into()),
            }
        );
    }

    #[test]
    fn git_sync_failures_hold_repeats_and_name_git() {
        let names = HashMap::new();
        let a = classify(
            &entry(
                "stack.git.sync",
                "failure",
                json!({"error": "auth", "by": "git"}),
            ),
            &names,
        )
        .unwrap();
        assert_eq!(a.repeat_key.as_deref(), Some("git:7:web"));
        let Message::DeployFailed {
            env, action, by, ..
        } = (a.message)(rule())
        else {
            panic!()
        };
        assert_eq!((env.as_str(), action.as_str()), ("7", "git sync"));
        assert_eq!(by.as_deref(), Some("git"));
    }

    #[test]
    fn backup_failure_is_server_wide() {
        let mut e = entry(
            "backup.scheduled",
            "failure",
            json!({"error": "S3 denied", "target": "s3", "trigger": "schedule"}),
        );
        e.environment_id = None;
        let a = classify(&e, &HashMap::new()).unwrap();
        assert_eq!((a.event, a.env), (OpsEvent::BackupFailed, None));
        assert_eq!(
            (a.message)(rule()).title(),
            "Scheduled backup failed".to_string()
        );
    }
}
