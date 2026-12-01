//! `GET /metrics` in the Prometheus text format, for scraping with a
//! bearer token (`FLEETOPS_METRICS_TOKEN`); without one the endpoint is
//! not served. A scrape reads counters and what the server already holds;
//! it never calls Docker or Kubernetes.

use crate::auth::token::constant_time_eq;
use crate::AppState;
use async_trait::async_trait;
use axum::{
    extract::{MatchedPath, Request, State},
    http::{header, HeaderMap, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
};
use fleetops_core::edition::Edition;
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

/// Request duration buckets, in seconds.
pub const BUCKETS: [f64; 11] = [
    0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0,
];

#[derive(Default, Clone)]
struct Series {
    count: u64,
    sum: f64,
    /// Cumulative, one per [`BUCKETS`].
    buckets: [u64; BUCKETS.len()],
}

/// (method, route, status class).
type Key = (String, String, &'static str);

/// What the server counts as it runs.
pub struct Metrics {
    started: Instant,
    http: Mutex<BTreeMap<Key, Series>>,
    websockets: AtomicI64,
}

impl Default for Metrics {
    fn default() -> Self {
        Metrics {
            started: Instant::now(),
            http: Mutex::default(),
            websockets: AtomicI64::new(0),
        }
    }
}

fn class(status: u16) -> &'static str {
    match status {
        100..=199 => "1xx",
        200..=299 => "2xx",
        300..=399 => "3xx",
        400..=499 => "4xx",
        _ => "5xx",
    }
}

/// Counts one open websocket until dropped.
pub struct WebsocketGuard(Arc<Metrics>);

impl Drop for WebsocketGuard {
    fn drop(&mut self) {
        self.0.websockets.fetch_sub(1, Ordering::Relaxed);
    }
}

impl Metrics {
    /// Records one API request. `route` is the matched route template, so
    /// there is one series per route, not per URL.
    pub fn observe(&self, method: &str, route: &str, status: u16, secs: f64) {
        let mut http = self.http.lock().unwrap();
        let s = http
            .entry((method.to_string(), route.to_string(), class(status)))
            .or_default();
        s.count += 1;
        s.sum += secs;
        for (i, b) in BUCKETS.iter().enumerate() {
            if secs <= *b {
                s.buckets[i] += 1;
            }
        }
    }

    pub fn websocket(self: &Arc<Self>) -> WebsocketGuard {
        self.websockets.fetch_add(1, Ordering::Relaxed);
        WebsocketGuard(self.clone())
    }

    pub fn websockets(&self) -> i64 {
        self.websockets.load(Ordering::Relaxed)
    }
}

/// Middleware on the API routes: times each request.
pub async fn track(State(s): State<AppState>, req: Request, next: Next) -> Response {
    let method = req.method().to_string();
    let route = req
        .extensions()
        .get::<MatchedPath>()
        .map_or("other", |m| m.as_str())
        .to_string();
    let started = Instant::now();
    let res = next.run(req).await;
    s.metrics.observe(
        &method,
        &route,
        res.status().as_u16(),
        started.elapsed().as_secs_f64(),
    );
    res
}

/// What another part of the server adds to a scrape (Enterprise).
#[async_trait]
pub trait MetricsExtra: Send + Sync {
    async fn render(&self, s: &AppState, out: &mut Exposition);
}

pub struct NoMetricsExtra;

#[async_trait]
impl MetricsExtra for NoMetricsExtra {
    async fn render(&self, _: &AppState, _: &mut Exposition) {}
}

/// `v` as a label value: backslash, quote and newline escaped.
fn label(v: &str) -> String {
    v.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}

/// A scrape being written.
#[derive(Default)]
pub struct Exposition(String);

impl Exposition {
    /// Starts a metric family.
    pub fn family(&mut self, name: &str, kind: &str, help: &str) {
        let _ = writeln!(self.0, "# HELP {name} {help}");
        let _ = writeln!(self.0, "# TYPE {name} {kind}");
    }

    /// One sample; `labels` as (name, value).
    pub fn sample(&mut self, name: &str, labels: &[(&str, &str)], value: f64) {
        self.0.push_str(name);
        if !labels.is_empty() {
            let l: Vec<String> = labels
                .iter()
                .map(|(k, v)| format!("{k}=\"{}\"", label(v)))
                .collect();
            let _ = write!(self.0, "{{{}}}", l.join(","));
        }
        let _ = writeln!(self.0, " {value}");
    }

    /// A family with a single unlabelled sample.
    pub fn one(&mut self, name: &str, kind: &str, help: &str, value: f64) {
        self.family(name, kind, help);
        self.sample(name, &[], value);
    }

    pub fn into_string(self) -> String {
        self.0
    }
}

/// The scrape, without the authorization check.
pub async fn render(s: &AppState) -> String {
    let mut out = Exposition::default();
    let edition = match s.entitlements.edition() {
        Edition::Community => "community",
        Edition::Enterprise => "enterprise",
    };
    out.family(
        "fleetops_build_info",
        "gauge",
        "The running FleetOps release; always 1.",
    );
    out.sample(
        "fleetops_build_info",
        &[("version", env!("CARGO_PKG_VERSION")), ("edition", edition)],
        1.0,
    );
    out.one(
        "fleetops_uptime_seconds",
        "gauge",
        "Seconds since this server started.",
        s.metrics.started.elapsed().as_secs_f64().floor(),
    );
    if let Ok(envs) = s.store.list_environments().await {
        let mut by: BTreeMap<String, u64> = BTreeMap::new();
        for e in envs {
            *by.entry(e.kind).or_default() += 1;
        }
        out.family("fleetops_environments", "gauge", "Environments, by kind.");
        for (kind, n) in by {
            out.sample("fleetops_environments", &[("kind", &kind)], n as f64);
        }
    }
    out.one(
        "fleetops_agent_sessions",
        "gauge",
        "Agent sessions connected now (a Swarm counts each node's agent).",
        s.agents.connected() as f64,
    );
    out.one(
        "fleetops_websocket_connections",
        "gauge",
        "Browser websocket connections open now.",
        s.metrics.websockets() as f64,
    );
    out.one(
        "fleetops_tasks_running",
        "gauge",
        "Background tasks (image pulls, builds, deploys) running now.",
        s.tasks.running() as f64,
    );
    let http = s.metrics.http.lock().unwrap().clone();
    out.family(
        "fleetops_http_requests_total",
        "counter",
        "API requests, by method, route and status class.",
    );
    for ((m, r, c), v) in &http {
        out.sample(
            "fleetops_http_requests_total",
            &[("method", m), ("route", r), ("status", c)],
            v.count as f64,
        );
    }
    out.family(
        "fleetops_http_request_duration_seconds",
        "histogram",
        "API request durations, by method and route.",
    );
    let mut by_route: BTreeMap<(&str, &str), Series> = BTreeMap::new();
    for ((m, r, _), v) in &http {
        let s = by_route.entry((m, r)).or_default();
        s.count += v.count;
        s.sum += v.sum;
        for (i, b) in v.buckets.iter().enumerate() {
            s.buckets[i] += b;
        }
    }
    let name = "fleetops_http_request_duration_seconds";
    for ((m, r), v) in by_route {
        for (i, b) in BUCKETS.iter().enumerate() {
            let le = b.to_string();
            out.sample(
                &format!("{name}_bucket"),
                &[("method", m), ("route", r), ("le", &le)],
                v.buckets[i] as f64,
            );
        }
        out.sample(
            &format!("{name}_bucket"),
            &[("method", m), ("route", r), ("le", "+Inf")],
            v.count as f64,
        );
        out.sample(
            &format!("{name}_sum"),
            &[("method", m), ("route", r)],
            v.sum,
        );
        out.sample(
            &format!("{name}_count"),
            &[("method", m), ("route", r)],
            v.count as f64,
        );
    }
    s.metrics_extra.clone().render(s, &mut out).await;
    out.into_string()
}

/// `GET /metrics`: 404 unless a metrics token is set, 401 without it.
pub async fn serve(State(s): State<AppState>, headers: HeaderMap) -> Response {
    let Some(want) = s.config.metrics_token.as_deref() else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let got = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .unwrap_or("");
    if got.is_empty() || !constant_time_eq(got, want) {
        return (
            StatusCode::UNAUTHORIZED,
            [(header::WWW_AUTHENTICATE, "Bearer")],
            "a metrics token is needed\n",
        )
            .into_response();
    }
    (
        [(
            header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )],
        render(&s).await,
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn histogram_buckets_are_cumulative() {
        let m = Metrics::default();
        m.observe("GET", "/envs", 200, 0.02);
        m.observe("GET", "/envs", 500, 3.0);
        let http = m.http.lock().unwrap();
        let ok = &http[&("GET".into(), "/envs".into(), "2xx")];
        assert_eq!(ok.count, 1);
        assert_eq!(ok.buckets[0], 0, "0.005");
        assert_eq!(ok.buckets[2], 1, "0.025");
        assert_eq!(ok.buckets[10], 1, "10");
        let bad = &http[&("GET".into(), "/envs".into(), "5xx")];
        assert_eq!(bad.buckets[8], 0, "2.5");
        assert_eq!(bad.buckets[9], 1, "5");
    }

    #[test]
    fn labels_are_escaped() {
        let mut e = Exposition::default();
        e.sample("x", &[("a", "q\"b\\n\nl")], 2.0);
        assert_eq!(e.into_string(), "x{a=\"q\\\"b\\\\n\\nl\"} 2\n");
    }

    #[test]
    fn websocket_guard_counts_down_when_dropped() {
        let m = Arc::new(Metrics::default());
        let g = m.websocket();
        let h = m.websocket();
        assert_eq!(m.websockets(), 2);
        drop(g);
        drop(h);
        assert_eq!(m.websockets(), 0);
    }
}
