mod common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::*;
use fleetops_api::state::ApiConfig;

fn scrape(token: Option<&str>) -> Request<Body> {
    let mut b = Request::builder().method("GET").uri("/metrics");
    if let Some(t) = token {
        b = b.header("authorization", format!("Bearer {t}"));
    }
    b.body(Body::empty()).unwrap()
}

async fn with_token() -> TestApp {
    app_with(ApiConfig {
        metrics_token: Some("s3cret-scrape".into()),
        ..ApiConfig::default()
    })
    .await
}

#[tokio::test]
async fn not_served_without_a_token_configured() {
    let app = app().await;
    let r = app.send(scrape(Some("anything"))).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn needs_the_token() {
    let app = with_token().await;
    assert_eq!(
        app.send(scrape(None)).await.status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        app.send(scrape(Some("wrong"))).await.status,
        StatusCode::UNAUTHORIZED
    );
    // A browser session is not a scrape token.
    let admin = app.setup_admin().await;
    let r = app.send(req("GET", "/metrics", None, Some(&admin))).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn reports_build_environments_and_requests_by_route() {
    let app = with_token().await;
    let admin = app.with_local().await;
    for _ in 0..3 {
        let r = app
            .send(req("GET", "/api/v1/envs", None, Some(&admin)))
            .await;
        assert_eq!(r.status, StatusCode::OK);
    }
    let r = app.send(scrape(Some("s3cret-scrape"))).await;
    assert_eq!(r.status, StatusCode::OK);
    let text = r.json.as_str().unwrap().to_string();
    let version = env!("CARGO_PKG_VERSION");
    assert!(
        text.contains(&format!(
            "fleetops_build_info{{version=\"{version}\",edition=\"community\"}} 1"
        )),
        "{text}"
    );
    assert!(text.contains("# TYPE fleetops_http_request_duration_seconds histogram"));
    assert!(
        text.contains("fleetops_environments{kind=\"docker-local\"} 1"),
        "{text}"
    );
    assert!(
        text.contains(
            "fleetops_http_requests_total{method=\"GET\",route=\"/api/v1/envs\",status=\"2xx\"} 3"
        ),
        "{text}"
    );
    assert!(
        text.contains(
            "fleetops_http_request_duration_seconds_count{method=\"GET\",route=\"/api/v1/envs\"} 3"
        ),
        "{text}"
    );
    assert!(
        text.contains("fleetops_http_request_duration_seconds_bucket{method=\"GET\",route=\"/api/v1/envs\",le=\"+Inf\"} 3"),
        "{text}"
    );
    assert!(text.contains("fleetops_websocket_connections 0"));
    assert!(text.contains("fleetops_tasks_running 0"));
    assert!(!text.contains("s3cret"), "the token is never echoed");
}
