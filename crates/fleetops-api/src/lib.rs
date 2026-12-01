//! HTTP API for fleetops. `app()` builds the complete router; the server
//! crate supplies the static-file router and sets `IsTls` per listener.

pub mod agents;
pub mod auth;
pub mod authz;
pub mod backup;
pub mod compose;
pub mod envs;
pub mod error;
pub mod external;
pub mod extract;
pub mod forward;
mod headers;
pub mod metrics;
pub mod openapi;
pub mod recording;
mod request_id;
mod routes;
pub mod stacks;
pub mod state;
pub mod tasks;
pub mod update_check;
pub mod ws;

use axum::{middleware::from_fn, Router};
use std::sync::Arc;
use utoipa_axum::router::OpenApiRouter;

pub use auth::token::hash_token as auth_token_hash;
pub use error::{ApiError, ApiResult};
pub use routes::access::{AccessEntry, SetAccess, Wanted};
pub use routes::audit_detail;
pub use routes::backup::write_to_tmp as write_backup_to_tmp;
pub use state::{ApiConfig, AppState, SwarmThrough};

/// Request extension telling handlers whether the connection is TLS.
/// Controls the cookie `Secure` flag and (when enabled) HSTS.
#[derive(Debug, Clone, Copy)]
pub struct IsTls(pub bool);

pub fn app(state: AppState, static_files: Router) -> Router {
    build(state, static_files, routes::api(), None)
}

/// `app` plus `extra` routes (the Enterprise API), which are served under
/// the API base and documented in the served OpenAPI document.
pub fn app_with(state: AppState, static_files: Router, extra: OpenApiRouter<AppState>) -> Router {
    let api = routes::api().merge(extra);
    let doc = openapi::document(api.clone())
        .to_pretty_json()
        .expect("OpenAPI document serialises");
    build(state, static_files, api, Some(doc))
}

fn build(
    state: AppState,
    static_files: Router,
    api: OpenApiRouter<AppState>,
    doc: Option<String>,
) -> Router {
    let hsts = state.config.hsts;
    let metrics_state = state.clone();
    let mut api = api
        .route_layer(axum::middleware::from_fn_with_state(
            state.clone(),
            metrics::track,
        ))
        .with_state(state)
        .split_for_parts()
        .0;
    if let Some(doc) = doc {
        api = api.layer(axum::Extension(openapi::Served(Arc::from(doc))));
    }
    Router::new()
        .route(
            "/metrics",
            axum::routing::get(metrics::serve).with_state(metrics_state),
        )
        .nest(openapi::API_BASE, api)
        .merge(static_files)
        .layer(from_fn(move |req, next| {
            headers::security_headers(hsts, req, next)
        }))
        .layer(from_fn(|req, next: axum::middleware::Next| {
            fleetops_store::with_credential_scope(next.run(req))
        }))
        .layer(from_fn(request_id::middleware))
}
