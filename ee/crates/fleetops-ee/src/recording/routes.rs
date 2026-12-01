//! `/ee/recordings` (session recording spec): admins replay and download
//! recorded shell sessions. Reading needs no license, so recordings made
//! under one stay viewable after it lapses; changing the caps does.

use super::{cast, db, Session, Settings};
use axum::{
    body::Body,
    extract::State,
    http::header::{CONTENT_DISPOSITION, CONTENT_TYPE},
    response::{IntoResponse, Response},
    Json,
};
use fleetops_api::{
    auth::extract::AdminUser,
    authz::require_feature,
    extract::{ApiJson, ApiPath, ApiQuery},
    ApiResult, AppState,
};
use fleetops_core::{edition::Feature, Error};
use futures_util::{stream, StreamExt};
use serde::{Deserialize, Serialize};
use serde_json::json;
use utoipa::{IntoParams, ToSchema};

const MIB: u64 = 1 << 20;
const MAX_BYTES_RANGE: (u64, u64) = (MIB, 1 << 30);
const TRANSCRIPT_MAX_BYTES_RANGE: (u64, u64) = (MIB, 4 << 30);

/// A recorded session.
#[derive(Serialize, ToSchema)]
pub struct RecordingView {
    pub id: i64,
    /// The `container.exec` or `k8s.exec` audit entry.
    pub audit_id: i64,
    pub user_id: Option<i64>,
    pub username: Option<String>,
    pub environment_id: Option<i64>,
    pub target_type: String,
    pub target_id: String,
    pub container: Option<String>,
    pub command: Vec<String>,
    pub started_at: i64,
    pub ended_at: Option<i64>,
    pub exit_code: Option<i64>,
    pub out_bytes: i64,
    /// `complete`, `capped`, `gap` or `interrupted`; null while recording.
    pub status: Option<String>,
    pub transcript_status: Option<String>,
}

async fn view(s: &AppState, r: Session) -> RecordingView {
    let username = match r.user_id {
        Some(id) => s.store.get_user(id).await.ok().map(|u| u.username),
        None => None,
    };
    RecordingView {
        id: r.id,
        audit_id: r.audit_id,
        user_id: r.user_id,
        username,
        environment_id: r.environment_id,
        target_type: r.target_type,
        target_id: r.target_id,
        container: r.container,
        command: r.command,
        started_at: r.started_at,
        ended_at: r.ended_at,
        exit_code: r.exit_code,
        out_bytes: r.out_bytes,
        status: r.status,
        transcript_status: r.transcript_status,
    }
}

async fn found(s: &AppState, id: i64) -> ApiResult<Session> {
    Ok(db::get(&s.store, id)
        .await?
        .ok_or_else(|| Error::NotFound(format!("recording {id}")))?)
}

#[derive(Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct ByAudit {
    /// The `container.exec` or `k8s.exec` audit entry.
    pub audit_id: i64,
}

#[utoipa::path(get, path = "/ee/recordings", operation_id = "findRecording", tag = "enterprise",
    summary = "The recording of a shell session, by its audit entry", params(ByAudit),
    responses((status = 200, description = "The recording", body = RecordingView),
        (status = 404, description = "That session was not recorded")))]
pub async fn by_audit(
    State(s): State<AppState>,
    _admin: AdminUser,
    ApiQuery(q): ApiQuery<ByAudit>,
) -> ApiResult<Json<RecordingView>> {
    let r = db::by_audit(&s.store, q.audit_id)
        .await?
        .ok_or_else(|| Error::NotFound("that session was not recorded".into()))?;
    Ok(Json(view(&s, r).await))
}

#[utoipa::path(get, path = "/ee/recordings/{id}", operation_id = "getRecording", tag = "enterprise",
    summary = "A recorded session's details",
    params(("id" = i64, Path, description = "Recording id")),
    responses((status = 200, description = "The recording", body = RecordingView)))]
pub async fn get(
    State(s): State<AppState>,
    _admin: AdminUser,
    ApiPath(id): ApiPath<i64>,
) -> ApiResult<Json<RecordingView>> {
    let r = found(&s, id).await?;
    Ok(Json(view(&s, r).await))
}

#[derive(Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct CastQuery {
    /// `replay` when the browser player fetches it (audited as
    /// `exec.recording.view`); otherwise it is a download
    /// (`exec.recording.download`).
    #[serde(rename = "for")]
    pub purpose: Option<String>,
}

#[utoipa::path(get, path = "/ee/recordings/{id}/cast", operation_id = "downloadRecording",
    tag = "enterprise", summary = "A recorded session as an asciicast v2 file (audited)",
    params(("id" = i64, Path, description = "Recording id"), CastQuery),
    responses((status = 200, description = "asciicast v2", content_type = "application/x-asciicast", body = String)))]
pub async fn cast(
    State(s): State<AppState>,
    AdminUser(admin): AdminUser,
    ApiPath(id): ApiPath<i64>,
    ApiQuery(q): ApiQuery<CastQuery>,
) -> ApiResult<Response> {
    let r = found(&s, id).await?;
    let action = match q.purpose.as_deref() {
        Some("replay") => "exec.recording.view",
        _ => "exec.recording.download",
    };
    fleetops_api::audit_detail(
        &s,
        Some(admin.user.id),
        action,
        "recording",
        &id.to_string(),
        "success",
        None,
    )
    .await;
    let header =
        stream::once(async move { Ok::<_, fleetops_core::Error>(cast::header(&r) + "\n") });
    let body = header.chain(db::chunks(&s.store, id).map(|c| c.map(|c| c + "\n")));
    Ok((
        [
            (CONTENT_TYPE, "application/x-asciicast".to_string()),
            (
                CONTENT_DISPOSITION,
                format!("attachment; filename=\"session-{id}.cast\""),
            ),
        ],
        Body::from_stream(body),
    )
        .into_response())
}

#[utoipa::path(get, path = "/ee/recordings/settings", operation_id = "getRecordingSettings",
    tag = "enterprise", summary = "Per-session recording and transcript size caps",
    responses((status = 200, description = "The caps", body = Settings)))]
pub async fn get_settings(
    State(s): State<AppState>,
    _admin: AdminUser,
) -> ApiResult<Json<Settings>> {
    Ok(Json(Settings::load(&s.store).await?))
}

#[utoipa::path(put, path = "/ee/recordings/settings", operation_id = "putRecordingSettings",
    tag = "enterprise", summary = "Change the size caps (needs the session_recording feature)",
    request_body = Settings,
    responses((status = 200, description = "The caps", body = Settings)))]
pub async fn put_settings(
    State(s): State<AppState>,
    AdminUser(admin): AdminUser,
    ApiJson(b): ApiJson<Settings>,
) -> ApiResult<Json<Settings>> {
    require_feature(&s, Feature::SessionRecording)?;
    let within = |v: u64, (lo, hi): (u64, u64)| (lo..=hi).contains(&v);
    if !within(b.max_bytes, MAX_BYTES_RANGE) {
        return Err(Error::Invalid("the recording cap must be 1 MB to 1 GB".into()).into());
    }
    if !within(b.transcript_max_bytes, TRANSCRIPT_MAX_BYTES_RANGE) {
        return Err(Error::Invalid("the transcript cap must be 1 MB to 4 GB".into()).into());
    }
    b.save(&s.store).await?;
    fleetops_api::audit_detail(
        &s,
        Some(admin.user.id),
        "recording.settings.update",
        "recording",
        "settings",
        "success",
        Some(json!(b)),
    )
    .await;
    Ok(Json(b))
}
