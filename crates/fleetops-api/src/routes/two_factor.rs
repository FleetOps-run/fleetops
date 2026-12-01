//! Two-factor sign-in with an authenticator app, which each user turns on
//! for themselves. A password (or directory) sign-in for such a user ends
//! in a challenge; `POST /auth/login/code` trades it and a code for the
//! session. Single sign-on is left to the identity provider.

use crate::{
    auth::{
        extract::{AdminUser, ClientMeta, CurrentUser},
        start_session, token, totp,
    },
    extract::{ApiJson, ApiPath},
    routes::{audit, auth::SessionInfo},
    ApiResult, AppState,
};
use axum::{extract::State, http::StatusCode, response::Response, Json};
use fleetops_core::{now_unix, Error};
use serde::{Deserialize, Serialize};
use std::time::Instant;
use utoipa::ToSchema;

/// How long after the password the code may come.
pub const CHALLENGE_SECS: i64 = 300;
/// Codes tried against one challenge before it's dropped.
pub const CHALLENGE_ATTEMPTS: i64 = 5;
/// Longest code accepted: a recovery code with some slack for spaces.
const CODE_MAX: usize = 32;

#[derive(Serialize, ToSchema)]
pub struct TwoFactorChallenge {
    /// Sent back with the code to `POST /auth/login/code`.
    pub challenge: String,
    pub expires_at: i64,
}

/// What `POST /auth/login` answers for an account with two-factor sign-in.
pub async fn challenge(s: &AppState, user_id: i64, lifetime_secs: i64) -> ApiResult<Response> {
    use axum::response::IntoResponse;
    let raw = token::generate_token();
    let now = now_unix();
    let expires_at = now + CHALLENGE_SECS;
    s.store
        .create_login_challenge(
            &token::hash_token(&raw),
            user_id,
            lifetime_secs,
            expires_at,
            now,
        )
        .await?;
    Ok((
        StatusCode::ACCEPTED,
        Json(TwoFactorChallenge {
            challenge: raw,
            expires_at,
        }),
    )
        .into_response())
}

#[derive(Deserialize, ToSchema)]
pub struct CodeLogin {
    pub challenge: String,
    /// Six digits from the authenticator app, or an unused recovery code.
    pub code: String,
}

#[derive(Deserialize, ToSchema)]
pub struct Code {
    /// Six digits from the authenticator app, or an unused recovery code.
    pub code: String,
}

enum Used {
    App,
    Recovery,
}

/// Checks `code` against the user's enabled authenticator or unused
/// recovery codes, using it up.
async fn check(s: &AppState, user_id: i64, code: &str) -> ApiResult<Option<Used>> {
    if code.len() > CODE_MAX {
        return Ok(None);
    }
    let now = now_unix();
    if totp::is_code(code) {
        let Some(t) = s.store.totp(user_id).await?.filter(|t| t.enabled) else {
            return Ok(None);
        };
        return Ok(match totp::verify(&t.secret, code, now) {
            Some(step) if s.store.use_totp_step(user_id, step).await? => Some(Used::App),
            _ => None,
        });
    }
    let used = s
        .store
        .use_recovery_code(user_id, &totp::hash_recovery_code(code), now)
        .await?;
    Ok(used.then_some(Used::Recovery))
}

fn bad_code() -> Error {
    Error::Unauthorized("that code isn't right".into())
}

#[utoipa::path(
    post,
    path = "/auth/login/code",
    operation_id = "loginWithCode",
    tag = "auth",
    summary = "Finish signing in with a two-factor code",
    request_body = CodeLogin,
    security(()),
    responses((status = 200, description = "Signed in; the session cookie is set", body = SessionInfo))
)]
pub async fn login_code(
    State(s): State<AppState>,
    meta: ClientMeta,
    ApiJson(body): ApiJson<CodeLogin>,
) -> ApiResult<Response> {
    let expired = || Error::Unauthorized("the sign-in expired; enter your password again".into());
    if body.challenge.len() != 64 {
        return Err(expired().into());
    }
    let hash = token::hash_token(&body.challenge);
    let Some(c) = s.store.attempt_login_challenge(&hash, now_unix()).await? else {
        return Err(expired().into());
    };
    if c.attempts > CHALLENGE_ATTEMPTS {
        s.store.delete_login_challenge(&hash).await?;
        return Err(expired().into());
    }
    let key = format!("code|{}", c.user_id);
    s.limiter.try_acquire(&key, Instant::now())?;
    let id = c.user_id.to_string();
    let Some(used) = check(&s, c.user_id, &body.code).await? else {
        audit(&s, Some(c.user_id), "auth.login", "user", &id, "bad_code").await;
        return Err(bad_code().into());
    };
    s.store.delete_login_challenge(&hash).await?;
    s.limiter.reset(&key);
    let user = s.store.get_user(c.user_id).await?;
    if matches!(used, Used::Recovery) {
        audit(
            &s,
            Some(user.id),
            "auth.two_factor.recovery_code",
            "user",
            &id,
            "success",
        )
        .await;
    }
    audit(&s, Some(user.id), "auth.login", "user", &id, "success").await;
    start_session(&s, user, &meta, StatusCode::OK, c.lifetime_secs).await
}

#[derive(Serialize, ToSchema)]
pub struct TwoFactorStatus {
    pub enabled: bool,
    /// Unused recovery codes; 0 while off.
    pub recovery_codes_left: i64,
}

#[utoipa::path(
    get,
    path = "/auth/two-factor",
    operation_id = "getTwoFactor",
    tag = "auth",
    summary = "Whether you sign in with a two-factor code",
    responses((status = 200, description = "Two-factor sign-in state", body = TwoFactorStatus))
)]
pub async fn status(
    State(s): State<AppState>,
    cu: CurrentUser,
) -> ApiResult<Json<TwoFactorStatus>> {
    let enabled = s.store.totp_enabled(cu.user.id).await?;
    let recovery_codes_left = if enabled {
        s.store.recovery_codes_left(cu.user.id).await?
    } else {
        0
    };
    Ok(Json(TwoFactorStatus {
        enabled,
        recovery_codes_left,
    }))
}

#[derive(Serialize, ToSchema)]
pub struct TwoFactorSetup {
    /// The secret, base32, for typing into an app by hand.
    pub secret: String,
    /// The `otpauth://` link the QR code holds.
    pub uri: String,
    /// The link as a QR code, an SVG document.
    pub qr_svg: String,
}

#[utoipa::path(
    post,
    path = "/auth/two-factor/setup",
    operation_id = "setupTwoFactor",
    tag = "auth",
    summary = "Start setting up an authenticator app",
    responses((status = 200, description = "A new secret, not on until confirmed", body = TwoFactorSetup))
)]
pub async fn setup(State(s): State<AppState>, cu: CurrentUser) -> ApiResult<Json<TwoFactorSetup>> {
    cu.require_session()?;
    let secret = totp::new_secret();
    s.store
        .set_pending_totp(cu.user.id, &secret, now_unix())
        .await?;
    let uri = totp::otpauth_uri(&cu.user.username, &secret);
    Ok(Json(TwoFactorSetup {
        secret: totp::encode(&secret),
        qr_svg: totp::qr_svg(&uri),
        uri,
    }))
}

#[derive(Serialize, ToSchema)]
pub struct RecoveryCodes {
    /// Shown once; each works once in place of an app code.
    pub codes: Vec<String>,
}

fn fresh_codes() -> (Vec<String>, Vec<String>) {
    let codes = totp::new_recovery_codes();
    let hashes = codes.iter().map(|c| totp::hash_recovery_code(c)).collect();
    (codes, hashes)
}

#[utoipa::path(
    post,
    path = "/auth/two-factor/enable",
    operation_id = "enableTwoFactor",
    tag = "auth",
    summary = "Confirm the app with a code and turn two-factor sign-in on",
    description = "Your other sessions are signed out.",
    request_body = Code,
    responses((status = 200, description = "On; the recovery codes, shown once", body = RecoveryCodes))
)]
pub async fn enable(
    State(s): State<AppState>,
    cu: CurrentUser,
    ApiJson(body): ApiJson<Code>,
) -> ApiResult<Json<RecoveryCodes>> {
    let keep = cu.require_session()?.id;
    let pending = s
        .store
        .totp(cu.user.id)
        .await?
        .filter(|t| !t.enabled)
        .ok_or_else(|| Error::Conflict("start setting up two-factor sign-in first".into()))?;
    let now = now_unix();
    let step = (body.code.len() <= CODE_MAX)
        .then(|| totp::verify(&pending.secret, &body.code, now))
        .flatten()
        .ok_or_else(|| Error::Invalid("that code isn't right; check the app's clock".into()))?;
    let (codes, hashes) = fresh_codes();
    s.store.enable_totp(cu.user.id, step, &hashes, now).await?;
    s.store.delete_user_sessions(cu.user.id, Some(keep)).await?;
    let id = cu.user.id.to_string();
    audit(
        &s,
        Some(cu.user.id),
        "auth.two_factor.enable",
        "user",
        &id,
        "success",
    )
    .await;
    Ok(Json(RecoveryCodes { codes }))
}

#[utoipa::path(
    post,
    path = "/auth/two-factor/disable",
    operation_id = "disableTwoFactor",
    tag = "auth",
    summary = "Turn two-factor sign-in off",
    request_body = Code,
    responses((status = 204, description = "Off"))
)]
pub async fn disable(
    State(s): State<AppState>,
    cu: CurrentUser,
    ApiJson(body): ApiJson<Code>,
) -> ApiResult<StatusCode> {
    cu.require_session()?;
    if !s.store.totp_enabled(cu.user.id).await? {
        // Drops a setup left half done.
        s.store.delete_totp(cu.user.id).await?;
        return Ok(StatusCode::NO_CONTENT);
    }
    if check(&s, cu.user.id, &body.code).await?.is_none() {
        return Err(Error::Invalid("that code isn't right".into()).into());
    }
    s.store.delete_totp(cu.user.id).await?;
    let id = cu.user.id.to_string();
    audit(
        &s,
        Some(cu.user.id),
        "auth.two_factor.disable",
        "user",
        &id,
        "success",
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}

#[utoipa::path(
    post,
    path = "/auth/two-factor/recovery-codes",
    operation_id = "renewRecoveryCodes",
    tag = "auth",
    summary = "Replace your recovery codes",
    description = "The old codes stop working.",
    request_body = Code,
    responses((status = 200, description = "The new codes, shown once", body = RecoveryCodes))
)]
pub async fn recovery_codes(
    State(s): State<AppState>,
    cu: CurrentUser,
    ApiJson(body): ApiJson<Code>,
) -> ApiResult<Json<RecoveryCodes>> {
    cu.require_session()?;
    if !s.store.totp_enabled(cu.user.id).await? {
        return Err(Error::Conflict("two-factor sign-in is off".into()).into());
    }
    if check(&s, cu.user.id, &body.code).await?.is_none() {
        return Err(Error::Invalid("that code isn't right".into()).into());
    }
    let (codes, hashes) = fresh_codes();
    s.store.replace_recovery_codes(cu.user.id, &hashes).await?;
    let id = cu.user.id.to_string();
    audit(
        &s,
        Some(cu.user.id),
        "auth.two_factor.recovery_codes",
        "user",
        &id,
        "success",
    )
    .await;
    Ok(Json(RecoveryCodes { codes }))
}

#[utoipa::path(
    delete,
    path = "/users/{id}/two-factor",
    operation_id = "resetUserTwoFactor",
    tag = "users",
    summary = "Turn off a user's two-factor sign-in",
    description = "For a user who lost their authenticator and recovery codes; they sign in with the password alone and can set it up again.",
    params(("id" = i64, Path, description = "User id")),
    responses((status = 204, description = "Off"))
)]
pub async fn reset(
    State(s): State<AppState>,
    AdminUser(admin): AdminUser,
    ApiPath(id): ApiPath<i64>,
) -> ApiResult<StatusCode> {
    // An API token must not strip a second factor it could then sign in past.
    admin.require_session()?;
    s.store.get_user(id).await?;
    if s.store.delete_totp(id).await? {
        audit(
            &s,
            Some(admin.user.id),
            "user.two_factor.reset",
            "user",
            &id.to_string(),
            "success",
        )
        .await;
    }
    Ok(StatusCode::NO_CONTENT)
}
