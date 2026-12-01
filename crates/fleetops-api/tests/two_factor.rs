mod common;

use axum::http::StatusCode;
use common::*;
use fleetops_api::auth::totp;
use fleetops_core::now_unix;
use serde_json::{json, Value};

/// A code for `ahead` steps from now; each step's code is accepted once.
/// Turning it on uses step 0, so later codes use 1: still in the window if
/// the clock ticks over mid-test.
fn code(secret: &[u8], ahead: i64) -> String {
    format!(
        "{:06}",
        totp::code_at(secret, totp::step_at(now_unix()) + ahead)
    )
}

/// Turns two-factor sign-in on for `s`; the secret, the recovery codes and
/// the code it was turned on with.
async fn turn_on(app: &TestApp, s: &Session) -> (Vec<u8>, Vec<String>, String) {
    let r = app
        .send(req("POST", "/api/v1/auth/two-factor/setup", None, Some(s)))
        .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.json);
    assert!(r.json["uri"]
        .as_str()
        .unwrap()
        .starts_with("otpauth://totp/FleetOps:"));
    assert!(r.json["qr_svg"].as_str().unwrap().contains("<svg"));
    let secret = data_encoding::BASE32_NOPAD
        .decode(r.json["secret"].as_str().unwrap().as_bytes())
        .unwrap();
    let first = code(&secret, 0);
    let r = app
        .send(req(
            "POST",
            "/api/v1/auth/two-factor/enable",
            Some(json!({"code": first})),
            Some(s),
        ))
        .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.json);
    let codes = r.json["codes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c.as_str().unwrap().to_string())
        .collect();
    (secret, codes, first)
}

async fn challenge(app: &TestApp, user: &str, pw: &str) -> String {
    let r = app.login(user, pw).await;
    assert_eq!(r.status, StatusCode::ACCEPTED, "{:?}", r.json);
    assert!(r.headers.get("set-cookie").is_none(), "no session yet");
    r.json["challenge"].as_str().unwrap().to_string()
}

async fn with_code(app: &TestApp, challenge: &str, code: &str) -> Resp {
    app.send(req(
        "POST",
        "/api/v1/auth/login/code",
        Some(json!({"challenge": challenge, "code": code})),
        None,
    ))
    .await
}

async fn status(app: &TestApp, s: &Session) -> Value {
    app.send(req("GET", "/api/v1/auth/two-factor", None, Some(s)))
        .await
        .json
}

#[tokio::test]
async fn sign_in_takes_a_code_once_it_is_on() {
    let app = app().await;
    let s = app.setup_admin().await;
    let other = session_from(&app.login(ADMIN, ADMIN_PW).await);
    assert_eq!(status(&app, &s).await["enabled"], false);

    // A wrong code doesn't turn it on.
    app.send(req("POST", "/api/v1/auth/two-factor/setup", None, Some(&s)))
        .await;
    let r = app
        .send(req(
            "POST",
            "/api/v1/auth/two-factor/enable",
            Some(json!({"code": "000000x"})),
            Some(&s),
        ))
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);

    let (secret, codes, first) = turn_on(&app, &s).await;
    assert_eq!(codes.len(), 10);
    let st = status(&app, &s).await;
    assert_eq!(st["enabled"], true);
    assert_eq!(st["recovery_codes_left"], 10);
    // Other sessions are signed out; this one stays.
    let me = |x: &Session| req("GET", "/api/v1/auth/me", None, Some(x));
    assert_eq!(app.send(me(&other)).await.status, StatusCode::UNAUTHORIZED);
    let r = app.send(me(&s)).await;
    assert_eq!(r.json["user"]["two_factor"], true);

    // The code used to turn it on can't be used again.
    let c = challenge(&app, ADMIN, ADMIN_PW).await;
    assert_eq!(
        with_code(&app, &c, &first).await.status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        with_code(&app, &c, "123456").await.status,
        StatusCode::UNAUTHORIZED
    );
    let now = code(&secret, 1);
    let r = with_code(&app, &c, &now).await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.json);
    let signed_in = session_from(&r);
    assert_eq!(app.send(me(&signed_in)).await.status, StatusCode::OK);
    // A used challenge is gone, and so is the code.
    assert_eq!(
        with_code(&app, &c, &code(&secret, 1)).await.status,
        StatusCode::UNAUTHORIZED
    );
    let c2 = challenge(&app, ADMIN, ADMIN_PW).await;
    assert_eq!(
        with_code(&app, &c2, &now).await.status,
        StatusCode::UNAUTHORIZED
    );

    // A recovery code works once, however it's typed.
    let typed = format!(" {} ", codes[0].to_uppercase());
    assert_eq!(with_code(&app, &c2, &typed).await.status, StatusCode::OK);
    let c3 = challenge(&app, ADMIN, ADMIN_PW).await;
    assert_eq!(
        with_code(&app, &c3, &codes[0]).await.status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(status(&app, &s).await["recovery_codes_left"], 9);

    let users = app.send(req("GET", "/api/v1/users", None, Some(&s))).await;
    assert_eq!(users.json[0]["two_factor"], true);
    let actions = app.audit_actions().await;
    for a in ["auth.two_factor.enable", "auth.two_factor.recovery_code"] {
        assert!(actions.iter().any(|x| x == a), "{a}: {actions:?}");
    }
}

#[tokio::test]
async fn a_challenge_takes_five_tries_and_a_wrong_password_never_gets_one() {
    let app = app().await;
    let s = app.setup_admin().await;
    let (secret, _, _) = turn_on(&app, &s).await;
    assert_eq!(
        app.login(ADMIN, "wrong").await.status,
        StatusCode::UNAUTHORIZED
    );

    let c = challenge(&app, ADMIN, ADMIN_PW).await;
    for _ in 0..5 {
        assert_eq!(
            with_code(&app, &c, "000000").await.status,
            StatusCode::UNAUTHORIZED
        );
    }
    let r = with_code(&app, &c, &code(&secret, 1)).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    assert!(r.json.to_string().contains("expired"), "{:?}", r.json);
    assert_eq!(
        with_code(&app, "nonsense", "000000").await.status,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn turning_it_off_takes_a_code_and_an_admin_can_reset_it() {
    let app = app().await;
    let admin = app.setup_admin().await;
    app.create_user(&admin, "bob", "bob-password-1", "user")
        .await;
    let bob = session_from(&app.login("bob", "bob-password-1").await);
    let (secret, codes, _) = turn_on(&app, &bob).await;

    let off = |code: &str| {
        req(
            "POST",
            "/api/v1/auth/two-factor/disable",
            Some(json!({"code": code})),
            Some(&bob),
        )
    };
    assert_eq!(
        app.send(off("999999")).await.status,
        StatusCode::BAD_REQUEST
    );
    // New recovery codes replace the old ones.
    let r = app
        .send(req(
            "POST",
            "/api/v1/auth/two-factor/recovery-codes",
            Some(json!({"code": code(&secret, 1)})),
            Some(&bob),
        ))
        .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.json);
    assert_eq!(
        app.send(off(&codes[0])).await.status,
        StatusCode::BAD_REQUEST
    );
    let fresh = r.json["codes"][0].as_str().unwrap().to_string();
    assert_eq!(app.send(off(&fresh)).await.status, StatusCode::NO_CONTENT);
    assert_eq!(
        app.login("bob", "bob-password-1").await.status,
        StatusCode::OK
    );

    // On again; lost; an admin turns it off.
    turn_on(&app, &bob).await;
    challenge(&app, "bob", "bob-password-1").await;
    let users = app
        .send(req("GET", "/api/v1/users", None, Some(&admin)))
        .await;
    let bob_id = users
        .json
        .as_array()
        .unwrap()
        .iter()
        .find(|u| u["username"] == "bob")
        .unwrap()["id"]
        .as_i64()
        .unwrap();
    let r = app
        .send(req(
            "DELETE",
            &format!("/api/v1/users/{bob_id}/two-factor"),
            None,
            Some(&bob),
        ))
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "only an admin");
    let r = app
        .send(req(
            "DELETE",
            &format!("/api/v1/users/{bob_id}/two-factor"),
            None,
            Some(&admin),
        ))
        .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT);
    assert_eq!(
        app.login("bob", "bob-password-1").await.status,
        StatusCode::OK
    );
    assert!(app
        .audit_actions()
        .await
        .iter()
        .any(|a| a == "user.two_factor.reset"));
}

#[tokio::test]
async fn setting_up_again_is_refused_while_it_is_on() {
    let app = app().await;
    let s = app.setup_admin().await;
    turn_on(&app, &s).await;
    let r = app
        .send(req("POST", "/api/v1/auth/two-factor/setup", None, Some(&s)))
        .await;
    assert_eq!(r.status, StatusCode::CONFLICT);
}
