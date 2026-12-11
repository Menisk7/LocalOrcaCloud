mod common;

use axum::{
    Json, Router,
    body::Body,
    extract::State,
    http::{Request, header},
    routing::{get, post},
};
use chrono::{Duration, Utc};
use common::*;
use localorcacloud::{
    accounts,
    app::{AppState, build_router},
    config::OidcConfig,
    oidc::Oidc,
};
use openidconnect::{
    Audience, EmptyAdditionalClaims, EndUserUsername, IssuerUrl, JsonWebKeyId, Nonce,
    PrivateSigningKey, StandardClaims, SubjectIdentifier,
    core::{
        CoreEdDsaPrivateSigningKey, CoreIdToken, CoreIdTokenClaims, CoreJsonWebKeySet,
        CoreJwsSigningAlgorithm,
    },
};
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
};
use tower::ServiceExt;

const UNREACHABLE: &str = "https://idp.invalid/x";
const LOOPBACK: &str = "http%3A%2F%2Flocalhost%3A13618%2Fcallback";

fn app_with(state: &AppState, issuer: &str, password_login: bool) -> Router {
    let oidc = Oidc::new(OidcConfig {
        issuer: issuer.into(),
        client_id: "orca".into(),
        client_secret: openidconnect::ClientSecret::new("s3cret".into()),
        public_url: "https://orca.invalid".into(),
        name: "Kanidm".into(),
    })
    .unwrap();
    build_router(AppState {
        password_login,
        oidc: Some(Arc::new(oidc)),
        ..state.clone()
    })
}

fn oidc_app(password_login: bool) -> Router {
    app_with(&test_app().1, UNREACHABLE, password_login)
}

fn start_uri(challenge: &str, state: &str, redirect_uri: &str) -> String {
    format!(
        "/orcaslicer-login/oidc/start?code_challenge={challenge}&state={state}&redirect_uri={redirect_uri}"
    )
}

fn get_req(uri: &str) -> Request<Body> {
    Request::get(uri).body(Body::empty()).unwrap()
}

fn signin_body() -> Value {
    json!({"username": "duck", "password": "correct horse battery",
           "code_challenge": CHALLENGE, "code_challenge_method": "S256"})
}

#[derive(Clone)]
struct Provider {
    issuer: String,
    key: Arc<CoreEdDsaPrivateSigningKey>,
    nonce: Arc<Mutex<String>>,
    discoveries: Arc<AtomicUsize>,
}

async fn discovery(State(p): State<Provider>) -> Json<Value> {
    p.discoveries.fetch_add(1, Ordering::Relaxed);
    Json(json!({
        "issuer": p.issuer,
        "authorization_endpoint": format!("{}/authorize", p.issuer),
        "token_endpoint": format!("{}/token", p.issuer),
        "jwks_uri": format!("{}/jwks", p.issuer),
        "response_types_supported": ["code"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["EdDSA"],
    }))
}

async fn jwks(State(p): State<Provider>) -> Json<CoreJsonWebKeySet> {
    Json(CoreJsonWebKeySet::new(vec![p.key.as_verification_key()]))
}

async fn token(State(p): State<Provider>) -> Json<Value> {
    let standard = StandardClaims::new(SubjectIdentifier::new("sub-1".into()))
        .set_preferred_username(Some(EndUserUsername::new("Ann".into())));
    let claims = CoreIdTokenClaims::new(
        IssuerUrl::new(p.issuer.clone()).unwrap(),
        vec![Audience::new("orca".into())],
        Utc::now() + Duration::minutes(5),
        Utc::now(),
        standard,
        EmptyAdditionalClaims {},
    )
    .set_nonce(Some(Nonce::new(p.nonce.lock().unwrap().clone())));
    let id_token =
        CoreIdToken::new(claims, &*p.key, CoreJwsSigningAlgorithm::EdDsa, None, None).unwrap();
    Json(json!({"access_token": "at", "token_type": "Bearer", "id_token": id_token}))
}

async fn mock_provider() -> Provider {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let p = Provider {
        issuer: format!("http://{}", listener.local_addr().unwrap()),
        key: Arc::new(
            CoreEdDsaPrivateSigningKey::from_ed25519_pem(
                &rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519)
                    .unwrap()
                    .serialize_pem(),
                Some(JsonWebKeyId::new("k1".into())),
            )
            .unwrap(),
        ),
        nonce: Arc::default(),
        discoveries: Arc::default(),
    };
    let app = Router::new()
        .route("/.well-known/openid-configuration", get(discovery))
        .route("/jwks", get(jwks))
        .route("/token", post(token))
        .with_state(p.clone());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    p
}

fn location(resp: &axum::response::Response) -> reqwest::Url {
    reqwest::Url::parse(resp.headers()[header::LOCATION].to_str().unwrap()).unwrap()
}

fn query(url: &reqwest::Url) -> HashMap<String, String> {
    url.query_pairs().into_owned().collect()
}

/// Starts a sign-in and returns the provider's `state`. The ID token carries
/// `nonce`, or the sign-in's own nonce when that is `None`.
async fn start_at_provider(app: &Router, provider: &Provider, nonce: Option<&str>) -> String {
    let resp = call_raw(app, get_req(&start_uri(CHALLENGE, "orca-state", LOOPBACK))).await;
    assert_eq!(resp.status().as_u16(), 303);
    let authorize = query(&location(&resp));
    *provider.nonce.lock().unwrap() = nonce.unwrap_or(&authorize["nonce"]).to_string();
    authorize["state"].clone()
}

async fn call_raw(app: &Router, req: Request<Body>) -> axum::response::Response {
    app.clone().oneshot(req).await.unwrap()
}

async fn sign_in_once(app: &Router, provider: &Provider) -> Value {
    let state = start_at_provider(app, provider, None).await;
    let resp = call_raw(
        app,
        get_req(&format!(
            "/orcaslicer-login/oidc/callback?code=provider-code&state={state}"
        )),
    )
    .await;
    assert_eq!(resp.status().as_u16(), 303);
    let back = location(&resp);
    assert_eq!(
        back.as_str().split('?').next(),
        Some("http://localhost:13618/callback")
    );
    let back = query(&back);
    assert_eq!(back["state"], "orca-state");

    let (s, _, v) = call(
        app,
        json_post(
            "/auth/v1/token?grant_type=pkce",
            json!({"auth_code": back["code"], "code_verifier": VERIFIER}),
        ),
    )
    .await;
    assert_eq!(s, 200, "{v}");
    v
}

#[tokio::test]
async fn sign_in_creates_and_reuses_the_account() {
    let provider = mock_provider().await;
    let (_, state, _) = test_app();
    accounts::create_user(&state.db, NOW_MS, "ann", "Ann", "correct horse battery").unwrap();
    let app = app_with(&state, &provider.issuer, true);

    let first = sign_in_once(&app, &provider).await;
    let name = first["user"]["user_metadata"]["username"].as_str().unwrap();
    assert!(name.starts_with("ann-"), "{name}");
    let again = sign_in_once(&app, &provider).await;
    assert_eq!(again["user"]["id"], first["user"]["id"]);
    assert_eq!(accounts::list_users(&state.db).len(), 2);
    assert_eq!(provider.discoveries.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn id_token_for_another_sign_in_is_refused() {
    let provider = mock_provider().await;
    let (_, state, _) = test_app();
    let app = app_with(&state, &provider.issuer, true);
    let provider_state = start_at_provider(&app, &provider, Some("someone-elses-nonce")).await;
    let callback =
        format!("/orcaslicer-login/oidc/callback?code=provider-code&state={provider_state}");
    assert_eq!(
        call_raw(&app, get_req(&callback)).await.status().as_u16(),
        500
    );
    assert!(accounts::list_users(&state.db).is_empty());
}

#[tokio::test]
async fn config_names_the_provider_and_password_sign_in() {
    let (_, _, v) = call(&oidc_app(true), get_req("/orcaslicer-login/api/config")).await;
    assert_eq!(
        v,
        json!({"registration_open": true, "password_login": true, "oidc": "Kanidm"})
    );
    let (_, _, v) = call(&oidc_app(false), get_req("/orcaslicer-login/api/config")).await;
    assert_eq!(
        v,
        json!({"registration_open": false, "password_login": false, "oidc": "Kanidm"})
    );
    let (app, _, _) = test_app();
    let (_, _, v) = call(&app, get_req("/orcaslicer-login/api/config")).await;
    assert_eq!(v["oidc"], Value::Null);
}

#[tokio::test]
async fn password_sign_in_works_next_to_oidc() {
    let app = oidc_app(true);
    for api in ["signup", "signin"] {
        let (s, _, v) = call(
            &app,
            json_post(&format!("/orcaslicer-login/api/{api}"), signin_body()),
        )
        .await;
        assert_eq!(s.as_u16(), 200, "{api}: {v}");
    }
}

#[tokio::test]
async fn password_sign_in_can_be_turned_off() {
    let app = oidc_app(false);
    for api in ["signin", "signup"] {
        let (s, _, v) = call(
            &app,
            json_post(&format!("/orcaslicer-login/api/{api}"), signin_body()),
        )
        .await;
        assert_eq!(
            (s.as_u16(), v["error"].as_str()),
            (403, Some("password_login_disabled"))
        );
    }
}

#[tokio::test]
async fn start_rejects_bad_requests() {
    let app = oidc_app(true);
    for uri in [
        start_uri("short", "s", LOOPBACK),
        start_uri(CHALLENGE, "", LOOPBACK),
        start_uri(CHALLENGE, "s", ""),
        start_uri(CHALLENGE, "s", "http%3A%2F%2Fevil.example%3A1%2Fcallback"),
    ] {
        assert_eq!(call(&app, get_req(&uri)).await.0.as_u16(), 400, "{uri}");
    }
}

#[tokio::test]
async fn callback_needs_a_pending_sign_in() {
    let (s, _, _) = call(
        &oidc_app(true),
        get_req("/orcaslicer-login/oidc/callback?code=c&state=unknown"),
    )
    .await;
    assert_eq!(s.as_u16(), 400);
}

#[tokio::test]
async fn oidc_routes_absent_unless_configured() {
    let (app, _, _) = test_app();
    for uri in [
        start_uri(CHALLENGE, "s", LOOPBACK),
        "/orcaslicer-login/oidc/callback?code=c&state=s".into(),
    ] {
        assert_eq!(call(&app, get_req(&uri)).await.0.as_u16(), 404, "{uri}");
    }
}

/// Debug mode follows a single sign-on and says why one failed.
#[tokio::test]
async fn debug_mode_explains_single_sign_on() {
    use localorcacloud::debug::{Level, Reporter, observe};
    let provider = mock_provider().await;
    let (_, state, _) = test_app();
    let lines = Arc::new(Mutex::new(Vec::<String>::new()));
    let sink = lines.clone();
    let reporter = Arc::new(Reporter::new(move |_, line| {
        sink.lock().unwrap().push(line.to_string())
    }));
    reporter.set_level(Level::Steps);
    let app = app_with(&state, &provider.issuer, true)
        .layer(axum::middleware::from_fn_with_state(reporter, observe));
    let expect = |what: &str| {
        let got = std::mem::take(&mut *lines.lock().unwrap()).join("\n");
        assert!(got.contains(what), "{what:?} is not in:\n{got}");
    };

    sign_in_once(&app, &provider).await;
    expect("went to");
    let provider_state = start_at_provider(&app, &provider, Some("someone-elses-nonce")).await;
    let callback =
        format!("/orcaslicer-login/oidc/callback?code=provider-code&state={provider_state}");
    call_raw(&app, get_req(&callback)).await;
    expect("PROBLEM: single sign-on with");
    call_raw(
        &app,
        get_req("/orcaslicer-login/oidc/callback?code=c&state=unknown"),
    )
    .await;
    expect("single sign-on came back expired or unknown");
    let provider_state = start_at_provider(&app, &provider, None).await;
    call_raw(
        &app,
        get_req(&format!(
            "/orcaslicer-login/oidc/callback?state={provider_state}"
        )),
    )
    .await;
    expect("did not sign the person in");
    lines.lock().unwrap().clear();
    sign_in_once(&app, &provider).await;
    expect("signed in through single sign-on");
}
