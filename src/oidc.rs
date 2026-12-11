//! Sign-in through an OpenID Connect provider with the authorization code flow
//! and PKCE, run in the system browser.

use crate::{
    config::OidcConfig,
    totp::{self, MfaKey},
};
use anyhow::Context;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use openidconnect::{
    AuthorizationCode, ClientId, CsrfToken, EndpointMaybeSet, EndpointNotSet, EndpointSet,
    HttpRequest, HttpResponse, IssuerUrl, Nonce, PkceCodeChallenge, PkceCodeVerifier, RedirectUrl,
    Scope, TokenResponse,
    core::{CoreAuthenticationFlow, CoreClient, CoreIdTokenClaims, CoreProviderMetadata},
    url::Url,
};
use serde::{Deserialize, Serialize};
use std::time::Duration;
use tokio::sync::Mutex;

const PENDING_TTL_MS: i64 = 10 * 60_000;
const METADATA_TTL_MS: i64 = 5 * 60_000;
/// Binds a sealed `state` to this use, so no other sealed value passes as one.
const STATE_AAD: &str = "oidc-state";

type Provider = CoreClient<
    EndpointSet,
    EndpointNotSet,
    EndpointNotSet,
    EndpointNotSet,
    EndpointMaybeSet,
    EndpointMaybeSet,
>;

/// A sign-in sent to the provider. It travels sealed in the `state` parameter.
#[derive(Serialize, Deserialize)]
pub struct Pending {
    pub orca_challenge: String,
    pub orca_state: String,
    /// OrcaSlicer's loopback listener that receives the code.
    pub loopback: Url,
    pub nonce: Nonce,
    pub verifier: PkceCodeVerifier,
    expires_at: i64,
}

pub struct Oidc {
    cfg: OidcConfig,
    issuer: IssuerUrl,
    redirect: RedirectUrl,
    http: reqwest::Client,
    metadata: Mutex<Option<(i64, CoreProviderMetadata)>>,
}

async fn send(http: reqwest::Client, req: HttpRequest) -> Result<HttpResponse, reqwest::Error> {
    let resp = http.execute(req.try_into()?).await?;
    let (status, headers) = (resp.status(), resp.headers().clone());
    let mut out = HttpResponse::new(resp.bytes().await?.to_vec());
    *out.status_mut() = status;
    *out.headers_mut() = headers;
    Ok(out)
}

impl Oidc {
    pub fn new(cfg: OidcConfig) -> anyhow::Result<Oidc> {
        crate::tls::install_crypto_provider();
        let issuer = IssuerUrl::new(cfg.issuer.clone()).context("invalid LOC_OIDC_ISSUER")?;
        let redirect =
            RedirectUrl::new(format!("{}/orcaslicer-login/oidc/callback", cfg.public_url))
                .context("invalid LOC_PUBLIC_URL")?;
        // Following redirects would let a provider response point requests elsewhere.
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .redirect(reqwest::redirect::Policy::none())
            .build()?;
        Ok(Oidc {
            cfg,
            issuer,
            redirect,
            http,
            metadata: Mutex::default(),
        })
    }

    pub fn name(&self) -> &str {
        &self.cfg.name
    }

    /// The provider with its metadata and signing keys, looked up at most every
    /// `METADATA_TTL_MS`.
    async fn provider(&self, now_ms: i64) -> anyhow::Result<Provider> {
        let mut cached = self.metadata.lock().await;
        let metadata = match &*cached {
            Some((at, m)) if now_ms - at < METADATA_TTL_MS => m.clone(),
            _ => {
                let http = |req| send(self.http.clone(), req);
                let m = CoreProviderMetadata::discover_async(self.issuer.clone(), &http)
                    .await
                    .context("discovering the OpenID Connect provider")?;
                *cached = Some((now_ms, m.clone()));
                m
            }
        };
        Ok(CoreClient::from_provider_metadata(
            metadata,
            ClientId::new(self.cfg.client_id.clone()),
            Some(self.cfg.client_secret.clone()),
        )
        .set_redirect_uri(self.redirect.clone()))
    }

    /// The provider URL to send the browser to, with the sign-in sealed in its `state`.
    pub async fn begin(
        &self,
        key: &MfaKey,
        now_ms: i64,
        orca_challenge: String,
        orca_state: String,
        loopback: Url,
    ) -> anyhow::Result<Url> {
        let provider = self.provider(now_ms).await?;
        let (challenge, verifier) = PkceCodeChallenge::new_random_sha256();
        let nonce = Nonce::new_random();
        let pending = Pending {
            orca_challenge,
            orca_state,
            loopback,
            nonce: nonce.clone(),
            verifier,
            expires_at: now_ms + PENDING_TTL_MS,
        };
        let sealed = totp::seal(key, STATE_AAD, &serde_json::to_vec(&pending)?);
        let state = CsrfToken::new(URL_SAFE_NO_PAD.encode(sealed));
        let (url, _, _) = provider
            .authorize_url(
                CoreAuthenticationFlow::AuthorizationCode,
                move || state,
                move || nonce,
            )
            .add_scope(Scope::new("profile".to_string()))
            .set_pkce_challenge(challenge)
            .url();
        Ok(url)
    }

    /// Redeems the provider's code and returns the claims of the verified ID token.
    pub async fn finish(
        &self,
        now_ms: i64,
        verifier: PkceCodeVerifier,
        nonce: &Nonce,
        code: String,
    ) -> anyhow::Result<CoreIdTokenClaims> {
        let provider = self.provider(now_ms).await?;
        let http = |req| send(self.http.clone(), req);
        let token = provider
            .exchange_code(AuthorizationCode::new(code))?
            .set_pkce_verifier(verifier)
            .request_async(&http)
            .await
            .context("redeeming the authorization code")?;
        let id_token = token.id_token().context("the provider sent no ID token")?;
        Ok(id_token
            .claims(&provider.id_token_verifier(), nonce)?
            .clone())
    }
}

/// The sign-in sealed in `state`, unless that is forged or expired.
pub fn resume(key: &MfaKey, now_ms: i64, state: &str) -> Option<Pending> {
    let sealed = URL_SAFE_NO_PAD.decode(state).ok()?;
    let pending: Pending = serde_json::from_slice(&totp::open(key, STATE_AAD, &sealed)?).ok()?;
    (pending.expires_at > now_ms).then_some(pending)
}
