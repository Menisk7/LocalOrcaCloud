//! A software authenticator with the browser around it, for passkey tests.

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use passkey::{
    authenticator::{Authenticator, UiHint, UserCheck, UserValidationMethod},
    client::{Client, DefaultClientData},
    crypto::rust_crypto::RustCryptoBackend,
    types::{
        Passkey,
        ctap2::{Aaguid, Ctap2Error},
        webauthn::{CredentialCreationOptions, CredentialRequestOptions},
    },
};
use serde_json::{Value, json};
use webauthn_rs::prelude::{
    CreationChallengeResponse, PublicKeyCredential, RegisterPublicKeyCredential,
    RequestChallengeResponse, Url,
};

/// Touches the key when asked, and passes its PIN or fingerprint check or not.
struct Person {
    verified: bool,
}

#[async_trait::async_trait]
impl UserValidationMethod for Person {
    type PasskeyItem = Passkey;

    async fn check_user<'a>(
        &self,
        _hint: UiHint<'a, Passkey>,
        _presence: bool,
        _verification: bool,
    ) -> Result<UserCheck, Ctap2Error> {
        Ok(UserCheck {
            presence: true,
            verification: self.verified,
        })
    }

    fn is_presence_enabled(&self) -> bool {
        true
    }

    fn is_verification_enabled(&self) -> Option<bool> {
        Some(self.verified)
    }
}

/// Holds one passkey. It reports it as synced, like a password manager.
pub struct SoftKey {
    pub passkey: Option<Passkey>,
    /// The key checks a PIN or fingerprint. When false it ignores that the
    /// server requires it and answers all the same.
    pub verifies: bool,
    /// New passkeys count their sign-ins.
    pub counts: bool,
}

impl SoftKey {
    pub fn new() -> SoftKey {
        SoftKey {
            passkey: None,
            verifies: true,
            counts: false,
        }
    }

    fn authenticator(&self) -> Authenticator<Option<Passkey>, Person, RustCryptoBackend> {
        let person = Person {
            verified: self.verifies,
        };
        let mut a = Authenticator::new(
            Aaguid::new_empty(),
            self.passkey.clone(),
            person,
            RustCryptoBackend,
        );
        a.set_make_credentials_with_signature_counter(self.counts);
        a
    }

    /// `navigator.credentials.create()` on a page at `origin`.
    pub async fn create(
        &mut self,
        origin: &str,
        options: &CreationChallengeResponse,
    ) -> RegisterPublicKeyCredential {
        let mut options = serde_json::to_value(options).unwrap();
        if !self.verifies {
            options["publicKey"]["authenticatorSelection"]["userVerification"] =
                json!("discouraged");
        }
        let options: CredentialCreationOptions = serde_json::from_value(options).unwrap();
        let mut client = Client::new(self.authenticator()).allows_insecure_localhost(true);
        let made = client
            .register(&Url::parse(origin).unwrap(), options, DefaultClientData)
            .await
            .unwrap();
        self.passkey = client.authenticator().store().clone();
        serde_json::from_value(json!({
            "id": made.id,
            "rawId": b64(&made.raw_id),
            "type": "public-key",
            "response": {
                "attestationObject": b64(&made.response.attestation_object),
                "clientDataJSON": b64(&made.response.client_data_json),
            },
        }))
        .unwrap()
    }

    /// `navigator.credentials.get()` on a page at `origin`.
    pub async fn get(
        &mut self,
        origin: &str,
        options: &RequestChallengeResponse,
    ) -> PublicKeyCredential {
        let mut options = serde_json::to_value(options).unwrap();
        if !self.verifies {
            options["publicKey"]["userVerification"] = json!("discouraged");
        }
        let options: CredentialRequestOptions = serde_json::from_value(options).unwrap();
        let mut client = Client::new(self.authenticator()).allows_insecure_localhost(true);
        let made = client
            .authenticate(&Url::parse(origin).unwrap(), options, DefaultClientData)
            .await
            .unwrap();
        self.passkey = client.authenticator().store().clone();
        serde_json::from_value(json!({
            "id": made.id,
            "rawId": b64(&made.raw_id),
            "type": "public-key",
            "response": {
                "authenticatorData": b64(&made.response.authenticator_data),
                "clientDataJSON": b64(&made.response.client_data_json),
                "signature": b64(&made.response.signature),
                "userHandle": made.response.user_handle.as_ref().map(|h| b64(h)),
            },
        }))
        .unwrap()
    }
}

fn b64(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// The same new passkey presented for another ceremony. Nothing signs a
/// registration (no attestation is asked for), so anyone can do this.
pub fn replay(
    made: &RegisterPublicKeyCredential,
    options: &CreationChallengeResponse,
) -> RegisterPublicKeyCredential {
    let mut client_data: Value = serde_json::from_slice(&made.response.client_data_json).unwrap();
    client_data["challenge"] = json!(b64(&options.public_key.challenge));
    let mut again = made.clone();
    again.response.client_data_json = client_data.to_string().into_bytes();
    again
}

/// Rewrites the client data to say that the page was at `origin`.
pub fn said_from(client_data_json: &mut Vec<u8>, origin: &str) {
    let mut client_data: Value = serde_json::from_slice(client_data_json).unwrap();
    client_data["origin"] = json!(origin);
    *client_data_json = client_data.to_string().into_bytes();
}
