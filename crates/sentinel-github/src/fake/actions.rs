//! Signs what GitHub's issuer of workflow tokens signs. The claims are those of the example in "OpenID Connect"
//! (docs.github.com, Actions, concepts, security) and `workflow_sha` of its reference: all are strings, the numbers of GitHub's objects too, but the times.

use aws_lc_rs::{
    rand::SystemRandom,
    rsa::{KeyPair, KeySize},
    signature::{KeyPair as _, RSA_PKCS1_SHA256},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use sentinel_core::UnixMillis;
use serde_json::{Value, json};

pub struct Signer {
    id: String,
    key: KeyPair,
}

impl Signer {
    pub fn new(id: &str) -> Signer {
        Signer {
            id: id.to_owned(),
            key: KeyPair::generate(KeySize::Rsa2048).expect("an RSA key"),
        }
    }

    /// What `/.well-known/jwks` of the issuer answers.
    pub fn keys(&self) -> Value {
        // PKCS #1: a sequence of the modulus, which has 256 bytes behind a zero, and the exponent 65537.
        let public = self.key.public_key().as_ref();
        json!({"keys": [{
            "kty": "RSA",
            "alg": "RS256",
            "use": "sig",
            "kid": self.id,
            "n": URL_SAFE_NO_PAD.encode(&public[9..265]),
            "e": "AQAB",
        }]})
    }

    /// The claims of a push to `octo-org/octo-repo`, whose numbers are 65 and 74 as in the documentation.
    pub fn claims(&self, issuer: &str, audience: &str, git_ref: &str, now: UnixMillis) -> Value {
        let now = now.0 / 1000;
        json!({
            "jti": "example-id",
            "sub": format!("repo:octo-org/octo-repo:ref:{git_ref}"),
            "aud": audience,
            "ref": git_ref,
            "sha": "0123456789abcdef0123456789abcdef01234567",
            "workflow_sha": "0123456789abcdef0123456789abcdef01234567",
            "repository": "octo-org/octo-repo",
            "repository_owner": "octo-org",
            "actor_id": "12",
            "repository_visibility": "private",
            "repository_id": "74",
            "repository_owner_id": "65",
            "run_id": "9001",
            "run_number": "10",
            "run_attempt": "2",
            "runner_environment": "github-hosted",
            "actor": "octocat",
            "workflow": "example-workflow",
            "head_ref": "",
            "base_ref": "",
            "event_name": "push",
            "ref_type": "branch",
            "iss": issuer,
            "nbf": now - 300,
            "exp": now + 300,
            "iat": now,
        })
    }

    pub fn sign(&self, claims: &Value) -> String {
        let header =
            json!({"typ": "JWT", "alg": "RS256", "x5t": "example-thumbprint", "kid": self.id});
        let encode = |value: &Value| URL_SAFE_NO_PAD.encode(value.to_string());
        let text = format!("{}.{}", encode(&header), encode(claims));
        let mut signature = vec![0; self.key.public_modulus_len()];
        self.key
            .sign(
                &RSA_PKCS1_SHA256,
                &SystemRandom::new(),
                text.as_bytes(),
                &mut signature,
            )
            .expect("a signature");
        format!("{text}.{}", URL_SAFE_NO_PAD.encode(signature))
    }
}
