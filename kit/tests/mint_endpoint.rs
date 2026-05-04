//! `/mint` admin endpoint integration tests.
//!
//! `/mint` is the over-the-wire entry point non-Rust test
//! clients use to obtain freshly signed JWTs. It is gated by an
//! admin secret and only registered when the issuer is started
//! with `StartOptions::admin_secret = Some(_)`. This file
//! exercises the four contract surfaces that matter:
//!
//! 1. The endpoint is genuinely absent (404) when no admin
//!    secret is configured—a misconfiguration must not silently
//!    expose a signing oracle.
//! 2. The endpoint requires the configured bearer secret
//!    exactly—missing or wrong bearers must 401, not leak even
//!    the existence of the endpoint to unauthenticated callers
//!    (we treat 401 as "exists but locked"; that is acceptable
//!    when the operator has chosen to enable it).
//! 3. A successful mint produces a token that verifies against
//!    the issuer's published JWKS, with the requested subject,
//!    audience, and custom claims all reflected.
//! 4. Optional fields default sensibly (audience to `mockoidc`,
//!    expires-in to one hour) so a bare `{"sub":"..."}` body
//!    still produces a usable token.

#![cfg(feature = "native")]

use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode};
use mockoidc_kit::{MockIssuer, StartOptions};
use reqwest::StatusCode;
use serde_json::{Value, json};

const ADMIN_SECRET: &str = "test-admin-secret";

/// `/mint` is not registered when the issuer is started without
/// an admin secret. Hits 404, not 401—the route literally does
/// not exist on the router. This test guards the
/// "misconfiguration is safe" property: forgetting to set the
/// admin secret never accidentally exposes the endpoint with a
/// blank or empty secret.
#[tokio::test]
async fn mint_returns_404_when_admin_secret_not_configured() {
	let issuer = MockIssuer::start().await.expect("start issuer");
	let client = reqwest::Client::new();

	let response = client
		.post(format!("{}/mint", issuer.issuer()))
		.bearer_auth(ADMIN_SECRET)
		.json(&json!({ "sub": "alice" }))
		.send()
		.await
		.expect("post /mint");

	assert_eq!(response.status(), StatusCode::NOT_FOUND);
}

/// With an admin secret configured, requests without an
/// `Authorization` header get 401 with a `WWW-Authenticate:
/// Bearer` challenge (RFC 6750 §3). Mirrors the contract on
/// `/userinfo`: present an authentic bearer or be rejected.
#[tokio::test]
async fn mint_requires_admin_bearer() {
	let issuer = start_with_admin_secret().await;
	let client = reqwest::Client::new();

	let response = client
		.post(format!("{}/mint", issuer.issuer()))
		.json(&json!({ "sub": "alice" }))
		.send()
		.await
		.expect("post /mint");

	assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
	let challenge = response
		.headers()
		.get("www-authenticate")
		.expect("WWW-Authenticate header present on 401")
		.to_str()
		.expect("WWW-Authenticate header is ASCII");
	assert!(
		challenge.starts_with("Bearer"),
		"WWW-Authenticate uses the Bearer scheme: {challenge}",
	);
}

/// A bearer that is not the configured admin secret is
/// rejected. Plain string comparison; we don't claim
/// constant-time properties for an in-memory test mock.
#[tokio::test]
async fn mint_rejects_wrong_admin_bearer() {
	let issuer = start_with_admin_secret().await;
	let client = reqwest::Client::new();

	let response = client
		.post(format!("{}/mint", issuer.issuer()))
		.bearer_auth("definitely-not-the-secret")
		.json(&json!({ "sub": "alice" }))
		.send()
		.await
		.expect("post /mint");

	assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

/// The happy path: a valid admin bearer plus a fully populated
/// request body produces a JWT that verifies against the
/// issuer's JWKS and carries every requested claim. This is the
/// canary that proves the endpoint actually mints, not just
/// returns 200.
#[tokio::test]
async fn mint_returns_token_carrying_requested_claims() {
	let issuer = start_with_admin_secret().await;
	let client = reqwest::Client::new();

	let response = client
		.post(format!("{}/mint", issuer.issuer()))
		.bearer_auth(ADMIN_SECRET)
		.json(&json!({
			"sub": "alice",
			"audience": "custom-audience",
			"expires_in_secs": 600,
			"claims": {
				"email": "alice@example.com",
				"groups": ["admins", "engineers"]
			}
		}))
		.send()
		.await
		.expect("post /mint");

	assert_eq!(response.status(), StatusCode::OK);
	let body: Value = response.json().await.expect("parse mint response");
	let token = body["token"].as_str().expect("token field is a string");

	let claims = verify_token(&issuer, token, "custom-audience").await;
	assert_eq!(claims["sub"], "alice");
	assert_eq!(claims["aud"], "custom-audience");
	assert_eq!(claims["email"], "alice@example.com");
	assert_eq!(claims["groups"], json!(["admins", "engineers"]));

	// Lifetime sanity: `exp - iat` should equal the requested
	// 600s. This is the only assertion that proves the
	// `expires_in_secs` knob actually plumbs through to the
	// signed payload rather than being ignored.
	let issued_at = claims["iat"].as_u64().expect("iat is u64");
	let expires_at = claims["exp"].as_u64().expect("exp is u64");
	assert_eq!(expires_at - issued_at, 600);
}

/// A minimal request body with only `sub` set still produces a
/// valid token, with `audience` defaulting to `"mockoidc"` and
/// the lifetime defaulting to one hour. Pinning the defaults
/// here means a future change to either constant cannot ship
/// silently.
#[tokio::test]
async fn mint_applies_default_audience_and_lifetime() {
	let issuer = start_with_admin_secret().await;
	let client = reqwest::Client::new();

	let response = client
		.post(format!("{}/mint", issuer.issuer()))
		.bearer_auth(ADMIN_SECRET)
		.json(&json!({ "sub": "bob" }))
		.send()
		.await
		.expect("post /mint");

	assert_eq!(response.status(), StatusCode::OK);
	let body: Value = response.json().await.expect("parse mint response");
	let token = body["token"].as_str().expect("token field is a string");

	let claims = verify_token(&issuer, token, "mockoidc").await;
	assert_eq!(claims["sub"], "bob");
	assert_eq!(claims["aud"], "mockoidc");

	let issued_at = claims["iat"].as_u64().expect("iat is u64");
	let expires_at = claims["exp"].as_u64().expect("exp is u64");
	assert_eq!(expires_at - issued_at, 3600);
}

/// Boots an issuer with `ADMIN_SECRET` configured. Used by every
/// test except the 404 case to keep the boilerplate out of the
/// test bodies.
async fn start_with_admin_secret() -> MockIssuer {
	MockIssuer::start_with(StartOptions::default().with_admin_secret(ADMIN_SECRET))
		.await
		.expect("start issuer")
}

/// Verifies a token against the given issuer's published JWKS,
/// asserting `iss` and `aud`. Returns the decoded claims so the
/// caller can layer additional assertions.
async fn verify_token(issuer: &MockIssuer, token: &str, expected_audience: &str) -> Value {
	let jwks: Value = reqwest::get(format!("{}/jwks", issuer.issuer()))
		.await
		.expect("fetch jwks")
		.json()
		.await
		.expect("parse jwks json");
	let key = &jwks["keys"][0];
	let modulus = key["n"].as_str().expect("modulus");
	let exponent = key["e"].as_str().expect("exponent");
	let decoding = DecodingKey::from_rsa_components(modulus, exponent).expect("decoding key");

	let mut validation = Validation::new(Algorithm::RS256);
	validation.set_issuer(&[issuer.issuer()]);
	validation.set_audience(&[expected_audience]);
	decode::<Value>(token, &decoding, &validation)
		.expect("verify minted token against jwks")
		.claims
}
