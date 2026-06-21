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
use mockoidc_kit::{MockIssuer, SigningAlgorithm, StartOptions};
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
	let issuer = MockIssuer::start(SigningAlgorithm::Rs256)
		.await
		.expect("start issuer");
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

/// `aud` is accepted as the JWT-shaped audience field. A caller
/// writing `aud` (the natural JWT claim name) previously had it
/// silently dropped and fell back to the default audience; this
/// pins the field through to the minted token's `aud` claim.
#[tokio::test]
async fn mint_accepts_aud_alias() {
	let issuer = start_with_admin_secret().await;
	let client = reqwest::Client::new();

	let response = client
		.post(format!("{}/mint", issuer.issuer()))
		.bearer_auth(ADMIN_SECRET)
		.json(&json!({ "sub": "u", "aud": "my-aud" }))
		.send()
		.await
		.expect("post /mint");

	assert_eq!(response.status(), StatusCode::OK);
	let body: Value = response.json().await.expect("parse mint response");
	let token = body["access_token"]
		.as_str()
		.expect("access_token field is a string");

	let claims = verify_token(&issuer, token, "my-aud").await;
	assert_eq!(claims["aud"], "my-aud");
}

/// When both `aud` and the deprecated `audience` field are
/// present, `aud` wins—it is the canonical JWT name and the
/// handler resolves the precedence with `aud.or(audience)`. This
/// is the case a serde alias could not express deterministically.
#[tokio::test]
async fn mint_aud_wins_over_audience_when_both_present() {
	let issuer = start_with_admin_secret().await;
	let client = reqwest::Client::new();

	let response = client
		.post(format!("{}/mint", issuer.issuer()))
		.bearer_auth(ADMIN_SECRET)
		.json(&json!({ "sub": "u", "aud": "primary", "audience": "secondary" }))
		.send()
		.await
		.expect("post /mint");

	assert_eq!(response.status(), StatusCode::OK);
	let body: Value = response.json().await.expect("parse mint response");
	let token = body["access_token"]
		.as_str()
		.expect("access_token field is a string");

	let claims = verify_token(&issuer, token, "primary").await;
	assert_eq!(claims["aud"], "primary");
}

/// Top-level fields outside the known set flow into the token as
/// custom claims, so a caller can hand-shape a JWT payload
/// (`{"sub":..,"aud":..,"groups":..}`) without wrapping the
/// custom claims in a `claims` block.
#[tokio::test]
async fn mint_top_level_extra_claims_flow_into_jwt() {
	let issuer = start_with_admin_secret().await;
	let client = reqwest::Client::new();

	let response = client
		.post(format!("{}/mint", issuer.issuer()))
		.bearer_auth(ADMIN_SECRET)
		.json(&json!({ "sub": "u", "aud": "a", "groups": ["g1"] }))
		.send()
		.await
		.expect("post /mint");

	assert_eq!(response.status(), StatusCode::OK);
	let body: Value = response.json().await.expect("parse mint response");
	let token = body["access_token"]
		.as_str()
		.expect("access_token field is a string");

	let claims = verify_token(&issuer, token, "a").await;
	assert_eq!(claims["groups"], json!(["g1"]));
}

/// The explicit `claims` block still works exactly as before, so
/// callers that wrap their custom claims keep functioning.
#[tokio::test]
async fn mint_explicit_claims_block_still_works() {
	let issuer = start_with_admin_secret().await;
	let client = reqwest::Client::new();

	let response = client
		.post(format!("{}/mint", issuer.issuer()))
		.bearer_auth(ADMIN_SECRET)
		.json(&json!({ "sub": "u", "aud": "a", "claims": { "role": "admin" } }))
		.send()
		.await
		.expect("post /mint");

	assert_eq!(response.status(), StatusCode::OK);
	let body: Value = response.json().await.expect("parse mint response");
	let token = body["access_token"]
		.as_str()
		.expect("access_token field is a string");

	let claims = verify_token(&issuer, token, "a").await;
	assert_eq!(claims["role"], "admin");
}

/// When the same key appears both top-level and inside the
/// explicit `claims` block, the top-level value wins—it is the
/// more local, more specific spelling for this call. This pins
/// the documented merge direction.
#[tokio::test]
async fn mint_extra_claim_overrides_explicit_block_on_conflict() {
	let issuer = start_with_admin_secret().await;
	let client = reqwest::Client::new();

	let response = client
		.post(format!("{}/mint", issuer.issuer()))
		.bearer_auth(ADMIN_SECRET)
		.json(&json!({
			"sub": "u",
			"aud": "a",
			"groups": ["top"],
			"claims": { "groups": ["nested"] }
		}))
		.send()
		.await
		.expect("post /mint");

	assert_eq!(response.status(), StatusCode::OK);
	let body: Value = response.json().await.expect("parse mint response");
	let token = body["access_token"]
		.as_str()
		.expect("access_token field is a string");

	let claims = verify_token(&issuer, token, "a").await;
	assert_eq!(claims["groups"], json!(["top"]));
}

/// The response carries both the OAuth 2.0 `access_token` name
/// and the deprecated `token` alias, with the same value, so
/// consumer code reading either key works through the deprecation
/// window.
#[tokio::test]
async fn mint_response_has_both_access_token_and_token_aliases() {
	let issuer = start_with_admin_secret().await;
	let client = reqwest::Client::new();

	let response = client
		.post(format!("{}/mint", issuer.issuer()))
		.bearer_auth(ADMIN_SECRET)
		.json(&json!({ "sub": "u", "aud": "a" }))
		.send()
		.await
		.expect("post /mint");

	assert_eq!(response.status(), StatusCode::OK);
	let body: Value = response.json().await.expect("parse mint response");

	let access_token = body["access_token"]
		.as_str()
		.expect("access_token field is a string");
	let token = body["token"].as_str().expect("token field is a string");
	assert_eq!(access_token, token, "both keys carry the same token");
	assert_eq!(body["token_type"], "Bearer");
	assert!(body["expires_in"].is_number(), "expires_in is numeric");
}

/// Boots an issuer with `ADMIN_SECRET` configured. Used by every
/// test except the 404 case to keep the boilerplate out of the
/// test bodies.
async fn start_with_admin_secret() -> MockIssuer {
	MockIssuer::start_with(
		StartOptions::new(SigningAlgorithm::Rs256).with_admin_secret(ADMIN_SECRET),
	)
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
