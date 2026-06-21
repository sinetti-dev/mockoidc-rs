//! `POST /token` (RFC 8693 token exchange) integration tests.
//!
//! Walks the four contract surfaces of the endpoint:
//!
//! 1. Wrong `grant_type` → 400 `unsupported_grant_type`.
//! 2. Missing `subject_token` (or `subject_token_type`) → 400
//!    `invalid_request`.
//! 3. Subject token that does not verify → 400 `invalid_grant`.
//!    This is the canary for the signature gate—without it,
//!    anyone could exchange a forged token for a freshly
//!    signed one.
//! 4. Happy path: a valid subject token, optional audience
//!    override, and claim propagation. The new token must
//!    verify against the issuer's JWKS, carry the requested
//!    audience, and preserve non-JWT-lifecycle claims from
//!    the original.

#![cfg(feature = "native")]

use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode};
use mockoidc_kit::{MockIssuer, SigningAlgorithm};
use reqwest::StatusCode;
use serde_json::{Value, json};

const GRANT_TOKEN_EXCHANGE: &str = "urn:ietf:params:oauth:grant-type:token-exchange";
const TOKEN_TYPE_JWT: &str = "urn:ietf:params:oauth:token-type:jwt";

/// `grant_type=client_credentials` (or any other value) is
/// rejected with `unsupported_grant_type`. Pins the contract
/// that the kit only implements one grant; a future slice
/// adding a second grant will need to update this test.
#[tokio::test]
async fn token_endpoint_rejects_unsupported_grant_type() {
	let issuer = MockIssuer::start(SigningAlgorithm::Rs256)
		.await
		.expect("start issuer");
	let client = reqwest::Client::new();

	let response = client
		.post(format!("{}/token", issuer.issuer()))
		.form(&[
			("grant_type", "client_credentials"),
			("subject_token", "anything"),
			("subject_token_type", TOKEN_TYPE_JWT),
		])
		.send()
		.await
		.expect("post /token");

	assert_eq!(response.status(), StatusCode::BAD_REQUEST);
	let body: Value = response.json().await.expect("parse error response");
	assert_eq!(body["error"], "unsupported_grant_type");
}

/// Missing `subject_token` is `invalid_request`. RFC 8693 §2.1
/// makes both `subject_token` and `subject_token_type`
/// REQUIRED; the test pins the missing-token half of that
/// invariant.
#[tokio::test]
async fn token_endpoint_rejects_missing_subject_token() {
	let issuer = MockIssuer::start(SigningAlgorithm::Rs256)
		.await
		.expect("start issuer");
	let client = reqwest::Client::new();

	let response = client
		.post(format!("{}/token", issuer.issuer()))
		.form(&[
			("grant_type", GRANT_TOKEN_EXCHANGE),
			("subject_token_type", TOKEN_TYPE_JWT),
		])
		.send()
		.await
		.expect("post /token");

	assert_eq!(response.status(), StatusCode::BAD_REQUEST);
	let body: Value = response.json().await.expect("parse error response");
	assert_eq!(body["error"], "invalid_request");
}

/// A subject token that does not verify against the JWKS is
/// `invalid_grant`. This is the load-bearing security
/// invariant: without the signature gate, anyone could trade
/// a forged token for a kit-signed one. The test uses an
/// obvious-garbage string so the failure mode is clearly the
/// signature path, not parsing.
#[tokio::test]
async fn token_endpoint_rejects_unverifiable_subject_token() {
	let issuer = MockIssuer::start(SigningAlgorithm::Rs256)
		.await
		.expect("start issuer");
	let client = reqwest::Client::new();

	let response = client
		.post(format!("{}/token", issuer.issuer()))
		.form(&[
			("grant_type", GRANT_TOKEN_EXCHANGE),
			("subject_token", "not-a-real-jwt"),
			("subject_token_type", TOKEN_TYPE_JWT),
		])
		.send()
		.await
		.expect("post /token");

	assert_eq!(response.status(), StatusCode::BAD_REQUEST);
	let body: Value = response.json().await.expect("parse error response");
	assert_eq!(body["error"], "invalid_grant");
}

/// Happy path with a custom `audience`: the subject token's
/// signature verifies, the new token carries the requested
/// audience, and non-JWT claims (`email`, `groups`, custom
/// namespaced attributes) propagate from the subject token to
/// the new token. This is the canary that proves token
/// exchange does what RFC 8693 promises—issue a fresh token
/// for a different audience while preserving identity.
#[tokio::test]
async fn token_endpoint_returns_new_token_with_propagated_claims() {
	let issuer = MockIssuer::start(SigningAlgorithm::Rs256)
		.await
		.expect("start issuer");
	let subject_token = issuer
		.subject("alice")
		.claim("email", "alice@example.com")
		.claim("groups", json!(["admins", "engineers"]))
		.claim("https://example.test/teams", json!(["alpha-ops"]))
		.mint_id_token();

	let client = reqwest::Client::new();
	let response = client
		.post(format!("{}/token", issuer.issuer()))
		.form(&[
			("grant_type", GRANT_TOKEN_EXCHANGE),
			("subject_token", subject_token.as_str()),
			("subject_token_type", TOKEN_TYPE_JWT),
			("audience", "downstream-service"),
		])
		.send()
		.await
		.expect("post /token");

	assert_eq!(response.status(), StatusCode::OK);
	let body: Value = response.json().await.expect("parse token response");

	// Response shape per RFC 8693 §2.2.1.
	assert_eq!(body["token_type"], "Bearer");
	assert_eq!(body["issued_token_type"], TOKEN_TYPE_JWT);
	assert_eq!(body["expires_in"], 3600);
	let new_token = body["access_token"].as_str().expect("access_token");

	// New token verifies against the issuer's JWKS and carries
	// the requested audience.
	let claims = verify_token(&issuer, new_token, "downstream-service").await;
	assert_eq!(claims["sub"], "alice");
	assert_eq!(claims["aud"], "downstream-service");
	assert_eq!(claims["iss"], issuer.issuer());

	// Non-JWT claims propagate verbatim.
	assert_eq!(claims["email"], "alice@example.com");
	assert_eq!(claims["groups"], json!(["admins", "engineers"]));
	assert_eq!(claims["https://example.test/teams"], json!(["alpha-ops"]),);
}

/// Happy path with no `audience` field in the request: the
/// new token defaults to the kit's default audience
/// (`mockoidc`). Pins the default-application path so a future
/// change to the constant cannot ship silently.
#[tokio::test]
async fn token_endpoint_uses_default_audience_when_unspecified() {
	let issuer = MockIssuer::start(SigningAlgorithm::Rs256)
		.await
		.expect("start issuer");
	let subject_token = issuer.subject("bob").mint_id_token();

	let client = reqwest::Client::new();
	let response = client
		.post(format!("{}/token", issuer.issuer()))
		.form(&[
			("grant_type", GRANT_TOKEN_EXCHANGE),
			("subject_token", subject_token.as_str()),
			("subject_token_type", TOKEN_TYPE_JWT),
		])
		.send()
		.await
		.expect("post /token");

	assert_eq!(response.status(), StatusCode::OK);
	let body: Value = response.json().await.expect("parse token response");
	let new_token = body["access_token"].as_str().expect("access_token");

	let claims = verify_token(&issuer, new_token, "mockoidc").await;
	assert_eq!(claims["sub"], "bob");
	assert_eq!(claims["aud"], "mockoidc");
}

/// Verifies a token against the given issuer's JWKS, asserting
/// `iss` and `aud`. Returns the decoded claims so the caller
/// can layer additional assertions.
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
		.expect("verify exchanged token")
		.claims
}
