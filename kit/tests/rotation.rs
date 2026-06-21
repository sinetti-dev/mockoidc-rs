//! Key-rotation integration tests.
//!
//! A JWKS-consuming verifier's hardest case is rotation: a token
//! signed by a retiring key must keep validating while that key is
//! still published, and a token signed by the new key must
//! validate immediately. These tests drive the issuer through a
//! rotation and assert both sides of that overlap window, plus the
//! explicit (non-time-based) expiry that ends it.
//!
//! `/userinfo` is the validation oracle: it returns 200 for a
//! bearer that verifies against any active key and 401 otherwise,
//! which is exactly "does this token still validate against the
//! issuer's published keys".

#![cfg(feature = "native")]

use jsonwebtoken::decode_header;
use mockoidc_kit::{MockIssuer, SigningAlgorithm, StartOptions};
use reqwest::StatusCode;
use serde_json::Value;

/// A token minted before a rotation still validates afterwards,
/// while its key remains in the ring—and both the old and new
/// `kid` are published in the JWKS during the overlap.
#[tokio::test]
async fn token_from_retiring_key_validates_during_overlap() {
	let issuer = MockIssuer::start(SigningAlgorithm::Rs256)
		.await
		.expect("start issuer");

	let token_a = issuer.subject("alice").mint_id_token();
	let kid_a = token_kid(&token_a);

	let kid_b = issuer.rotate().expect("rotate");

	// Both keys are published during the grace window.
	let kids = jwks_kids(&issuer).await;
	assert!(
		kids.contains(&kid_a),
		"retiring key still in JWKS: {kids:?}"
	);
	assert!(kids.contains(&kid_b), "new key in JWKS: {kids:?}");

	// The pre-rotation token still validates against the retiring
	// key.
	assert_eq!(userinfo_status(&issuer, &token_a).await, StatusCode::OK);
}

/// A token minted after a rotation is signed by the new current
/// key and validates immediately.
#[tokio::test]
async fn token_from_new_key_validates_immediately() {
	let issuer = MockIssuer::start(SigningAlgorithm::Rs256)
		.await
		.expect("start issuer");

	let kid_b = issuer.rotate().expect("rotate");

	let token_b = issuer.subject("alice").mint_id_token();
	assert_eq!(token_kid(&token_b), kid_b, "new token uses the new key");
	assert_eq!(userinfo_status(&issuer, &token_b).await, StatusCode::OK);
}

/// Expiring a retired key ends its grace window: it leaves the
/// JWKS and a token it signed no longer validates.
#[tokio::test]
async fn expired_key_leaves_jwks() {
	let issuer = MockIssuer::start(SigningAlgorithm::Rs256)
		.await
		.expect("start issuer");

	let token_a = issuer.subject("alice").mint_id_token();
	let kid_a = token_kid(&token_a);
	issuer.rotate().expect("rotate");

	// While retiring, the old token still validates.
	assert_eq!(userinfo_status(&issuer, &token_a).await, StatusCode::OK);

	assert!(issuer.expire(&kid_a), "kid_a was a retiring key");

	let kids = jwks_kids(&issuer).await;
	assert!(
		!kids.contains(&kid_a),
		"expired key gone from JWKS: {kids:?}"
	);
	assert_eq!(
		userinfo_status(&issuer, &token_a).await,
		StatusCode::UNAUTHORIZED,
		"token from an expired key no longer validates",
	);
}

/// Rotating across algorithms (RS256 -> ES256) leaves both key
/// shapes in the JWKS during the overlap, and the new key signs
/// validating tokens.
#[tokio::test]
async fn rotation_across_algorithms() {
	let issuer = MockIssuer::start(SigningAlgorithm::Rs256)
		.await
		.expect("start issuer");

	let rsa_token = issuer.subject("alice").mint_id_token();
	issuer
		.rotate_to(SigningAlgorithm::Es256)
		.expect("rotate to ES256");

	// JWKS carries both an RSA and an EC key during the overlap.
	let jwks = fetch_jwks(&issuer).await;
	let key_types: Vec<&str> = jwks["keys"]
		.as_array()
		.expect("keys array")
		.iter()
		.map(|key| key["kty"].as_str().expect("kty"))
		.collect();
	assert!(key_types.contains(&"RSA"), "RSA key present: {key_types:?}");
	assert!(key_types.contains(&"EC"), "EC key present: {key_types:?}");

	// The retiring RSA token still validates, and a fresh token
	// (now ES256) does too.
	assert_eq!(userinfo_status(&issuer, &rsa_token).await, StatusCode::OK);
	let ec_token = issuer.subject("bob").mint_id_token();
	assert_eq!(token_alg(&ec_token), "ES256");
	assert_eq!(userinfo_status(&issuer, &ec_token).await, StatusCode::OK);
}

/// Derived `kid`s follow a predictable `<seed>-<generation>`
/// sequence: the first key keeps the bare seed, then each rotation
/// suffixes an incrementing counter.
#[tokio::test]
async fn kid_derivation_is_predictable() {
	let issuer =
		MockIssuer::start_with(StartOptions::new(SigningAlgorithm::Rs256).with_kid("seed"))
			.await
			.expect("start issuer");

	let first = issuer.subject("alice").mint_id_token();
	assert_eq!(token_kid(&first), "seed");

	assert_eq!(issuer.rotate().expect("rotate"), "seed-2");
	assert_eq!(issuer.rotate().expect("rotate"), "seed-3");
}

/// `rotate_with_kid` adopts the caller's exact identifier rather
/// than the derived one, and a token minted afterwards carries it.
#[tokio::test]
async fn rotate_with_kid_uses_supplied_identifier() {
	let issuer = MockIssuer::start(SigningAlgorithm::Rs256)
		.await
		.expect("start issuer");

	let returned = issuer.rotate_with_kid("custom-kid").expect("rotate");
	assert_eq!(returned, "custom-kid");

	let token = issuer.subject("alice").mint_id_token();
	assert_eq!(token_kid(&token), "custom-kid");
}

/// Decodes a token's `kid` header.
fn token_kid(token: &str) -> String {
	decode_header(token)
		.expect("decode header")
		.kid
		.expect("kid present in header")
}

/// Decodes a token's `alg` header as its JWS name.
fn token_alg(token: &str) -> String {
	format!("{:?}", decode_header(token).expect("decode header").alg).to_uppercase()
}

/// Fetches the issuer's JWKS document.
async fn fetch_jwks(issuer: &MockIssuer) -> Value {
	reqwest::get(format!("{}/jwks", issuer.issuer()))
		.await
		.expect("fetch jwks")
		.json()
		.await
		.expect("parse jwks json")
}

/// Collects the `kid` of every key in the issuer's JWKS.
async fn jwks_kids(issuer: &MockIssuer) -> Vec<String> {
	fetch_jwks(issuer)
		.await
		.get("keys")
		.and_then(Value::as_array)
		.expect("keys array")
		.iter()
		.map(|key| key["kid"].as_str().expect("kid string").to_string())
		.collect()
}

/// Returns the HTTP status of a `GET /userinfo` with `token` as
/// the bearer—200 if it validates against an active key, 401 if
/// not.
async fn userinfo_status(issuer: &MockIssuer, token: &str) -> StatusCode {
	reqwest::Client::new()
		.get(format!("{}/userinfo", issuer.issuer()))
		.bearer_auth(token)
		.send()
		.await
		.expect("fetch userinfo")
		.status()
}
