//! ID token lifetime and issued-at integration tests.
//!
//! These tests exercise the two knobs `SubjectBuilder` exposes for
//! controlling the token's `iat` and `exp` claims:
//!
//! - `.expires_in(Duration)`—how long the token is valid from
//!   its `iat`. Defaults to one hour.
//! - `.issued_at(SystemTime)`—the absolute moment to use for
//!   `iat`. Defaults to `SystemTime::now()` at mint time.
//!
//! Together these let a test mint an already-expired token (by
//! backdating `iat` further than the lifetime) or a token that
//! is valid for a deliberately short window. The default-path
//! tests in `discovery_jwks.rs` and `userinfo.rs` keep covering
//! the unconfigured one-hour case; this file owns the override
//! and rejection-path coverage.

#![cfg(feature = "native")]

use std::time::{Duration, SystemTime};

use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode};
use mockoidc_kit::{MockIssuer, SigningAlgorithm};
use reqwest::StatusCode;
use serde_json::Value;

/// With no knobs touched, a freshly minted token has `exp` set
/// exactly one hour after `iat`. Pinning the default here means a
/// future change to `DEFAULT_LIFETIME` cannot ship silently—any
/// drift forces this assertion to be updated, which is the point
/// at which a reviewer can ask "is the new default deliberate?".
#[tokio::test]
async fn default_lifetime_is_one_hour() {
	let issuer = MockIssuer::start(SigningAlgorithm::Rs256)
		.await
		.expect("start issuer");
	let token = issuer.subject("alice").mint_id_token();

	let claims = decode_unverified_lifetime_fields(&issuer, &token).await;
	let issued_at = claims["iat"].as_u64().expect("iat is u64");
	let expires_at = claims["exp"].as_u64().expect("exp is u64");

	assert_eq!(expires_at - issued_at, 3600);
}

/// `.expires_in(Duration)` sets `exp - iat` to the supplied
/// duration. Verifies the override actually plumbs through to
/// the signed payload, not just the builder's internal state.
#[tokio::test]
async fn expires_in_overrides_lifetime() {
	let issuer = MockIssuer::start(SigningAlgorithm::Rs256)
		.await
		.expect("start issuer");
	let token = issuer
		.subject("alice")
		.expires_in(Duration::from_mins(2))
		.mint_id_token();

	let claims = decode_unverified_lifetime_fields(&issuer, &token).await;
	let issued_at = claims["iat"].as_u64().expect("iat is u64");
	let expires_at = claims["exp"].as_u64().expect("exp is u64");

	assert_eq!(expires_at - issued_at, 120);
}

/// `.issued_at(SystemTime)` controls the `iat` claim. We pick a
/// fixed UNIX timestamp to avoid clock-drift flakiness and assert
/// the token's `iat` matches it byte-for-byte.
#[tokio::test]
async fn issued_at_overrides_iat() {
	let issuer = MockIssuer::start(SigningAlgorithm::Rs256)
		.await
		.expect("start issuer");

	// 2024-01-01T00:00:00Z—an arbitrary fixed point that is
	// far enough in the past that the default 1h lifetime
	// renders the token expired, which is fine because this
	// test only inspects `iat` and uses the lifetime-aware
	// decoder helper that does not validate `exp`.
	// 2024-01-01T00:00:00Z as seconds since the epoch—the value
	// asserted on `iat` below. `from_secs` is also the readable
	// form for a wall-clock instant. `duration_suboptimal_units`
	// is allowed because the value divides evenly into days, so
	// the lint demands `from_days`, which is still unstable
	// (rust-lang/rust#120301)—there is no stable lint-clean
	// spelling of this timestamp.
	#[allow(clippy::duration_suboptimal_units)]
	let fixed_iat = SystemTime::UNIX_EPOCH + Duration::from_secs(1_704_067_200);
	let token = issuer.subject("alice").issued_at(fixed_iat).mint_id_token();

	let claims = decode_unverified_lifetime_fields(&issuer, &token).await;
	assert_eq!(claims["iat"], 1_704_067_200);
}

/// An already-expired token must be rejected by `/userinfo`.
/// Built by backdating `iat` two hours and setting a one-hour
/// lifetime, so `exp` lands an hour in the past at mint time.
/// This is the rejection-path canary: it proves the verifier
/// in the userinfo handler actually consults `exp` rather than
/// just checking the signature.
#[tokio::test]
async fn expired_token_is_rejected_by_userinfo() {
	let issuer = MockIssuer::start(SigningAlgorithm::Rs256)
		.await
		.expect("start issuer");

	let two_hours_ago = SystemTime::now() - Duration::from_hours(2);
	let expired = issuer
		.subject("alice")
		.issued_at(two_hours_ago)
		.expires_in(Duration::from_hours(1))
		.mint_id_token();

	let client = reqwest::Client::new();
	let response = client
		.get(format!("{}/userinfo", issuer.issuer()))
		.bearer_auth(&expired)
		.send()
		.await
		.expect("fetch userinfo");

	assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

/// Decodes a token using the issuer's published JWKS but with
/// `exp` validation switched off, so tests inspecting `iat`/`exp`
/// can decode tokens that are already expired (which would
/// otherwise be rejected before the test ever sees the claims).
/// Signature, algorithm, and `iss` are still checked—we want to
/// fail loudly if the token does not actually come from this
/// issuer's signing key.
async fn decode_unverified_lifetime_fields(issuer: &MockIssuer, token: &str) -> Value {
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
	validation.validate_aud = false;
	validation.validate_exp = false;
	decode::<Value>(token, &decoding, &validation)
		.expect("verify token signature")
		.claims
}
