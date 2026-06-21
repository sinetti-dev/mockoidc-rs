//! `/userinfo` integration tests.
//!
//! The userinfo endpoint completes the read-only surface of the
//! OIDC core spec: a bearer-validating verifier presents a token
//! it received from a client, and the issuer returns the token's
//! claims as JSON. For that loop to be useful in a test harness,
//! the mock's `/userinfo` must:
//!
//! 1. Reject requests with no bearer—the most basic
//!    authentication contract; if it ever returns 200, every
//!    other security guarantee in the stack is moot.
//! 2. Reject bearers that don't verify against the JWKS the
//!    issuer publishes—mismatched signature, wrong algorithm,
//!    expired, wrong issuer—because consumers rely on
//!    `/userinfo` as a second gate behind their own JWT
//!    verification.
//! 3. Return the token's claims as JSON for valid bearers, with
//!    JWT-only claims (`iss`, `aud`, `exp`, `iat`) stripped, so
//!    the response is purely a user-attribute document and not
//!    a re-encoded copy of the token's lifecycle metadata.

#![cfg(feature = "native")]

use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
use mockoidc_kit::{MockIssuer, SigningAlgorithm};
use reqwest::StatusCode;
use rsa::RsaPrivateKey;
use rsa::pkcs1::EncodeRsaPrivateKey;
use serde_json::{Value, json};

/// No `Authorization` header at all → 401 with a
/// `WWW-Authenticate: Bearer` challenge per RFC 6750 §3. The
/// header is the canary for spec compliance: a strict client
/// uses it to recognise the failure as "needs a bearer" rather
/// than "endpoint is gone", and asserting on it pins the
/// behaviour against a regression that drops to a bare 401.
#[tokio::test]
async fn userinfo_requires_bearer_token() {
	let issuer = MockIssuer::start(SigningAlgorithm::Rs256)
		.await
		.expect("start issuer");

	let response = reqwest::get(format!("{}/userinfo", issuer.issuer()))
		.await
		.expect("fetch userinfo");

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

/// `Authorization: Bearer <garbage>` → 401. Covers the case where
/// the token is not even structurally a JWT, or is structurally a
/// JWT but does not verify against the issuer's signing key.
#[tokio::test]
async fn userinfo_rejects_invalid_bearer() {
	let issuer = MockIssuer::start(SigningAlgorithm::Rs256)
		.await
		.expect("start issuer");
	let client = reqwest::Client::new();

	let response = client
		.get(format!("{}/userinfo", issuer.issuer()))
		.bearer_auth("not-a-real-jwt")
		.send()
		.await
		.expect("fetch userinfo");

	assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

/// A JWT signed by an unrelated key, even if structurally
/// well-formed and bearing the mock's issuer URL, must be
/// rejected. This is the canary that proves verification actually
/// checks the signature against the published JWKS rather than
/// just parsing the payload.
#[tokio::test]
async fn userinfo_rejects_bearer_signed_by_different_key() {
	let issuer = MockIssuer::start(SigningAlgorithm::Rs256)
		.await
		.expect("start issuer");

	// Generate a fresh RSA keypair the mock has never seen. We
	// deliberately do NOT register this key with the mock—the
	// whole point is to forge a token that looks plausible but
	// cannot verify against the JWKS the mock advertises.
	let mut rng = rand::thread_rng();
	let private_key = RsaPrivateKey::new(&mut rng, 2048).expect("generate stranger key");
	let der = private_key.to_pkcs1_der().expect("encode stranger key");
	let encoding_key = EncodingKey::from_rsa_der(der.as_bytes());

	// Build a token with the mock's issuer URL so that
	// issuer-based validation alone would not reject it; only
	// the signature check should fail.
	let claims = json!({
		"iss": issuer.issuer(),
		"sub": "intruder",
		"aud": "mockoidc",
		"iat": 0,
		"exp": u64::MAX >> 1,
	});
	let mut header = Header::new(Algorithm::RS256);
	header.kid = Some("stranger-key".to_string());
	let forged = encode(&header, &claims, &encoding_key).expect("sign forged token");

	let client = reqwest::Client::new();
	let response = client
		.get(format!("{}/userinfo", issuer.issuer()))
		.bearer_auth(&forged)
		.send()
		.await
		.expect("fetch userinfo");

	assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

/// Valid bearer → 200 with the user's claims, with JWT-only
/// claims stripped. This is the happy-path canary for the entire
/// userinfo surface—if it works here, any bearer-validating
/// consumer configured against the mock will see the same
/// userinfo response shape it expects from a production issuer.
#[tokio::test]
async fn userinfo_returns_claims_for_valid_bearer() {
	let issuer = MockIssuer::start(SigningAlgorithm::Rs256)
		.await
		.expect("start issuer");

	let token = issuer
		.subject("alice")
		.claim("email", "alice@example.com")
		.claim("groups", json!(["admins", "engineers"]))
		.claim("https://example.test/teams", json!(["alpha-ops"]))
		.mint_id_token();

	let client = reqwest::Client::new();
	let response = client
		.get(format!("{}/userinfo", issuer.issuer()))
		.bearer_auth(&token)
		.send()
		.await
		.expect("fetch userinfo");

	assert_eq!(response.status(), StatusCode::OK);

	let claims: Value = response.json().await.expect("parse userinfo json");

	// User attributes round-trip cleanly.
	assert_eq!(claims["sub"], "alice");
	assert_eq!(claims["email"], "alice@example.com");
	assert_eq!(claims["groups"], json!(["admins", "engineers"]));
	assert_eq!(claims["https://example.test/teams"], json!(["alpha-ops"]),);

	// JWT-only claims must NOT appear in userinfo. A naive
	// downstream that copies the entire userinfo document into
	// a header would otherwise receive the token's lifecycle
	// metadata alongside the user's profile, which is both
	// confusing and a minor information leak.
	assert!(claims.get("iss").is_none(), "iss stripped from userinfo");
	assert!(claims.get("aud").is_none(), "aud stripped from userinfo");
	assert!(claims.get("exp").is_none(), "exp stripped from userinfo");
	assert!(claims.get("iat").is_none(), "iat stripped from userinfo");
}

/// `POST /userinfo` with the bearer in the `Authorization`
/// header behaves like the GET happy path. OIDC Core 1.0 §5.3
/// mandates support for both methods; this test pins POST
/// behaviour so a future refactor that accidentally limits
/// userinfo to GET-only fails loudly here.
#[tokio::test]
async fn userinfo_post_with_authorization_header_returns_claims() {
	let issuer = MockIssuer::start(SigningAlgorithm::Rs256)
		.await
		.expect("start issuer");
	let token = issuer
		.subject("alice")
		.claim("email", "alice@example.com")
		.mint_id_token();

	let client = reqwest::Client::new();
	let response = client
		.post(format!("{}/userinfo", issuer.issuer()))
		.bearer_auth(&token)
		.send()
		.await
		.expect("post userinfo");

	assert_eq!(response.status(), StatusCode::OK);
	let claims: Value = response.json().await.expect("parse userinfo json");
	assert_eq!(claims["sub"], "alice");
	assert_eq!(claims["email"], "alice@example.com");
}

/// `POST /userinfo` with the bearer in a form-encoded body
/// (`access_token=...`) behaves like the GET happy path. This
/// is the RFC 6750 §2.2 transmission method—useful for
/// clients that cannot, or prefer not to, set the
/// `Authorization` header (e.g. some XHR pipelines, certain
/// load-test tools).
#[tokio::test]
async fn userinfo_post_with_form_body_access_token_returns_claims() {
	let issuer = MockIssuer::start(SigningAlgorithm::Rs256)
		.await
		.expect("start issuer");
	let token = issuer
		.subject("alice")
		.claim("email", "alice@example.com")
		.mint_id_token();

	let client = reqwest::Client::new();
	let response = client
		.post(format!("{}/userinfo", issuer.issuer()))
		.form(&[("access_token", token.as_str())])
		.send()
		.await
		.expect("post userinfo");

	assert_eq!(response.status(), StatusCode::OK);
	let claims: Value = response.json().await.expect("parse userinfo json");
	assert_eq!(claims["sub"], "alice");
	assert_eq!(claims["email"], "alice@example.com");
}

/// `POST /userinfo` with neither an `Authorization` header nor
/// an `access_token` form parameter is the same failure mode
/// as a GET without a bearer: 401 with the
/// `WWW-Authenticate: Bearer` challenge. Pins the contract that
/// adding the POST path did not introduce an authentication
/// hole.
#[tokio::test]
async fn userinfo_post_without_token_returns_401() {
	let issuer = MockIssuer::start(SigningAlgorithm::Rs256)
		.await
		.expect("start issuer");
	let client = reqwest::Client::new();

	let response = client
		.post(format!("{}/userinfo", issuer.issuer()))
		.send()
		.await
		.expect("post userinfo");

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
