//! Signing-algorithm selection tests.
//!
//! The issuer signs with exactly one algorithm, chosen explicitly
//! at start time—there is no default. This file pins the two
//! algorithms' observable contracts:
//!
//! - **ES256**: the token header advertises `alg: ES256`, the JWK
//!   is EC-shaped (`kty: EC`, `crv: P-256`, `x`/`y`), and a token
//!   verifies against that JWK using the same primitives a real
//!   verifier uses. Because `jsonwebtoken` expects the raw 64-byte
//!   JOSE signature form for ES256 (RFC 7518 §3.4), a successful
//!   verification here is also proof that the signer emits `r ‖ s`
//!   and not the ASN.1 DER form—a DER signature would fail to
//!   verify.
//! - **RS256**: still selectable, still RSA-shaped, unchanged from
//!   before algorithm selection existed.
//!
//! It also covers the keypair DER round-trip the Spin backend
//! relies on to persist a key across cold starts: a key exported
//! with `to_der` and re-imported with `from_der` (under the same
//! algorithm tag) verifies tokens signed by the original.

#![cfg(feature = "native")]

use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header};
use mockoidc_kit::{MockIssuer, Signer, SigningAlgorithm};
use serde_json::{Value, json};

/// An ES256 issuer mints tokens whose header advertises `ES256`
/// and whose published JWK is EC-shaped, and that JWK verifies the
/// token. This is the ES256 counterpart of the RS256 round-trip in
/// `discovery_jwks.rs`: if signing, JWK publication, and
/// verification all agree, an ES256-configured verifier will
/// accept the mock's tokens.
#[tokio::test]
async fn es256_token_verifies_against_published_jwk() {
	let issuer = MockIssuer::start(SigningAlgorithm::Es256)
		.await
		.expect("start issuer");

	let token = issuer
		.subject("alice")
		.claim("groups", json!(["engineering"]))
		.mint_id_token();

	// Header advertises ES256.
	let header = decode_header(&token).expect("decode token header");
	assert_eq!(header.alg, Algorithm::ES256);

	// JWK is EC-shaped: kty/crv/x/y present, no RSA n/e.
	let jwks: Value = reqwest::get(format!("{}/jwks", issuer.issuer()))
		.await
		.expect("fetch jwks")
		.json()
		.await
		.expect("parse jwks json");
	let key = &jwks["keys"][0];
	assert_eq!(key["kty"], "EC");
	assert_eq!(key["crv"], "P-256");
	assert_eq!(key["alg"], "ES256");
	assert!(key["x"].is_string(), "x coordinate present");
	assert!(key["y"].is_string(), "y coordinate present");
	assert!(key["n"].is_null(), "no RSA modulus on an EC key");
	assert!(key["e"].is_null(), "no RSA exponent on an EC key");

	// Verify the token against the EC JWK the same way a real
	// verifier would—reconstructing the public key from `x`/`y`.
	// `jsonwebtoken` only accepts the raw JOSE signature form for
	// ES256, so this passing proves the signature is `r ‖ s`.
	let x_coordinate = key["x"].as_str().expect("x is a string");
	let y_coordinate = key["y"].as_str().expect("y is a string");
	let decoding =
		DecodingKey::from_ec_components(x_coordinate, y_coordinate).expect("decoding key");
	let mut validation = Validation::new(Algorithm::ES256);
	validation.set_issuer(&[issuer.issuer()]);
	validation.set_audience(&["mockoidc"]);
	let decoded =
		decode::<Value>(&token, &decoding, &validation).expect("verify ES256 token against jwks");

	assert_eq!(decoded.claims["sub"], "alice");
	assert_eq!(decoded.claims["groups"], json!(["engineering"]));
	assert_eq!(decoded.claims["iss"], issuer.issuer());
}

/// RS256 stays selectable and RSA-shaped. With algorithm selection
/// now explicit, this is the canary that asking for `Rs256` still
/// yields exactly the pre-algorithm behaviour.
#[tokio::test]
async fn rs256_is_rsa_shaped_when_selected() {
	let issuer = MockIssuer::start(SigningAlgorithm::Rs256)
		.await
		.expect("start issuer");

	let token = issuer.subject("alice").mint_id_token();
	let header = decode_header(&token).expect("decode token header");
	assert_eq!(header.alg, Algorithm::RS256);

	let jwks: Value = reqwest::get(format!("{}/jwks", issuer.issuer()))
		.await
		.expect("fetch jwks")
		.json()
		.await
		.expect("parse jwks json");
	let key = &jwks["keys"][0];
	assert_eq!(key["kty"], "RSA");
	assert_eq!(key["alg"], "RS256");
	assert!(key["n"].is_string(), "RSA modulus present");
	assert!(key["e"].is_string(), "RSA exponent present");
}

/// The ES256 keypair survives a DER export/import round-trip: a
/// signer restored from `to_der` bytes (under the ES256 tag)
/// verifies a token signed by the original. This is the in-process
/// proxy for the Spin backend's KV persistence, which stores the
/// SEC1 DER and rehydrates it on every cold start.
#[test]
fn es256_keypair_round_trips_through_der() {
	assert_keypair_round_trips(SigningAlgorithm::Es256);
}

/// The RS256 keypair survives the same DER round-trip via PKCS#1,
/// so an existing Spin deployment keeps verifying previously minted
/// tokens after a cold start.
#[test]
fn rs256_keypair_round_trips_through_der() {
	assert_keypair_round_trips(SigningAlgorithm::Rs256);
}

/// Exports a freshly generated key, re-imports it under the same
/// algorithm tag, and asserts the restored signer verifies a token
/// the original signed (and that both publish the same `kid`).
fn assert_keypair_round_trips(algorithm: SigningAlgorithm) {
	const ISSUER: &str = "https://issuer.example.test";

	let original = Signer::new("persisted-key".to_string(), algorithm).expect("generate signer");
	let der = original.to_der().expect("export der");
	let restored = Signer::from_der("persisted-key".to_string(), algorithm, &der)
		.expect("restore signer from der");

	assert_eq!(restored.algorithm(), algorithm);
	assert_eq!(restored.kid(), original.kid());

	// `exp` far in the future so `verify`'s expiry check passes;
	// `iss` matches what we verify against.
	let claims = json!({
		"iss": ISSUER,
		"sub": "alice",
		"exp": 4_102_444_800u64,
	});
	let token = original.sign(&claims).expect("sign with original key");

	let verified = restored
		.verify(&token, ISSUER)
		.expect("restored key verifies the original's token");
	assert_eq!(verified["sub"], "alice");
}
