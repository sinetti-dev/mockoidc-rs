//! `StartOptions` integration tests.
//!
//! Covers the knobs `MockIssuer::start_with` exposes that
//! `MockIssuer::start` cannot reach. The base-path tests in
//! `discovery_jwks.rs` already cover `StartOptions::new` implicitly
//! via `start(SigningAlgorithm::Rs256)`, so this file owns the
//! override behaviour.

#![cfg(feature = "native")]

use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header};
use mockoidc_kit::{MockIssuer, SigningAlgorithm, StartOptions};
use serde_json::Value;

/// A caller-supplied `issuer_url` overrides the bound-address
/// default in the discovery document, the `iss` claim of minted
/// tokens, and `MockIssuer::issuer()`. This is the load-bearing
/// invariant for any sidecar deployment: the mock binds to a
/// container-local address (e.g. `0.0.0.0:9090`) but advertises
/// an externally routable URL (e.g. `http://mockoidc:9090`) so
/// clients see the URL they actually use to reach the issuer.
#[tokio::test]
async fn issuer_url_override_appears_in_discovery_and_tokens() {
	// We still bind loopback (so the test is reachable from the
	// process running it), but advertise a fictitious URL that
	// the mock could never have derived from its bind address.
	// If discovery or tokens leak the bound address, the
	// assertions below will fail and identify which surface
	// missed the override.
	let advertised = "http://issuer.example.test:8443";
	let options = StartOptions::new(SigningAlgorithm::Rs256).with_issuer_url(advertised);
	let issuer = MockIssuer::start_with(options).await.expect("start issuer");

	assert_eq!(issuer.issuer(), advertised);

	// Discovery is reachable at the bound address (we have to
	// route by the actual IP/port the OS assigned), but every
	// URL inside the document must reflect the advertised
	// issuer URL.
	let document: Value = reqwest::get(format!(
		"http://{}/.well-known/openid-configuration",
		issuer.addr()
	))
	.await
	.expect("fetch discovery")
	.json()
	.await
	.expect("parse discovery json");

	assert_eq!(document["issuer"], advertised);
	assert_eq!(document["jwks_uri"], format!("{advertised}/jwks"));
	assert_eq!(
		document["userinfo_endpoint"],
		format!("{advertised}/userinfo"),
	);

	// The `iss` claim of a minted token must match the
	// advertised URL too—a verifier that strict-matches `iss`
	// against the discovery document would otherwise reject
	// every token from this issuer. We verify the token through
	// the published JWKS so the assertion path mirrors what a
	// production verifier would do.
	let token = issuer.subject("alice").mint_id_token();
	let jwks: Value = reqwest::get(format!("http://{}/jwks", issuer.addr()))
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
	validation.set_issuer(&[advertised]);
	validation.set_audience(&["mockoidc"]);
	let claims = decode::<Value>(&token, &decoding, &validation)
		.expect("verify minted token against jwks")
		.claims;

	assert_eq!(claims["iss"], advertised);
}

/// A caller-supplied `kid` appears in the JWK published at the
/// JWKS endpoint and in the header of every minted token. This
/// is the canary for `kid`-aware verifiers: a consumer that
/// indexes the JWKS by `kid` (every well-behaved consumer
/// does) needs the issuer to be consistent—the JWK's `kid` and
/// the token-header `kid` must match.
#[tokio::test]
async fn custom_kid_appears_in_jwks_and_token_header() {
	let issuer = MockIssuer::start_with(
		StartOptions::new(SigningAlgorithm::Rs256).with_kid("rotation-test-key"),
	)
	.await
	.expect("start issuer");

	let jwks: Value = reqwest::get(format!("{}/jwks", issuer.issuer()))
		.await
		.expect("fetch jwks")
		.json()
		.await
		.expect("parse jwks json");
	assert_eq!(jwks["keys"][0]["kid"], "rotation-test-key");

	let token = issuer.subject("alice").mint_id_token();
	let header = decode_header(&token).expect("decode token header");
	assert_eq!(header.kid.as_deref(), Some("rotation-test-key"));
}
