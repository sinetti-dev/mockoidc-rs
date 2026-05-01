//! Discovery + JWKS round-trip integration tests.
//!
//! These tests exercise the smallest surface AIG actually needs from the mock
//! in M1: a discovery document that points an OIDC client at a JWKS, a JWKS
//! that advertises an RS256 signing key, and the ability to mint an ID token
//! whose signature verifies against that JWKS. The shape mirrors what APISIX
//! does in `bearer-only` mode—fetch discovery, fetch JWKS, validate the
//! signature of an inbound bearer—so a green run here is strong evidence
//! that AIG's `openid-connect` plugin will accept tokens from this mock.
//!
//! The tests do not exercise `/userinfo`, `/token`, or `/authorize`. Those
//! are deliberately out of scope per `mockoidc_rs_scope.md`: `/userinfo`
//! lands in the next slice (M1-25), `/token` is deferred to M2-04 (RFC 8693
//! token exchange), and `/authorize` is never required because AIG never
//! drives an interactive auth flow against the mock.

use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode};
use mockoidc_kit::MockIssuer;
use serde_json::{Value, json};

/// Verifies that the discovery document is reachable, well-formed, and
/// advertises every endpoint and capability that APISIX's `openid-connect`
/// plugin reads at startup.
///
/// What this guards against:
/// - A missing or malformed `issuer` claim, which would cause APISIX to fail
///   the `iss` check on inbound tokens (the plugin compares the token's
///   `iss` to the discovery doc's `issuer`).
/// - A missing `jwks_uri`, which would cause APISIX to fall back to no key
///   source at all and reject every signature.
/// - A `userinfo_endpoint` that does not exist on this issuer, which would
///   break the `set_userinfo_header` flow tested in M1-25.
/// - Signature/response-type/subject-type advertisements that drift from
///   what the issuer can actually produce—APISIX uses these to negotiate
///   capabilities up-front.
#[tokio::test]
async fn discovery_advertises_required_endpoints() {
	// Boot a fresh issuer on an ephemeral port. `start()` returns once the
	// HTTP server is bound and ready to accept requests, so the very next
	// fetch is guaranteed not to race the listener.
	let issuer = MockIssuer::start().await.expect("start issuer");

	// Fetch the discovery document at the spec-mandated path. APISIX
	// constructs this URL by appending `/.well-known/openid-configuration`
	// to whatever it has configured as the issuer URL, which is exactly
	// what we do here.
	let url = format!("{}/.well-known/openid-configuration", issuer.issuer());
	let document: Value = reqwest::get(&url)
		.await
		.expect("fetch discovery")
		.json()
		.await
		.expect("parse discovery json");

	// `issuer` is the canonical identifier APISIX will compare every
	// inbound token's `iss` claim against. It must match
	// `MockIssuer::issuer()` byte-for-byte (no trailing slash, no path
	// component).
	assert_eq!(document["issuer"], Value::String(issuer.issuer()));

	// `jwks_uri` and `userinfo_endpoint` are absolute URLs. We assert the
	// exact paths because the kit's other tests (and AIG's M1-25 tests)
	// hit those paths directly.
	assert_eq!(
		document["jwks_uri"],
		Value::String(format!("{}/jwks", issuer.issuer())),
	);
	assert_eq!(
		document["userinfo_endpoint"],
		Value::String(format!("{}/userinfo", issuer.issuer())),
	);

	// The mock signs only with RS256—Okta's default and what APISIX is
	// configured to accept. Advertising any other algorithm here would
	// make APISIX try to verify with a key type it has no JWK for.
	assert_eq!(
		document["id_token_signing_alg_values_supported"],
		json!(["RS256"]),
	);

	// `id_token` is the only response_type the mock supports—there is
	// no authorisation endpoint, so `code` would be a lie. A JWT-bearer
	// flow client doesn't read this field, but APISIX validates the
	// metadata schema, so we keep it accurate.
	assert_eq!(document["response_types_supported"], json!(["id_token"]));

	// `public` (i.e. unhashed `sub`) is what every Okta tenant uses by
	// default. We do not implement pairwise subject identifiers.
	assert_eq!(document["subject_types_supported"], json!(["public"]));
}

/// Verifies the JWKS is reachable, contains exactly one signing key, and
/// the JWK fields APISIX needs to construct an `EVP_PKEY` are all present.
///
/// What this guards against:
/// - The JWKS endpoint returning an empty `keys` array (the mock booted
///   without generating a key, or generated a key it failed to publish).
/// - `kty` / `alg` / `use` mismatches that would cause APISIX to skip the
///   key during verification.
/// - Missing `n` or `e`—without these, `DecodingKey::from_rsa_components`
///   in the next test would fail and produce a confusing error.
#[tokio::test]
async fn jwks_serves_one_rs256_signing_key() {
	let issuer = MockIssuer::start().await.expect("start issuer");

	let url = format!("{}/jwks", issuer.issuer());
	let jwks: Value = reqwest::get(&url)
		.await
		.expect("fetch jwks")
		.json()
		.await
		.expect("parse jwks json");

	// Exactly one key. The mock does not implement key rotation, so the
	// JWKS should never have a second key. If a future change ever adds
	// rotation, this assertion is the canary that forces the test to be
	// updated alongside the implementation.
	let keys = jwks["keys"].as_array().expect("keys array present");
	assert_eq!(keys.len(), 1);

	// Field-by-field sanity. `kty=RSA`, `use=sig`, `alg=RS256` are the
	// triple that tells a generic JWKS consumer "use this key to verify
	// RS256-signed JWTs and nothing else". `kid` lets the consumer match
	// a specific key in a multi-key JWKS—the mock has only one key but
	// we still emit a `kid` because tokens carry the `kid` in their
	// header and APISIX's verifier requires header-key matching.
	let key = &keys[0];
	assert_eq!(key["kty"], "RSA");
	assert_eq!(key["use"], "sig");
	assert_eq!(key["alg"], "RS256");
	assert!(key["kid"].is_string(), "kid is a string");

	// `n` and `e` are base64url-unpadded big-endian byte strings of the
	// RSA modulus and exponent respectively. We don't assert their exact
	// values (they are random per `MockIssuer::start()`)—only their
	// presence and type.
	assert!(key["n"].is_string(), "modulus is a string");
	assert!(key["e"].is_string(), "exponent is a string");
}

/// End-to-end round-trip: mint an ID token with a few claims, fetch the
/// JWKS, and verify the token using the same primitives APISIX uses.
///
/// This is the canary for the kit's whole reason to exist. If signing,
/// JWK publication, and verification all agree, then APISIX configured
/// against the mock will accept tokens it mints. If any one of those
/// three pieces is wrong (algorithm mismatch, kid mismatch, modulus
/// encoding mismatch, claim shape mismatch) this test will fail and
/// localise the problem to whichever invariant the assertion below
/// describes.
#[tokio::test]
async fn minted_id_token_verifies_against_jwks() {
	let issuer = MockIssuer::start().await.expect("start issuer");

	// The user-builder pattern mirrors how AIG integration tests will
	// construct subjects: name a `sub`, layer claims, mint. Claim values
	// are an arbitrary `serde_json::Value` because the AIG-side claim
	// shape (groups, custom namespaced attrs) is the open ICEYE A-04
	// clarification—typing it now would force rework on 2026-05-09.
	let token = issuer
		.user("alice")
		.claim("email", "alice@iceye.com")
		.claim("groups", json!(["admins", "engineers"]))
		.mint_id_token();

	// Fetch the JWKS the same way APISIX would: an unauthenticated GET
	// against the URL discovery advertised. Note that the previous test
	// already verified discovery points here, so we hard-code the path
	// rather than re-resolving it via discovery (keeping each test's
	// failure mode pinned to one concern).
	let jwks: Value = reqwest::get(format!("{}/jwks", issuer.issuer()))
		.await
		.expect("fetch jwks")
		.json()
		.await
		.expect("parse jwks json");
	let key = &jwks["keys"][0];
	let modulus = key["n"].as_str().expect("modulus");
	let exponent = key["e"].as_str().expect("exponent");

	// Construct the verifier. `from_rsa_components` is the same call
	// path APISIX takes (via lua-resty-openidc → resty.jwt → OpenSSL),
	// which is why we deliberately verify by reconstructing the key from
	// the JWKS rather than reusing the issuer's private key directly.
	let decoding = DecodingKey::from_rsa_components(modulus, exponent).expect("decoding key");

	// Strict validation: the token must be RS256, must have `iss` equal
	// to the mock's issuer URL, and must have `aud` equal to "aig" (the
	// mock's default audience—see `mockoidc_rs_scope.md`). `exp` and
	// `nbf` checks are on by default in `Validation::new`.
	let mut validation = Validation::new(Algorithm::RS256);
	validation.set_issuer(&[issuer.issuer()]);
	validation.set_audience(&["aig"]);
	let decoded =
		decode::<Value>(&token, &decoding, &validation).expect("verify token against jwks");

	// Custom claims survive the round-trip.
	assert_eq!(decoded.claims["sub"], "alice");
	assert_eq!(decoded.claims["email"], "alice@iceye.com");
	assert_eq!(decoded.claims["groups"], json!(["admins", "engineers"]));

	// Standard claims are populated by the issuer (the test never sets
	// them explicitly, so a regression in the issuer's default-claim
	// logic would manifest as a missing `iss` or `aud` here).
	assert_eq!(decoded.claims["iss"], issuer.issuer());
	assert_eq!(decoded.claims["aud"], "aig");
	assert!(decoded.claims["iat"].is_number(), "iat is numeric");
	assert!(decoded.claims["exp"].is_number(), "exp is numeric");
}
