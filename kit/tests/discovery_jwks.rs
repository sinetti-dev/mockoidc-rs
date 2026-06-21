//! Discovery + JWKS round-trip integration tests.
//!
//! These tests exercise the smallest surface a JWT-verifying client
//! needs from an OIDC issuer: a discovery document that points to a
//! JWKS, a JWKS that advertises an RS256 signing key, and the
//! ability to mint an ID token whose signature verifies against
//! that JWKS. A green run here is strong evidence that any
//! discovery-then-JWKS verifier configured against the mock will
//! accept the tokens it mints.
//!
//! `/userinfo`, `/token`, and `/authorize` are deliberately out of
//! scope for this slice. `/userinfo` lands in the next slice;
//! `/token` is reserved for a later slice (likely shaped around
//! RFC 8693 token exchange rather than standard authorisation
//! code redemption); `/authorize` is not planned because the kit
//! mints tokens directly via the builder API rather than running
//! an interactive authorisation flow.

#![cfg(feature = "native")]

use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode};
use mockoidc_kit::{MockIssuer, SigningAlgorithm};
use reqwest::StatusCode;
use serde_json::{Value, json};

/// Verifies that the discovery document is reachable, well-formed,
/// and advertises every endpoint and capability a discovery
/// consumer reads at startup.
///
/// What this guards against:
/// - A missing or malformed `issuer` claim, which would cause a
///   strict verifier to fail the `iss` check on inbound tokens
///   (verifiers compare a token's `iss` to the discovery doc's
///   `issuer`).
/// - A missing `jwks_uri`, which would cause a verifier to fall
///   back to no key source at all and reject every signature.
/// - A `userinfo_endpoint` that does not exist on this issuer,
///   which would break any consumer that follows the discovery
///   doc to fetch userinfo.
/// - Signature/response-type/subject-type advertisements that
///   drift from what the issuer can actually produce—consumers
///   use these to negotiate capabilities up-front.
#[tokio::test]
async fn discovery_advertises_required_endpoints() {
	// Boot a fresh issuer on an ephemeral port. `start()` returns
	// once the HTTP server is bound and ready to accept
	// requests, so the very next fetch is guaranteed not to race
	// the listener.
	let issuer = MockIssuer::start(SigningAlgorithm::Rs256)
		.await
		.expect("start issuer");

	// Fetch the discovery document at the spec-mandated path. A
	// discovery consumer constructs this URL by appending
	// `/.well-known/openid-configuration` to whatever it has
	// configured as the issuer URL, which is exactly what we do
	// here.
	let url = format!("{}/.well-known/openid-configuration", issuer.issuer());
	let document: Value = reqwest::get(&url)
		.await
		.expect("fetch discovery")
		.json()
		.await
		.expect("parse discovery json");

	// `issuer` is the canonical identifier a verifier compares
	// every inbound token's `iss` claim against. It must match
	// `MockIssuer::issuer()` byte-for-byte (no trailing slash,
	// no path component).
	assert_eq!(document["issuer"], Value::String(issuer.issuer()));

	// `jwks_uri` and `userinfo_endpoint` are absolute URLs. We
	// assert the exact paths because the kit's other tests hit
	// them directly.
	assert_eq!(
		document["jwks_uri"],
		Value::String(format!("{}/jwks", issuer.issuer())),
	);
	assert_eq!(
		document["userinfo_endpoint"],
		Value::String(format!("{}/userinfo", issuer.issuer())),
	);

	// `authorization_endpoint` and `token_endpoint` are
	// REQUIRED in OIDC Discovery 1.0 §3 even though the kit
	// does not actually run those flows. Strict consumers
	// (e.g. discovery-doc schema validators) reject documents
	// that omit them. Both URLs resolve to a 501 handler in
	// the kit—see the `placeholder_endpoints_*` tests below.
	assert_eq!(
		document["authorization_endpoint"],
		Value::String(format!("{}/authorize", issuer.issuer())),
	);
	assert_eq!(
		document["token_endpoint"],
		Value::String(format!("{}/token", issuer.issuer())),
	);

	// The mock can sign with either ES256 or RS256, selected at
	// start time, so discovery advertises both as the capability
	// surface. A consumer learns the concrete algorithm of the
	// running key from the token header and the JWKS; neither
	// entry is marked the default.
	assert_eq!(
		document["id_token_signing_alg_values_supported"],
		json!(["ES256", "RS256"]),
	);

	// `id_token` is the only response_type the mock supports.
	// There is no authorisation endpoint, so `code` would be a
	// lie. A direct-mint client doesn't read this field, but
	// strict consumers validate the metadata schema, so we keep
	// it accurate.
	assert_eq!(document["response_types_supported"], json!(["id_token"]));

	// `public` (i.e. unhashed `sub`) is the common default. The
	// mock does not implement pairwise subject identifiers.
	assert_eq!(document["subject_types_supported"], json!(["public"]));

	// `grant_types_supported` advertises the RFC 8693
	// token-exchange grant—the only grant `/token` accepts.
	// Strict consumers iterate this list to pick a grant they
	// can use; an empty or missing value would force them to
	// guess.
	assert_eq!(
		document["grant_types_supported"],
		json!(["urn:ietf:params:oauth:grant-type:token-exchange"]),
	);

	// `token_endpoint_auth_methods_supported` is `none`
	// because the kit does not enforce client authentication
	// at `/token` (the mock validates the inbound subject
	// token's signature instead). Advertising `none` keeps
	// strict consumers from defaulting to
	// `client_secret_basic` and failing on missing
	// credentials.
	assert_eq!(
		document["token_endpoint_auth_methods_supported"],
		json!(["none"]),
	);

	// `code_challenge_methods_supported` advertises `S256`, the
	// OAuth 2.1 PKCE method. OAuth 2.1 conforming clients refuse
	// to negotiate a flow against an issuer that omits a PKCE
	// method, so the field must be present even though the mock
	// does not run the authorisation-code dance.
	assert_eq!(
		document["code_challenge_methods_supported"],
		json!(["S256"]),
	);

	// `scopes_supported` and `claims_supported` are OIDC
	// Discovery 1.0 §3 RECOMMENDED. Consumers filter requested
	// scopes and rely on advertised claims (notably `groups` for
	// the RBAC path); the mock advertises the small set a
	// consuming gateway actually uses.
	assert_eq!(
		document["scopes_supported"],
		json!(["openid", "profile", "email", "groups"]),
	);
	assert_eq!(
		document["claims_supported"],
		json!(["iss", "sub", "aud", "exp", "iat", "groups", "email"]),
	);
}

/// The RFC 8414 fallback path
/// (`/.well-known/oauth-authorization-server`) serves the same
/// authorisation-server metadata as the OIDC well-known path. A
/// discovery client that prefers OIDC but falls back to RFC 8414
/// (or only knows the OAuth 2.0 path) must find an identical
/// document there.
#[tokio::test]
async fn rfc8414_path_serves_same_metadata_as_oidc_path() {
	let issuer = MockIssuer::start(SigningAlgorithm::Rs256)
		.await
		.expect("start issuer");

	let oidc: Value = reqwest::get(format!(
		"{}/.well-known/openid-configuration",
		issuer.issuer()
	))
	.await
	.expect("fetch oidc discovery")
	.json()
	.await
	.expect("parse oidc discovery json");

	let rfc8414: Value = reqwest::get(format!(
		"{}/.well-known/oauth-authorization-server",
		issuer.issuer()
	))
	.await
	.expect("fetch rfc8414 discovery")
	.json()
	.await
	.expect("parse rfc8414 discovery json");

	// Byte-for-byte the same document: the kit serves both paths
	// from the one builder, so they cannot drift.
	assert_eq!(rfc8414, oidc);
	// Spot-check the load-bearing fields a fallback client reads.
	assert_eq!(rfc8414["issuer"], Value::String(issuer.issuer()));
	assert_eq!(
		rfc8414["jwks_uri"],
		Value::String(format!("{}/jwks", issuer.issuer())),
	);
	assert_eq!(
		rfc8414["token_endpoint"],
		Value::String(format!("{}/token", issuer.issuer())),
	);
}

/// Verifies the JWKS is reachable, contains exactly one signing
/// key, and the JWK fields a verifier needs to construct an RSA
/// public key are all present.
///
/// What this guards against:
/// - The JWKS endpoint returning an empty `keys` array (the mock
///   booted without generating a key, or generated a key it
///   failed to publish).
/// - `kty` / `alg` / `use` mismatches that would cause a verifier
///   to skip the key during verification.
/// - Missing `n` or `e`—without these,
///   `DecodingKey::from_rsa_components` in the next test would
///   fail and produce a confusing error.
#[tokio::test]
async fn jwks_serves_one_rs256_signing_key() {
	let issuer = MockIssuer::start(SigningAlgorithm::Rs256)
		.await
		.expect("start issuer");

	let url = format!("{}/jwks", issuer.issuer());
	let jwks: Value = reqwest::get(&url)
		.await
		.expect("fetch jwks")
		.json()
		.await
		.expect("parse jwks json");

	// Exactly one key. The mock does not implement key
	// rotation, so the JWKS should never have a second key. If
	// a future change ever adds rotation, this assertion is the
	// canary that forces the test to be updated alongside the
	// implementation.
	let keys = jwks["keys"].as_array().expect("keys array present");
	assert_eq!(keys.len(), 1);

	// Field-by-field sanity. `kty=RSA`, `use=sig`, `alg=RS256`
	// are the triple that tells a generic JWKS consumer "use
	// this key to verify RS256-signed JWTs and nothing else".
	// `kid` lets the consumer match a specific key in a
	// multi-key JWKS—the mock has only one key but we still
	// emit a `kid` because tokens carry it in their header and
	// strict verifiers require header-key matching.
	let key = &keys[0];
	assert_eq!(key["kty"], "RSA");
	assert_eq!(key["use"], "sig");
	assert_eq!(key["alg"], "RS256");
	assert!(key["kid"].is_string(), "kid is a string");

	// `n` and `e` are base64url-unpadded big-endian byte
	// strings of the RSA modulus and exponent respectively. We
	// don't assert their exact values (they are random per
	// `MockIssuer::start()`)—only their presence and type.
	assert!(key["n"].is_string(), "modulus is a string");
	assert!(key["e"].is_string(), "exponent is a string");
}

/// End-to-end round-trip: mint an ID token with a few claims,
/// fetch the JWKS, and verify the token using the same primitives
/// any RFC 7515 verifier would use.
///
/// This is the canary for the kit's whole reason to exist. If
/// signing, JWK publication, and verification all agree, then a
/// verifier configured against the mock will accept tokens it
/// mints. If any one of those three pieces is wrong (algorithm
/// mismatch, kid mismatch, modulus encoding mismatch, claim shape
/// mismatch) this test will fail and localise the problem to
/// whichever invariant the assertion below describes.
#[tokio::test]
async fn minted_id_token_verifies_against_jwks() {
	let issuer = MockIssuer::start(SigningAlgorithm::Rs256)
		.await
		.expect("start issuer");

	// The subject-builder pattern mirrors how integration tests
	// will construct subjects: name a `sub`, layer claims,
	// mint. Claim values are an arbitrary `serde_json::Value`
	// because the consumer's claim shape is configuration-time,
	// not library-time—typing it now would force rework
	// whenever a consumer's expected shape changed.
	let token = issuer
		.subject("alice")
		.claim("email", "alice@example.com")
		.claim("groups", json!(["admins", "engineers"]))
		.mint_id_token();

	// Fetch the JWKS the same way a verifier would: an
	// unauthenticated GET against the URL discovery advertised.
	// The previous test already verified discovery points here,
	// so we hard-code the path rather than re-resolving it via
	// discovery (keeping each test's failure mode pinned to one
	// concern).
	let jwks: Value = reqwest::get(format!("{}/jwks", issuer.issuer()))
		.await
		.expect("fetch jwks")
		.json()
		.await
		.expect("parse jwks json");
	let key = &jwks["keys"][0];
	let modulus = key["n"].as_str().expect("modulus");
	let exponent = key["e"].as_str().expect("exponent");

	// Construct the verifier. `from_rsa_components` is the same
	// call shape any RFC 7515 verifier takes when reconstructing
	// a public key from a JWK—we deliberately verify by
	// reconstructing the key from the JWKS rather than reusing
	// the issuer's private key directly, so the test exercises
	// the same code path a real consumer would.
	let decoding = DecodingKey::from_rsa_components(modulus, exponent).expect("decoding key");

	// Strict validation: the token must be RS256, must have
	// `iss` equal to the mock's issuer URL, and must have `aud`
	// equal to the kit's default audience. `exp` and `nbf`
	// checks are on by default in `Validation::new`.
	let mut validation = Validation::new(Algorithm::RS256);
	validation.set_issuer(&[issuer.issuer()]);
	validation.set_audience(&["mockoidc"]);
	let decoded =
		decode::<Value>(&token, &decoding, &validation).expect("verify token against jwks");

	// Custom claims survive the round-trip.
	assert_eq!(decoded.claims["sub"], "alice");
	assert_eq!(decoded.claims["email"], "alice@example.com");
	assert_eq!(decoded.claims["groups"], json!(["admins", "engineers"]));

	// Standard claims are populated by the issuer (the test
	// never sets them explicitly, so a regression in the
	// issuer's default-claim logic would manifest as a missing
	// `iss` or `aud` here).
	assert_eq!(decoded.claims["iss"], issuer.issuer());
	assert_eq!(decoded.claims["aud"], "mockoidc");
	assert!(decoded.claims["iat"].is_number(), "iat is numeric");
	assert!(decoded.claims["exp"].is_number(), "exp is numeric");
}

/// `GET /authorize` is a 501 placeholder. The kit does not run
/// authorisation code flows (or any other interactive flow), but
/// the endpoint must exist so the URL advertised in discovery
/// resolves to a defined HTTP status. 501 Not Implemented is the
/// honest answer: "the server understands the request but
/// declines to implement it" maps cleanly to "this issuer is a
/// mock and does not run this flow".
#[tokio::test]
async fn placeholder_authorization_endpoint_returns_501() {
	let issuer = MockIssuer::start(SigningAlgorithm::Rs256)
		.await
		.expect("start issuer");

	let response = reqwest::get(format!("{}/authorize", issuer.issuer()))
		.await
		.expect("fetch /authorize");

	assert_eq!(response.status(), StatusCode::NOT_IMPLEMENTED);
}
