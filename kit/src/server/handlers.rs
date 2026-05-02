//! OIDC core/discovery handlers: `/.well-known/openid-configuration`,
//! `/jwks`, `/userinfo`.
//!
//! These three handlers form the read-only bearer-validation
//! surface a verifier walks from discovery through JWKS to a
//! userinfo round-trip. The admin `/mint` endpoint lives in a
//! sibling module because it is non-spec and gated separately.
//!
//! All handlers extract `super::AppState`. Helpers shared with
//! `mint` (like `extract_bearer`) live in the parent module;
//! helpers specific to userinfo's response shape (like
//! `JWT_ONLY_CLAIMS` and `strip_jwt_only_claims`) live here.

use axum::extract::State;
use axum::http::HeaderMap;
use axum::response::Json;
use serde_json::{Value, json};

use super::{AppState, HandlerError, extract_bearer};

/// JWT-only claim names that are stripped from the userinfo
/// response. These describe a token's lifecycle (where it came
/// from, who it's for, when it expires) rather than the user's
/// attributes; including them in `/userinfo` would muddy the
/// response and risk leaking lifecycle metadata into downstream
/// systems that copy userinfo into headers or logs.
const JWT_ONLY_CLAIMS: &[&str] = &["iss", "aud", "exp", "iat", "nbf", "jti"];

/// Serves the discovery document. Every URL is absolute and rooted
/// at the issuer URL the caller bound at startup, which is the only
/// guarantee a discovery consumer needs to chase the rest of the
/// endpoints from here.
pub(super) async fn discovery(State(state): State<AppState>) -> Json<Value> {
	let issuer_url = state.issuer_url.as_str();
	Json(json!({
		"issuer": issuer_url,
		"jwks_uri": format!("{issuer_url}/jwks"),
		"userinfo_endpoint": format!("{issuer_url}/userinfo"),
		"id_token_signing_alg_values_supported": ["RS256"],
		"response_types_supported": ["id_token"],
		"subject_types_supported": ["public"],
	}))
}

/// Serves the JSON Web Key Set. Always exactly one RSA key—the one
/// used to sign every ID token this issuer mints.
pub(super) async fn jwks(State(state): State<AppState>) -> Json<Value> {
	Json(state.signer.jwks())
}

/// Serves the userinfo document for a valid bearer.
///
/// Returns 401 with a `WWW-Authenticate: Bearer` challenge
/// header (per RFC 6750 §3) for any of:
/// - missing `Authorization` header
/// - non-`Bearer` scheme
/// - bearer that fails signature, issuer, or expiry validation
///
/// On success returns the token's claims as JSON, with
/// `JWT_ONLY_CLAIMS` removed. Audience is not validated here;
/// see `Signer::verify` for the rationale.
pub(super) async fn userinfo(
	State(state): State<AppState>,
	headers: HeaderMap,
) -> Result<Json<Value>, HandlerError> {
	let token = extract_bearer(&headers).ok_or(HandlerError::Unauthorized)?;
	let mut claims = state
		.signer
		.verify(token, &state.issuer_url)
		.map_err(|_| HandlerError::Unauthorized)?;
	strip_jwt_only_claims(&mut claims);
	Ok(Json(claims))
}

/// Removes `JWT_ONLY_CLAIMS` from a JSON object in place. Does
/// nothing if the value is not an object; that case is
/// unreachable for tokens this issuer mints (RFC 7519 requires
/// JWT payloads to be objects), so silently no-op'ing is
/// preferable to panicking.
fn strip_jwt_only_claims(value: &mut Value) {
	if let Value::Object(object) = value {
		for claim in JWT_ONLY_CLAIMS {
			object.remove(*claim);
		}
	}
}
