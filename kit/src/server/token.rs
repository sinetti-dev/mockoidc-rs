//! `POST /token` — RFC 8693 token exchange.
//!
//! Implements the OAuth 2.0 Token Exchange grant. Given a
//! signed `subject_token` (typically a previously issued ID
//! token), the endpoint returns a freshly signed access token
//! whose audience and lifetime can differ from the subject
//! token's. The mock validates the inbound token against its
//! own JWKS, propagates non-JWT claims onto the new token, and
//! returns a standard OAuth 2.0 token response.
//!
//! Scope of the implementation:
//!
//! - Only the `urn:ietf:params:oauth:grant-type:token-exchange`
//!   grant is accepted; every other `grant_type` returns
//!   `unsupported_grant_type`.
//! - Only `urn:ietf:params:oauth:token-type:jwt` is issued, and
//!   that's what the response advertises in `issued_token_type`.
//!   `requested_token_type` is read but not honoured—any other
//!   request is silently fulfilled with a JWT.
//! - `actor_token`, `actor_token_type`, `resource`, and `scope`
//!   are accepted (no error) but not interpreted; they are
//!   left out of the response and not embedded in the new
//!   token. A future slice can wire these through if a
//!   consumer's tests need them.
//! - Client authentication is not enforced. Real deployments
//!   require client credentials at the token endpoint; for a
//!   test mock, gating on the bearer's signature is sufficient.

use std::collections::BTreeMap;
use std::time::SystemTime;

use axum::extract::{Form, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Json, Response};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::subject::{DEFAULT_AUDIENCE, DEFAULT_LIFETIME, TokenSpec, mint_id_token};

use super::AppState;

/// RFC 8693 §2.1: the `grant_type` value identifying token
/// exchange. The endpoint refuses every other grant.
const GRANT_TYPE_TOKEN_EXCHANGE: &str = "urn:ietf:params:oauth:grant-type:token-exchange";

/// RFC 8693 §3: the token-type identifier we advertise in
/// `issued_token_type`. The mock only emits JWTs.
const TOKEN_TYPE_JWT: &str = "urn:ietf:params:oauth:token-type:jwt";

/// RFC 6749 §5.1: `token_type` value for bearer tokens. The
/// kit only issues bearers, so this is a constant.
const TOKEN_TYPE_BEARER: &str = "Bearer";

/// JWT-lifecycle claim names that should NOT be propagated from
/// the subject token to the newly minted token; the
/// `mint_id_token` helper rewrites them per the new audience
/// and lifetime, so leaving the originals in place would
/// produce a token with conflicting/duplicated claims.
const JWT_LIFECYCLE_CLAIMS: &[&str] = &["iss", "aud", "exp", "iat", "nbf", "jti", "sub"];

/// Form-encoded body of `POST /token`. Per RFC 6749 §3.2 the
/// token endpoint takes
/// `application/x-www-form-urlencoded`, not JSON. Most fields
/// are optional at this layer; the handler enforces which
/// combinations are valid.
#[derive(Debug, Deserialize)]
pub(super) struct TokenRequest {
	grant_type: String,
	#[serde(default)]
	subject_token: Option<String>,
	#[serde(default)]
	subject_token_type: Option<String>,
	#[serde(default)]
	audience: Option<String>,
	// `requested_token_type`, `scope`, `resource`, `actor_token`,
	// `actor_token_type` are accepted by the spec but not used
	// here. We deliberately do NOT include them as fields,
	// because serde-form-urlencoded would error on unknown keys
	// only if we set `deny_unknown_fields`—which we are not, so
	// extras are ignored.
}

/// Response shape per RFC 8693 §2.2.1 + RFC 6749 §5.1.
/// `issued_token_type` and `token_type` are static strings,
/// hence `&'static str`. `expires_in` is the lifetime in
/// seconds, mirroring `expires_in_secs` on the `/mint`
/// endpoint.
#[derive(Debug, Serialize)]
struct TokenResponse {
	access_token: String,
	issued_token_type: &'static str,
	token_type: &'static str,
	expires_in: u64,
}

/// OAuth 2.0 error response per RFC 6749 §5.2. We only emit
/// the `error` field; richer fields like `error_description`
/// and `error_uri` are optional and would be noise for a
/// test mock.
#[derive(Debug, Serialize)]
struct OAuthError {
	error: &'static str,
}

/// Handles `POST /token` for the token-exchange grant.
///
/// Returns:
/// - 400 `{"error":"unsupported_grant_type"}` if `grant_type`
///   is anything other than the token-exchange URN.
/// - 400 `{"error":"invalid_request"}` if `subject_token` or
///   `subject_token_type` is missing (both are REQUIRED per
///   RFC 8693 §2.1).
/// - 400 `{"error":"invalid_grant"}` if the `subject_token`
///   does not verify against the issuer's JWKS (signature
///   mismatch, wrong issuer, expired).
/// - 200 with a `TokenResponse` JSON body on success. The
///   newly minted access token preserves non-JWT-lifecycle
///   claims from the subject token and overrides the
///   audience if `audience` was supplied.
pub(super) async fn token(
	State(state): State<AppState>,
	Form(request): Form<TokenRequest>,
) -> Response {
	if request.grant_type != GRANT_TYPE_TOKEN_EXCHANGE {
		return oauth_error(StatusCode::BAD_REQUEST, "unsupported_grant_type");
	}

	let Some(subject_token) = request.subject_token else {
		return oauth_error(StatusCode::BAD_REQUEST, "invalid_request");
	};
	if request.subject_token_type.is_none() {
		return oauth_error(StatusCode::BAD_REQUEST, "invalid_request");
	}

	let verified = state
		.keys
		.read()
		.expect("key ring lock is not poisoned")
		.verify(&subject_token, &state.issuer_url);
	let Ok(original) = verified else {
		return oauth_error(StatusCode::BAD_REQUEST, "invalid_grant");
	};

	let sub = original
		.get("sub")
		.and_then(Value::as_str)
		.unwrap_or_default()
		.to_string();

	let audience = request
		.audience
		.unwrap_or_else(|| DEFAULT_AUDIENCE.to_string());

	let custom_claims = carry_forward_claims(&original);

	let spec = TokenSpec {
		sub,
		audience,
		issued_at: SystemTime::now(),
		lifetime: DEFAULT_LIFETIME,
		claims: custom_claims,
	};
	let current = state
		.keys
		.read()
		.expect("key ring lock is not poisoned")
		.current();
	let access_token = mint_id_token(&current, &state.issuer_url, spec);

	Json(TokenResponse {
		access_token,
		issued_token_type: TOKEN_TYPE_JWT,
		token_type: TOKEN_TYPE_BEARER,
		expires_in: DEFAULT_LIFETIME.as_secs(),
	})
	.into_response()
}

/// Builds an OAuth-style error response with the given code
/// and error identifier. Wrapping it in a single helper keeps
/// the four error sites in `token` short and consistent.
fn oauth_error(status: StatusCode, error: &'static str) -> Response {
	(status, Json(OAuthError { error })).into_response()
}

/// Filters the original token's claim set down to claims that
/// should travel onto the exchanged token. Drops the
/// JWT-lifecycle claims (`iss`, `aud`, `exp`, `iat`, `nbf`,
/// `jti`, `sub`) because `mint_id_token` will populate fresh
/// values for all of them; leaving the originals in place
/// would produce a token with duplicated or conflicting
/// fields.
fn carry_forward_claims(original: &Value) -> BTreeMap<String, Value> {
	let Value::Object(map) = original else {
		return BTreeMap::new();
	};
	map.iter()
		.filter(|(key, _)| !JWT_LIFECYCLE_CLAIMS.contains(&key.as_str()))
		.map(|(key, value)| (key.clone(), value.clone()))
		.collect()
}
