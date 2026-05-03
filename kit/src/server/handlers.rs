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

use axum::extract::rejection::FormRejection;
use axum::extract::{Form, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Json;
use serde::Deserialize;
use serde_json::{Value, json};

use super::{AppState, HandlerError, extract_bearer};

/// JWT-only claim names that are stripped from the userinfo
/// response. These describe a token's lifecycle (where it came
/// from, who it's for, when it expires) rather than the
/// subject's attributes; including them in `/userinfo` would muddy the
/// response and risk leaking lifecycle metadata into downstream
/// systems that copy userinfo into headers or logs.
const JWT_ONLY_CLAIMS: &[&str] = &["iss", "aud", "exp", "iat", "nbf", "jti"];

/// Serves the discovery document. Every URL is absolute and rooted
/// at the issuer URL the caller bound at startup, which is the only
/// guarantee a discovery consumer needs to chase the rest of the
/// endpoints from here.
///
/// `authorization_endpoint` and `token_endpoint` are advertised
/// to satisfy strict spec-schema validators (OIDC Discovery 1.0 §3
/// lists both as REQUIRED). The endpoints themselves return 501
/// Not Implemented—the kit does not run authorisation code or
/// token-exchange flows—so a consumer that follows discovery and
/// tries to use them gets a clear, spec-defined failure rather
/// than the discovery-doc rejection that omitting the fields
/// would produce.
pub(super) async fn discovery(State(state): State<AppState>) -> Json<Value> {
	let issuer_url = state.issuer_url.as_str();
	Json(json!({
		"issuer": issuer_url,
		"authorization_endpoint": format!("{issuer_url}/authorize"),
		"token_endpoint": format!("{issuer_url}/token"),
		"jwks_uri": format!("{issuer_url}/jwks"),
		"userinfo_endpoint": format!("{issuer_url}/userinfo"),
		"id_token_signing_alg_values_supported": ["RS256"],
		"response_types_supported": ["id_token"],
		"subject_types_supported": ["public"],
	}))
}

/// Placeholder for `authorization_endpoint`. Always returns
/// 501 Not Implemented because the kit mints tokens directly
/// rather than running an authorisation flow. Exists so the
/// route advertised in discovery resolves to a well-defined
/// HTTP status rather than 404, which would suggest the
/// endpoint is missing entirely.
pub(super) async fn authorize() -> StatusCode {
	StatusCode::NOT_IMPLEMENTED
}

/// Placeholder for `token_endpoint`. Always returns 501 Not
/// Implemented for the same reason as `authorize`. A future
/// slice may replace this with a real handler (e.g. for
/// RFC 8693 token exchange); until then the placeholder keeps
/// the discovery doc honest about every advertised endpoint
/// resolving to *something*.
pub(super) async fn token() -> StatusCode {
	StatusCode::NOT_IMPLEMENTED
}

/// Serves the JSON Web Key Set. Always exactly one RSA key—the one
/// used to sign every ID token this issuer mints.
pub(super) async fn jwks(State(state): State<AppState>) -> Json<Value> {
	Json(state.signer.jwks())
}

/// Body schema for `POST /userinfo` per RFC 6750 §2.2: a
/// form-encoded request body with an `access_token` parameter
/// carrying the bearer. Both fields are optional at this layer
/// because the token may instead arrive in the `Authorization`
/// header; see `userinfo_post` for the priority rules.
#[derive(Debug, Default, Deserialize)]
pub(super) struct UserinfoForm {
	access_token: Option<String>,
}

/// Serves the userinfo document for a valid bearer (GET).
///
/// OIDC Core 1.0 §5.3 mandates support for both GET and POST;
/// this handler is the GET path. Bearer extraction is
/// header-only here because GET has no body.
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
pub(super) async fn userinfo_get(
	State(state): State<AppState>,
	headers: HeaderMap,
) -> Result<Json<Value>, HandlerError> {
	let token = extract_bearer(&headers).ok_or(HandlerError::Unauthorized)?;
	verify_and_strip(&state, token).map(Json)
}

/// Serves the userinfo document for a valid bearer (POST).
///
/// OIDC Core 1.0 §5.3 + RFC 6750 §2.2 allow the bearer to
/// arrive either in the `Authorization` header or in a
/// form-encoded body parameter named `access_token`. We
/// accept both, with the header taking precedence when both
/// are present (matching RFC 6750's recommendation that
/// clients use exactly one transmission method per request,
/// but the spec requires the server to handle either).
///
/// `Result<Form<…>, FormRejection>` keeps this handler
/// resilient to requests without a form body (POST with the
/// bearer in the header, no `Content-Type`): when form
/// extraction fails the rejection is captured rather than
/// propagated, and we fall through to the header path. axum
/// does not implement `OptionalFromRequest` for `Form`, so
/// `Option<Form<…>>` would not compile—the `Result` wrapper
/// is the supported way to make a body extractor optional.
pub(super) async fn userinfo_post(
	State(state): State<AppState>,
	headers: HeaderMap,
	form: Result<Form<UserinfoForm>, FormRejection>,
) -> Result<Json<Value>, HandlerError> {
	let token = extract_bearer(&headers)
		.map(str::to_owned)
		.or_else(|| form.ok().and_then(|Form(body)| body.access_token))
		.ok_or(HandlerError::Unauthorized)?;
	verify_and_strip(&state, &token).map(Json)
}

/// Verifies a bearer against the issuer's signing key and
/// returns its claims with the JWT-lifecycle claims stripped.
/// Shared by `userinfo_get` and `userinfo_post` so the two
/// methods cannot diverge on what counts as a valid token or
/// what the response shape looks like.
fn verify_and_strip(state: &AppState, token: &str) -> Result<Value, HandlerError> {
	let mut claims = state
		.signer
		.verify(token, &state.issuer_url)
		.map_err(|_| HandlerError::Unauthorized)?;
	strip_jwt_only_claims(&mut claims);
	Ok(claims)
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
