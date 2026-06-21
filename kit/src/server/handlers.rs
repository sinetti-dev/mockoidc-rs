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
use serde_json::Value;

use crate::discovery::discovery_document;
use crate::userinfo::strip_jwt_only_claims;

use super::{AppState, HandlerError, extract_bearer};

/// Serves the discovery document. Every URL is absolute and rooted
/// at the issuer URL the caller bound at startup, which is the only
/// guarantee a discovery consumer needs to chase the rest of the
/// endpoints from here.
///
/// Serves the discovery document. Defers to
/// `crate::discovery::discovery_document` so the response shape
/// is shared with every other backend (notably the
/// `mockoidc-spin` component).
pub(super) async fn discovery(State(state): State<AppState>) -> Json<Value> {
	// Under the `control` feature, a test may have armed a
	// mutation that rewrites the served document (so its hash no
	// longer matches a pinned value). Applied after the canonical
	// build, on both well-known paths, and a no-op when no tamper
	// is armed. Without the feature the document is served as-is
	// (and is never made mutable).
	#[cfg(feature = "control")]
	let document = {
		let mut document = discovery_document(&state.issuer_url);
		state.control.apply_tamper(&mut document);
		document
	};
	#[cfg(not(feature = "control"))]
	let document = discovery_document(&state.issuer_url);
	Json(document)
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

/// Serves the JSON Web Key Set: every active key in the ring
/// (the current signing key plus any retiring keys still inside
/// their rotation grace window). A fresh issuer publishes exactly
/// one key.
pub(super) async fn jwks(State(state): State<AppState>) -> Json<Value> {
	let jwks = state
		.keys
		.read()
		.expect("key ring lock is not poisoned")
		.jwks();
	Json(jwks)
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
/// what the response shape looks like. Stripping itself is
/// delegated to `crate::userinfo::strip_jwt_only_claims` so
/// every backend produces the same response shape.
fn verify_and_strip(state: &AppState, token: &str) -> Result<Value, HandlerError> {
	let mut claims = state
		.keys
		.read()
		.expect("key ring lock is not poisoned")
		.verify(token, &state.issuer_url)
		.map_err(|_| HandlerError::Unauthorized)?;
	strip_jwt_only_claims(&mut claims);
	Ok(claims)
}
