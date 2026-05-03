//! Admin `POST /mint` handler.
//!
//! `/mint` is the over-the-wire entry point for non-Rust test
//! clients that cannot construct a `SubjectBuilder` directly. It
//! is non-spec and intentionally distinct from the OIDC
//! handlers in `super::handlers`: those are part of the public
//! contract a verifier walks; this one is an admin tool the
//! operator opts into via `StartOptions::admin_secret`.
//!
//! Request and response types live here because they are the
//! wire shape for this endpoint specifically; they are not
//! part of any other module's contract.

use std::collections::BTreeMap;
use std::time::{Duration, SystemTime};

use axum::extract::State;
use axum::http::HeaderMap;
use axum::response::Json;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::subject::{DEFAULT_AUDIENCE, DEFAULT_LIFETIME, TokenSpec, mint_id_token};

use super::{AppState, HandlerError, extract_bearer};

/// Body schema for `POST /mint`. Every field except `sub` is
/// optional; serde defaults handle the missing-field cases so a
/// minimal request is just `{"sub":"alice"}`.
///
/// `expires_in_secs` is named explicitly (rather than carrying a
/// `Duration`) because JSON has no native duration type and a
/// number-of-seconds field is the convention OAuth and OIDC use
/// for `expires_in`.
#[derive(Debug, Deserialize)]
pub(super) struct MintRequest {
	sub: String,
	#[serde(default)]
	audience: Option<String>,
	#[serde(default)]
	expires_in_secs: Option<u64>,
	#[serde(default)]
	claims: BTreeMap<String, Value>,
}

/// Response body for `POST /mint`. A single string field rather
/// than a bare string so the response is a JSON object and can be
/// extended later (e.g. with a `kid` or `expires_at` field)
/// without breaking clients that decode by JSON shape.
#[derive(Debug, Serialize)]
pub(super) struct MintResponse {
	token: String,
}

/// Mints a freshly signed JWT for non-Rust test clients.
///
/// Returns 404 if the issuer was started without an
/// `admin_secret` (the route is not registered in that case;
/// this branch is defensive and exists so the type system can
/// guarantee the handler never runs without a configured
/// secret). Returns 401 with a `WWW-Authenticate: Bearer`
/// challenge header if the request is missing a bearer or the
/// bearer does not match the configured admin secret. On
/// success returns 200 with `{"token": "..."}`. Body parsing
/// failures are handled by axum's default `Json` rejection,
/// which produces a 422 (or 400, depending on axum version) and
/// never reaches this function.
pub(super) async fn mint(
	State(state): State<AppState>,
	headers: HeaderMap,
	Json(request): Json<MintRequest>,
) -> Result<Json<MintResponse>, HandlerError> {
	let admin_secret = state
		.admin_secret
		.as_deref()
		.ok_or(HandlerError::NotFound)?;
	let bearer = extract_bearer(&headers).ok_or(HandlerError::Unauthorized)?;
	if bearer != admin_secret {
		return Err(HandlerError::Unauthorized);
	}

	let spec = TokenSpec {
		sub: request.sub,
		audience: request
			.audience
			.unwrap_or_else(|| DEFAULT_AUDIENCE.to_string()),
		issued_at: SystemTime::now(),
		lifetime: request
			.expires_in_secs
			.map_or(DEFAULT_LIFETIME, Duration::from_secs),
		claims: request.claims,
	};
	let token = mint_id_token(&state.signer, &state.issuer_url, spec);

	Ok(Json(MintResponse { token }))
}
