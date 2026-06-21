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
///
/// Two affordances keep callers from having to think about the
/// difference between the wire shape and a JWT payload:
///
/// - `aud` is the canonical JWT claim name; `audience` is a
///   deprecated field kept for callers that used the earlier wire
///   shape. They are modelled as two distinct fields rather than
///   a serde alias because an alias treats both spellings as one
///   field—supplying both would be a duplicate-field error—whereas
///   the contract here is that `aud` wins when both are present.
///   The handler resolves that precedence with `aud.or(audience)`.
/// - Top-level fields that are not `sub`/`aud`/`audience`/
///   `expires_in_secs`/`claims` are collected into `extra_claims`
///   via `flatten` and merged into the token's claims, so a
///   caller can hand-shape a JWT payload
///   (`{"sub":"u","aud":"a","groups":["g"]}`) exactly as they
///   think of it. On a key collision between a top-level field
///   and the explicit `claims` block, the top-level field
///   wins—it is the more local, more specific spelling for this
///   call.
#[derive(Debug, Deserialize)]
pub(super) struct MintRequest {
	sub: String,
	#[serde(default)]
	aud: Option<String>,
	#[serde(default)]
	audience: Option<String>,
	#[serde(default)]
	expires_in_secs: Option<u64>,
	#[serde(default)]
	claims: BTreeMap<String, Value>,
	#[serde(flatten)]
	extra_claims: BTreeMap<String, Value>,
}

/// Response body for `POST /mint`. Aligned with the OAuth 2.0
/// token response so that consumer code targeting a real
/// authorisation server's token response (Okta's `/v1/token`
/// returns `access_token`, `token_type`, `expires_in`) does not
/// have to special-case the mock. `token` is retained as a
/// deprecated alias for callers that read the earlier
/// single-field shape.
#[derive(Debug, Serialize)]
pub(super) struct MintResponse {
	access_token: String,
	/// Deprecated alias for `access_token`, carrying the same
	/// value so callers reading `token` keep working for a
	/// release cycle. Slated for removal once the response
	/// stabilises on the OAuth 2.0 names.
	token: String,
	token_type: &'static str,
	expires_in: u64,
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
/// success returns 200 with an OAuth 2.0-aligned body carrying
/// both `access_token` and the deprecated `token` alias. Body parsing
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

	let lifetime = request
		.expires_in_secs
		.map_or(DEFAULT_LIFETIME, Duration::from_secs);

	// Merge the flattened top-level claims into the explicit
	// `claims` block. `BTreeMap::insert` overwrites, so iterating
	// `extra_claims` last gives top-level fields the win on a key
	// collision—the order documented on `MintRequest`.
	let mut claims = request.claims;
	for (key, value) in request.extra_claims {
		claims.insert(key, value);
	}

	let spec = TokenSpec {
		sub: request.sub,
		audience: request
			.aud
			.or(request.audience)
			.unwrap_or_else(|| DEFAULT_AUDIENCE.to_string()),
		issued_at: SystemTime::now(),
		lifetime,
		claims,
	};
	let current = state
		.keys
		.read()
		.expect("key ring lock is not poisoned")
		.current();
	let token = mint_id_token(&current, &state.issuer_url, spec);

	Ok(Json(MintResponse {
		access_token: token.clone(),
		token,
		token_type: "Bearer",
		expires_in: lifetime.as_secs(),
	}))
}
