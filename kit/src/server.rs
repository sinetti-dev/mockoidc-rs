//! HTTP server for the mock issuer.
//!
//! Boots an axum app and exposes the read-only surface of
//! `OpenID` Connect Core/Discovery 1.0:
//!
//! - `/.well-known/openid-configuration`—the discovery document
//! - `/jwks`—the JSON Web Key Set advertised by discovery
//! - `/userinfo`—bearer-protected; returns the token's claims as
//!   JSON, with JWT-only claims (`iss`, `aud`, `exp`, `iat`,
//!   `nbf`, `jti`) stripped
//!
//! Plus one non-spec admin endpoint, registered only when the
//! caller supplies an `admin_secret` via `StartOptions`:
//!
//! - `POST /mint`—admin-bearer-protected; takes a JSON request
//!   describing a subject, audience, lifetime, and arbitrary
//!   claims, and returns a freshly signed JWT. Intended for
//!   non-Rust test clients that cannot call the kit's
//!   `SubjectBuilder` directly.
//!
//! `/token`, `/authorize`, `end_session_endpoint`, and refresh
//! flows are not implemented. Tokens are minted directly through
//! the builder API or `/mint`, never redeemed from an
//! authorisation code.
//!
//! Bind address: `MockIssuer::start()` binds to a loopback
//! ephemeral port (`127.0.0.1:0`) suitable for in-process tests.
//! `MockIssuer::start_with(StartOptions)` accepts any
//! `SocketAddr`, including `0.0.0.0:9090` for sidecar
//! deployments where the mock is reachable across a container
//! network.
//!
//! Issuer URL: defaults to `http://{bound-addr}`, which is what
//! a discovery consumer on the same host expects. Callers in
//! container networks override via `StartOptions::issuer_url` so
//! discovery advertises the externally reachable URL (e.g.
//! `http://mockoidc:9090`) rather than the internal bind
//! address (e.g. `http://0.0.0.0:9090`, which is not a routable
//! address).
//!
//! The server runs on a tokio task spawned by `start*()`. The
//! task is owned by the `MockIssuer` and aborted on drop, so a
//! test that lets the issuer go out of scope at end-of-scope
//! leaks nothing—no lingering ports, no detached tasks.
//!
//! # Module layout
//!
//! - `lifecycle`—`MockIssuer`, `StartOptions`, `StartError`,
//!   the bind/spawn/drop lifecycle.
//! - `handlers`—the OIDC core/discovery handlers (discovery,
//!   JWKS, userinfo) and JWT-claim helpers used only on the
//!   userinfo response shape.
//! - `mint`—the admin `POST /mint` endpoint, its request and
//!   response types, and the conversion from request body to
//!   `TokenSpec`.
//!
//! Cross-cutting items live here at the parent: `AppState` (the
//! handler state extractor target, threaded through every
//! handler), `router` (the only place that knows the full route
//! table), and `extract_bearer` (shared between `userinfo` and
//! `mint`). Keeping these in the parent module avoids the
//! "where do I put it?" question that arises when two siblings
//! both need a helper.

#[cfg(feature = "control")]
mod control;
mod handlers;
mod introspect;
mod keyring;
mod lifecycle;
mod mint;
mod token;

#[cfg(feature = "tls")]
mod tls;

pub use lifecycle::{MockIssuer, StartError, StartOptions};

#[cfg(feature = "control")]
pub use control::{Endpoint, FaultGuard, FaultResponse};

#[cfg(feature = "tls")]
pub use tls::TlsConfig;

use std::sync::{Arc, RwLock};

use axum::Router;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};

#[cfg(feature = "control")]
use control::ControlState;
use keyring::KeyRing;

/// Internal axum app state. Handlers need the key ring (to publish
/// the JWKS and sign or verify tokens with the current/active
/// keys), the issuer URL (to embed in discovery and as the `iss`
/// claim), and—if configured—the admin secret guarding `/mint`.
/// Bundled into one `Clone` struct so handler signatures stay
/// one-extractor-wide.
///
/// The key ring sits behind an `RwLock` because rotation mutates
/// it on the live `MockIssuer` while the server task reads it to
/// serve requests. Critical sections are tiny and synchronous (no
/// `.await` is held across the guard), so a `std` `RwLock` is
/// sufficient and avoids an async lock.
///
/// Lives in the parent `server` module rather than in any one
/// submodule because it is the cross-cutting type every handler
/// extracts. Keeping it here avoids choosing a sibling to
/// "own" it and forcing the others to import from it.
#[derive(Clone)]
struct AppState {
	keys: Arc<RwLock<KeyRing>>,
	issuer_url: String,
	admin_secret: Option<String>,
	/// Shared test-control state (faults, tamper, hit accounting).
	/// Only present under the `control` feature; the same `Arc` is
	/// held by the `MockIssuer` handle so its arming methods and
	/// the server's middleware/handlers see one state.
	#[cfg(feature = "control")]
	control: Arc<ControlState>,
}

/// Builds the axum router. Registers the OIDC routes
/// unconditionally; registers `/mint` only when an admin secret
/// is configured, so an issuer brought up without
/// `admin_secret` cannot accidentally expose the minting
/// oracle.
///
/// Lives in the parent module because it is the only place that
/// knows the full route table—every other module sees only its
/// own handlers.
fn router(state: AppState) -> Router {
	let mut router = Router::<AppState>::new()
		.route(
			"/.well-known/openid-configuration",
			get(handlers::discovery),
		)
		// RFC 8414 fallback: the OAuth 2.0 authorisation-server
		// metadata path, serving the same document as the OIDC
		// well-known path. A discovery client that prefers OIDC
		// but falls back to RFC 8414 (the gateway does) can be
		// tested against either path.
		.route(
			"/.well-known/oauth-authorization-server",
			get(handlers::discovery),
		)
		.route("/jwks", get(handlers::jwks))
		.route(
			"/userinfo",
			get(handlers::userinfo_get).post(handlers::userinfo_post),
		)
		// `/authorize` is a 501 placeholder—the kit does not
		// run authorisation flows, so the URL advertised in
		// discovery resolves to "not implemented".
		.route("/authorize", get(handlers::authorize))
		// `/token` implements RFC 8693 token exchange; see
		// `token::token` for the contract.
		.route("/token", post(token::token))
		// `/introspect` implements RFC 7662 token introspection;
		// see `introspect::introspect` for the contract.
		.route("/introspect", post(introspect::introspect));
	if state.admin_secret.is_some() {
		router = router.route("/mint", post(mint::mint));
	}
	// The control middleware sits ahead of every route: it records
	// the hit and short-circuits with an armed fault before the
	// real handler runs. Only layered under the `control` feature,
	// so a default build has no fault-check overhead.
	#[cfg(feature = "control")]
	let router = router.layer(axum::middleware::from_fn_with_state(
		Arc::clone(&state.control),
		control::control_middleware,
	));
	router.with_state(state)
}

/// Authentication / authorisation failure modes for the
/// bearer-protected handlers (`/userinfo` and `/mint`).
///
/// Implements `IntoResponse` so each variant maps to its own
/// HTTP status, and—on 401—the spec-mandated
/// `WWW-Authenticate: Bearer` challenge header that RFC 6750
/// §3 requires on a bearer-protected response.
///
/// Shared by both handlers via the parent module so the
/// challenge header is constructed in exactly one place.
pub(super) enum HandlerError {
	/// Missing or invalid bearer. Maps to 401 with a
	/// `WWW-Authenticate` challenge so a compliant client
	/// recognises the failure as "needs a bearer" rather
	/// than "endpoint is gone".
	Unauthorized,

	/// Endpoint exists but is not enabled in this
	/// configuration (currently only used by `/mint` when
	/// `admin_secret` is unset). 404 because, as far as
	/// any client should be able to tell, the route is not
	/// part of this issuer's surface.
	NotFound,
}

impl IntoResponse for HandlerError {
	fn into_response(self) -> Response {
		match self {
			Self::Unauthorized => {
				// `Bearer realm="mockoidc"` is the simplest
				// RFC 6750-compliant challenge. We do not
				// yet differentiate "missing" from "invalid"
				// via the `error=` parameter; that would
				// require threading a richer error type
				// through the handlers, and bare `Bearer`
				// is what 99 % of clients check for.
				(
					StatusCode::UNAUTHORIZED,
					[(header::WWW_AUTHENTICATE, "Bearer realm=\"mockoidc\"")],
				)
					.into_response()
			}
			Self::NotFound => StatusCode::NOT_FOUND.into_response(),
		}
	}
}

/// Extracts the bearer token from an `Authorization` header.
/// Returns `None` if the header is absent, malformed, or carries
/// a scheme other than `Bearer` (case-insensitive per
/// RFC 7235 §2.1).
///
/// Shared by the `userinfo` and `mint` handlers, hence its
/// home at the parent module level rather than in either
/// handler's submodule.
fn extract_bearer(headers: &HeaderMap) -> Option<&str> {
	let header_value = headers.get(header::AUTHORIZATION)?;
	let value_str = header_value.to_str().ok()?;
	let (scheme, token) = value_str.split_once(' ')?;
	if scheme.eq_ignore_ascii_case("bearer") {
		Some(token.trim())
	} else {
		None
	}
}
