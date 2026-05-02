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
//!   `UserBuilder` directly.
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

mod handlers;
mod lifecycle;
mod mint;

pub use lifecycle::{MockIssuer, StartError, StartOptions};

use std::sync::Arc;

use axum::Router;
use axum::http::{HeaderMap, header};
use axum::routing::{get, post};

use crate::signer::Signer;

/// Internal axum app state. Handlers need the signer (to publish
/// the JWKS and sign minted tokens), the issuer URL (to embed in
/// discovery and as the `iss` claim), and—if configured—the
/// admin secret guarding `/mint`. Bundled into one `Clone` struct
/// so handler signatures stay one-extractor-wide.
///
/// Lives in the parent `server` module rather than in any one
/// submodule because it is the cross-cutting type every handler
/// extracts. Keeping it here avoids choosing a sibling to
/// "own" it and forcing the others to import from it.
#[derive(Clone)]
struct AppState {
	signer: Arc<Signer>,
	issuer_url: String,
	admin_secret: Option<String>,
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
		.route("/jwks", get(handlers::jwks))
		.route("/userinfo", get(handlers::userinfo));
	if state.admin_secret.is_some() {
		router = router.route("/mint", post(mint::mint));
	}
	router.with_state(state)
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
