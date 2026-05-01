//! HTTP server for the mock issuer.
//!
//! Boots an axum app on `127.0.0.1:0` (ephemeral port) and exposes
//! the read-only surface of `OpenID` Connect Core/Discovery 1.0:
//!
//! - `/.well-known/openid-configuration`—the discovery document
//! - `/jwks`—the JSON Web Key Set advertised by discovery
//! - `/userinfo`—bearer-protected; returns the token's claims as
//!   JSON, with JWT-only claims (`iss`, `aud`, `exp`, `iat`,
//!   `nbf`, `jti`) stripped
//!
//! `/token` is not implemented. The kit is built around minting
//! tokens directly through the builder API rather than serving
//! them via authorisation flows.
//!
//! The server runs on a tokio task spawned by `MockIssuer::start()`.
//! The task is owned by the `MockIssuer` and aborted on drop, so a
//! test that lets the issuer go out of scope at end-of-scope leaks
//! nothing—no lingering ports, no detached tasks.
//!
//! Listening on `127.0.0.1` (not `0.0.0.0`) is deliberate: the mock
//! should never be reachable from outside the host. Its tokens are
//! deterministic, its key material is in-memory only, and any
//! external party able to connect to it would by definition have
//! access to a signing oracle for arbitrary claims.

use std::net::SocketAddr;
use std::sync::Arc;

use axum::Router;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::Json;
use axum::routing::get;
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;

use crate::signer::{Signer, SignerError};
use crate::user::UserBuilder;

/// A running mock OIDC issuer.
///
/// Construct via `MockIssuer::start()`. The returned value owns the
/// signing material and the background server task; dropping it
/// aborts the task and frees the port.
pub struct MockIssuer {
	addr: SocketAddr,
	issuer_url: String,
	signer: Arc<Signer>,
	server_task: JoinHandle<()>,
}

/// Errors that can occur while bringing up the issuer.
///
/// `Io` covers listener-bind failures and any IO error the axum
/// runtime produces during the very first ready check. `Signer`
/// wraps the keygen failures from the `signer` module.
#[derive(Debug)]
pub enum StartError {
	/// Binding the TCP listener (or running the server) failed.
	Io(std::io::Error),
	/// Generating the signing keypair failed.
	Signer(SignerError),
}

impl std::fmt::Display for StartError {
	fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		match self {
			Self::Io(err) => write!(formatter, "io error: {err}"),
			Self::Signer(err) => write!(formatter, "signer error: {err}"),
		}
	}
}

impl std::error::Error for StartError {
	fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
		match self {
			Self::Io(err) => Some(err),
			Self::Signer(err) => Some(err),
		}
	}
}

impl From<std::io::Error> for StartError {
	fn from(err: std::io::Error) -> Self {
		Self::Io(err)
	}
}

impl From<SignerError> for StartError {
	fn from(err: SignerError) -> Self {
		Self::Signer(err)
	}
}

/// Internal axum app state. Handlers need both the signer (to
/// publish the JWKS) and the issuer URL (to embed as absolute URLs
/// in the discovery document). We bundle them in a single `Clone`
/// struct rather than register two separate state extractors so
/// handler signatures stay one-extractor-wide.
#[derive(Clone)]
struct AppState {
	signer: Arc<Signer>,
	issuer_url: String,
}

impl MockIssuer {
	/// Boots a fresh issuer on an ephemeral loopback port. Returns
	/// once the listener is bound and the background server task
	/// is spawned, so the next HTTP fetch is guaranteed not to
	/// race the listener.
	///
	/// # Errors
	///
	/// Returns `StartError::Signer` if RSA keypair generation
	/// fails (only on a broken system RNG). Returns
	/// `StartError::Io` if binding to `127.0.0.1:0` fails
	/// (ephemeral ports exhausted, or the loopback interface is
	/// down).
	pub async fn start() -> Result<Self, StartError> {
		let signer = Arc::new(Signer::new()?);

		// Bind to an OS-assigned ephemeral port so concurrent
		// tests never collide. `local_addr()` returns the actual
		// bound port, which is what we embed in the issuer URL.
		let listener = TcpListener::bind("127.0.0.1:0").await?;
		let addr = listener.local_addr()?;
		let issuer_url = format!("http://{addr}");

		let state = AppState {
			signer: Arc::clone(&signer),
			issuer_url: issuer_url.clone(),
		};
		let app = router(state);

		// `axum::serve` drives the listener until it is closed.
		// We discard the result because the only failure surface
		// is the listener itself, which we own and abort via
		// `Drop`. A test mock has no operator to surface a tail
		// error to.
		let server_task = tokio::spawn(async move {
			let _ = axum::serve(listener, app).await;
		});

		Ok(Self {
			addr,
			issuer_url,
			signer,
			server_task,
		})
	}

	/// The canonical issuer URL—the value clients should use as
	/// the base for OIDC discovery
	/// (`<issuer>/.well-known/openid-configuration`).
	#[must_use]
	pub fn issuer(&self) -> String {
		self.issuer_url.clone()
	}

	/// The bound socket address. Useful for tests that want to
	/// assert on the port without re-parsing the issuer URL.
	#[must_use]
	pub fn addr(&self) -> SocketAddr {
		self.addr
	}

	/// Begins constructing an ID token for the given subject. See
	/// `UserBuilder` for the full builder surface.
	#[must_use]
	pub fn user(&self, sub: impl Into<String>) -> UserBuilder<'_> {
		UserBuilder::new(self, sub.into())
	}

	/// Internal access to the signer for the user builder. Not
	/// part of the public API, hence `pub(crate)`.
	pub(crate) fn signer(&self) -> &Signer {
		&self.signer
	}
}

impl Drop for MockIssuer {
	fn drop(&mut self) {
		// Abort the server task immediately. Tests construct and
		// drop many `MockIssuer` instances per process; `abort`
		// is the fastest cleanup path and the listener is closed
		// as a side effect of the task being dropped.
		self.server_task.abort();
	}
}

/// Builds the axum router. Exposed as a free function rather than
/// an `MockIssuer` method so it can be unit-tested without booting
/// a listener (future slice).
fn router(state: AppState) -> Router {
	Router::new()
		.route("/.well-known/openid-configuration", get(discovery))
		.route("/jwks", get(jwks))
		.route("/userinfo", get(userinfo))
		.with_state(state)
}

/// Serves the discovery document. Every URL is absolute and rooted
/// at the issuer URL the caller bound at startup, which is the only
/// guarantee a discovery consumer needs to chase the rest of the
/// endpoints from here.
async fn discovery(State(state): State<AppState>) -> Json<Value> {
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
async fn jwks(State(state): State<AppState>) -> Json<Value> {
	Json(state.signer.jwks())
}

/// JWT-only claim names that are stripped from the userinfo
/// response. These describe a token's lifecycle (where it came
/// from, who it's for, when it expires) rather than the user's
/// attributes; including them in `/userinfo` would muddy the
/// response and risk leaking lifecycle metadata into downstream
/// systems that copy userinfo into headers or logs.
const JWT_ONLY_CLAIMS: &[&str] = &["iss", "aud", "exp", "iat", "nbf", "jti"];

/// Serves the userinfo document for a valid bearer.
///
/// Returns 401 (with no body) for any of:
/// - missing `Authorization` header
/// - non-`Bearer` scheme
/// - bearer that fails signature, issuer, or expiry validation
///
/// On success returns the token's claims as JSON, with
/// `JWT_ONLY_CLAIMS` removed. Audience is not validated here;
/// see `Signer::verify` for the rationale.
async fn userinfo(
	State(state): State<AppState>,
	headers: HeaderMap,
) -> Result<Json<Value>, StatusCode> {
	let token = extract_bearer(&headers).ok_or(StatusCode::UNAUTHORIZED)?;
	let mut claims = state
		.signer
		.verify(token, &state.issuer_url)
		.map_err(|_| StatusCode::UNAUTHORIZED)?;
	strip_jwt_only_claims(&mut claims);
	Ok(Json(claims))
}

/// Extracts the bearer token from an `Authorization` header.
/// Returns `None` if the header is absent, malformed, or carries
/// a scheme other than `Bearer` (case-insensitive per
/// RFC 7235 §2.1).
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
