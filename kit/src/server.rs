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

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use axum::Router;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::Json;
use axum::routing::{get, post};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;

use crate::signer::{Signer, SignerError};
use crate::user::{DEFAULT_AUDIENCE, DEFAULT_LIFETIME, TokenSpec, UserBuilder, mint_id_token};

/// Default loopback bind address. An ephemeral port (`:0`) lets
/// concurrent in-process tests run without colliding on a fixed
/// port.
const DEFAULT_LISTEN: SocketAddr =
	SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), 0);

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

/// Knobs that control how an issuer is brought up.
///
/// Constructed via `StartOptions::default()` (loopback ephemeral
/// port, auto-derived issuer URL, no admin endpoint) and then
/// overridden field-by-field. Marked `#[non_exhaustive]` so
/// future fields can be added without breaking external callers
/// who construct via `..Default::default()`.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct StartOptions {
	/// Address the HTTP server binds to. `127.0.0.1:0` (the
	/// default) gives a loopback ephemeral port suitable for
	/// in-process tests; `0.0.0.0:9090` (or similar) is the
	/// natural choice when the mock runs as a sidecar
	/// container reachable across a network.
	pub listen: SocketAddr,

	/// Externally advertised issuer URL. When `None` the
	/// issuer URL is derived from the bound address as
	/// `http://{addr}`, which is the right answer for
	/// loopback tests but wrong for sidecar deployments
	/// (`0.0.0.0` is not routable). Containers and sidecars
	/// should set this explicitly to whatever URL clients use
	/// to reach the mock.
	pub issuer_url: Option<String>,

	/// Bearer secret protecting `POST /mint`. When `None` the
	/// `/mint` route is not registered at all (every request
	/// gets a 404), so an issuer brought up without an admin
	/// secret cannot accidentally expose the minting oracle.
	/// Setting this is the only way to enable the endpoint.
	pub admin_secret: Option<String>,
}

impl Default for StartOptions {
	fn default() -> Self {
		Self {
			listen: DEFAULT_LISTEN,
			issuer_url: None,
			admin_secret: None,
		}
	}
}

impl StartOptions {
	/// Overrides the bind address. The default is a loopback
	/// ephemeral port; sidecar deployments typically pass
	/// something like `"0.0.0.0:9090".parse()?`.
	#[must_use]
	pub fn with_listen(mut self, listen: SocketAddr) -> Self {
		self.listen = listen;
		self
	}

	/// Overrides the externally advertised issuer URL.
	/// Required when the bind address is not how clients
	/// reach the mock (e.g. `0.0.0.0` is not routable).
	#[must_use]
	pub fn with_issuer_url(mut self, issuer_url: impl Into<String>) -> Self {
		self.issuer_url = Some(issuer_url.into());
		self
	}

	/// Sets the admin secret guarding `POST /mint` and
	/// thereby enables the route. Without this, `/mint`
	/// returns 404 to every request.
	#[must_use]
	pub fn with_admin_secret(mut self, admin_secret: impl Into<String>) -> Self {
		self.admin_secret = Some(admin_secret.into());
		self
	}
}

/// Internal axum app state. Handlers need the signer (to publish
/// the JWKS and sign minted tokens), the issuer URL (to embed in
/// discovery and as the `iss` claim), and—if configured—the
/// admin secret guarding `/mint`. Bundled into one `Clone` struct
/// so handler signatures stay one-extractor-wide.
#[derive(Clone)]
struct AppState {
	signer: Arc<Signer>,
	issuer_url: String,
	admin_secret: Option<String>,
}

impl MockIssuer {
	/// Boots a fresh issuer on an ephemeral loopback port with
	/// default options. Equivalent to
	/// `start_with(StartOptions::default())`. The most common
	/// entry point for in-process integration tests.
	///
	/// # Errors
	///
	/// Returns `StartError::Signer` if RSA keypair generation
	/// fails (only on a broken system RNG). Returns
	/// `StartError::Io` if binding to `127.0.0.1:0` fails
	/// (ephemeral ports exhausted, or the loopback interface is
	/// down).
	pub async fn start() -> Result<Self, StartError> {
		Self::start_with(StartOptions::default()).await
	}

	/// Boots a fresh issuer with explicit options. See
	/// `StartOptions` for the available knobs.
	///
	/// Returns once the listener is bound and the background
	/// server task is spawned, so the next HTTP fetch is
	/// guaranteed not to race the listener.
	///
	/// # Errors
	///
	/// Returns `StartError::Signer` if RSA keypair generation
	/// fails. Returns `StartError::Io` if binding to
	/// `options.listen` fails.
	pub async fn start_with(options: StartOptions) -> Result<Self, StartError> {
		let signer = Arc::new(Signer::new()?);

		// Bind to the requested address. `local_addr()` returns
		// the actual bound port, which we use to derive the
		// default issuer URL when the caller did not supply one.
		let listener = TcpListener::bind(options.listen).await?;
		let addr = listener.local_addr()?;
		let issuer_url = options
			.issuer_url
			.unwrap_or_else(|| format!("http://{addr}"));

		let state = AppState {
			signer: Arc::clone(&signer),
			issuer_url: issuer_url.clone(),
			admin_secret: options.admin_secret,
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

/// Builds the axum router. Registers the OIDC routes
/// unconditionally; registers `/mint` only when an admin secret
/// is configured, so an issuer brought up without
/// `admin_secret` cannot accidentally expose the minting
/// oracle.
fn router(state: AppState) -> Router {
	let mut router = Router::<AppState>::new()
		.route("/.well-known/openid-configuration", get(discovery))
		.route("/jwks", get(jwks))
		.route("/userinfo", get(userinfo));
	if state.admin_secret.is_some() {
		router = router.route("/mint", post(mint));
	}
	router.with_state(state)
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

/// Body schema for `POST /mint`. Every field except `sub` is
/// optional; serde defaults handle the missing-field cases so a
/// minimal request is just `{"sub":"alice"}`.
///
/// `expires_in_secs` is named explicitly (rather than carrying a
/// `Duration`) because JSON has no native duration type and a
/// number-of-seconds field is the convention OAuth and OIDC use
/// for `expires_in`.
#[derive(Debug, Deserialize)]
struct MintRequest {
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
struct MintResponse {
	token: String,
}

/// Mints a freshly signed JWT for non-Rust test clients.
///
/// Returns 404 if the issuer was started without an
/// `admin_secret` (the route is not registered in that case;
/// this branch is defensive and exists so the type system can
/// guarantee the handler never runs without a configured
/// secret). Returns 401 if the request is missing a bearer or
/// the bearer does not match the configured admin secret. On
/// success returns 200 with `{"token": "..."}`. Body parsing
/// failures are handled by axum's default `Json` rejection,
/// which produces a 422 (or 400, depending on axum version) and
/// never reaches this function.
async fn mint(
	State(state): State<AppState>,
	headers: HeaderMap,
	Json(request): Json<MintRequest>,
) -> Result<Json<MintResponse>, StatusCode> {
	let admin_secret = state.admin_secret.as_deref().ok_or(StatusCode::NOT_FOUND)?;
	let bearer = extract_bearer(&headers).ok_or(StatusCode::UNAUTHORIZED)?;
	if bearer != admin_secret {
		return Err(StatusCode::UNAUTHORIZED);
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
