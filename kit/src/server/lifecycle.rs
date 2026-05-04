//! `MockIssuer` lifecycle: bring-up, accessors, drop.
//!
//! Owns the lifecycle types `MockIssuer`, `StartOptions`, and
//! `StartError`, plus the loopback bind-address default. The
//! handler logic lives in sibling modules; this module only
//! cares about how an issuer comes up, what it exposes once
//! running, and how it tears down.

use std::net::SocketAddr;
use std::sync::Arc;

use tokio::net::TcpListener;
use tokio::task::JoinHandle;

use crate::signer::{DEFAULT_KID, Signer, SignerError};
use crate::subject::SubjectBuilder;

#[cfg(feature = "tls")]
use super::tls::TlsConfig;
use super::{AppState, router};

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
/// wraps the keygen failures from the `signer` module. `Tls`
/// (only when the `tls` feature is enabled) wraps the rustls
/// PEM-loading errors that `RustlsConfig::from_pem` produces
/// when the supplied cert or key is malformed.
#[derive(Debug)]
pub enum StartError {
	/// Binding the TCP listener (or running the server) failed.
	Io(std::io::Error),
	/// Generating the signing keypair failed.
	Signer(SignerError),
	/// Loading the supplied TLS material failed (cert/key
	/// PEM does not parse, or the key does not match the
	/// cert). Only constructible when the `tls` feature is
	/// enabled.
	#[cfg(feature = "tls")]
	Tls(std::io::Error),
}

impl std::fmt::Display for StartError {
	fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		match self {
			Self::Io(err) => write!(formatter, "io error: {err}"),
			Self::Signer(err) => write!(formatter, "signer error: {err}"),
			#[cfg(feature = "tls")]
			Self::Tls(err) => write!(formatter, "tls error: {err}"),
		}
	}
}

impl std::error::Error for StartError {
	fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
		match self {
			Self::Io(err) => Some(err),
			Self::Signer(err) => Some(err),
			#[cfg(feature = "tls")]
			Self::Tls(err) => Some(err),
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

	/// Key identifier embedded in the JWK and every signed
	/// token's header. When `None` the kit uses
	/// `mockoidc-key-1`. Override when a verifier-under-test
	/// is configured to expect a specific `kid`, or when a
	/// rotation test needs distinct identifiers across
	/// successive `MockIssuer` instances.
	pub kid: Option<String>,

	/// PEM-encoded TLS material. When `Some` the issuer serves
	/// HTTPS via rustls; the default issuer URL also switches
	/// from `http://...` to `https://...`. Only present when
	/// the `tls` feature is enabled.
	#[cfg(feature = "tls")]
	pub tls: Option<TlsConfig>,
}

impl Default for StartOptions {
	fn default() -> Self {
		Self {
			listen: DEFAULT_LISTEN,
			issuer_url: None,
			admin_secret: None,
			kid: None,
			#[cfg(feature = "tls")]
			tls: None,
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

	/// Sets the `kid` embedded in the JWK and every signed
	/// token's header. Overrides the default
	/// `mockoidc-key-1`.
	#[must_use]
	pub fn with_kid(mut self, kid: impl Into<String>) -> Self {
		self.kid = Some(kid.into());
		self
	}

	/// Switches the issuer to HTTPS, served via rustls with
	/// the supplied PEM material. Also flips the default
	/// issuer URL scheme from `http://...` to `https://...`.
	/// Has no effect on the bind address.
	#[cfg(feature = "tls")]
	#[must_use]
	pub fn with_tls(mut self, tls: TlsConfig) -> Self {
		self.tls = Some(tls);
		self
	}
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
	///
	/// # Panics
	///
	/// Panics if the keygen `spawn_blocking` task itself
	/// panics or is cancelled. Keypair generation never panics
	/// in practice—the only failure modes are propagated as
	/// `SignerError`—so this branch is unreachable absent a
	/// runtime bug.
	pub async fn start_with(options: StartOptions) -> Result<Self, StartError> {
		let kid = options
			.kid
			.clone()
			.unwrap_or_else(|| DEFAULT_KID.to_string());
		// `Signer::new` is synchronous and CPU-bound (RSA
		// keygen takes 50-200 ms). We offload it to the tokio
		// blocking pool so the caller's runtime stays
		// responsive during startup. Sync keygen lives in the
		// signer module so the same primitive can be called
		// from runtimes (Spin / wasm32-wasip1) that have no
		// tokio.
		let signer = Arc::new(
			tokio::task::spawn_blocking(move || Signer::new(kid))
				.await
				.expect("rsa keygen task did not panic")?,
		);

		// Bind to the requested address. `local_addr()` returns
		// the actual bound port, which we use to derive the
		// default issuer URL when the caller did not supply one.
		let listener = TcpListener::bind(options.listen).await?;
		let addr = listener.local_addr()?;

		// Default issuer URL scheme is `https` when TLS is
		// configured, `http` otherwise. Callers who supply
		// their own `issuer_url` get exactly that string,
		// scheme and all.
		#[cfg(feature = "tls")]
		let scheme = if options.tls.is_some() {
			"https"
		} else {
			"http"
		};
		#[cfg(not(feature = "tls"))]
		let scheme = "http";
		let issuer_url = options
			.issuer_url
			.clone()
			.unwrap_or_else(|| format!("{scheme}://{addr}"));

		let state = AppState {
			signer: Arc::clone(&signer),
			issuer_url: issuer_url.clone(),
			admin_secret: options.admin_secret.clone(),
		};
		let app = router(state);

		let server_task = spawn_server(listener, app, options).await?;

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

	/// Begins constructing an ID token for the given subject.
	/// See `SubjectBuilder` for the full builder surface.
	///
	/// The builder borrows the signer and issuer URL directly
	/// rather than holding a back-reference to `MockIssuer`,
	/// which keeps `subject.rs` independent of the `server`
	/// module.
	#[must_use]
	pub fn subject(&self, sub: impl Into<String>) -> SubjectBuilder<'_> {
		SubjectBuilder::new(&self.signer, &self.issuer_url, sub.into())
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

/// Spawns the HTTP (or HTTPS) server task on the supplied
/// listener. Plain-HTTP path uses `axum::serve`; HTTPS path uses
/// `axum_server::from_tcp_rustls`. Both spawn a tokio task and
/// return its `JoinHandle`, so the caller's lifecycle code is
/// the same shape regardless of which transport was selected.
///
/// In both cases we discard the serve future's `Result`: the
/// only failure surface is the listener itself, which the
/// `MockIssuer` owns and aborts via `Drop`. A test mock has no
/// operator to surface a tail error to.
// `unused_async` fires here because the non-TLS path does not
// itself `await`—the awaiting happens inside the spawned task,
// not in the body of `spawn_server`. The function stays `async`
// to keep the signature symmetric with the `tls`-feature
// variant below, which genuinely needs to `await` on
// `into_rustls`. A signature mismatch between the two would
// force the call site in `start_with` to also be cfg-branched,
// which is uglier than this targeted allow.
#[cfg(not(feature = "tls"))]
#[allow(clippy::unused_async)]
async fn spawn_server(
	listener: TcpListener,
	app: axum::Router,
	_options: StartOptions,
) -> Result<JoinHandle<()>, StartError> {
	Ok(tokio::spawn(async move {
		let _ = axum::serve(listener, app).await;
	}))
}

/// Spawns the HTTP or HTTPS server task. Branches on
/// `options.tls`: when `Some`, the rustls-backed `axum_server`
/// path takes over; when `None`, the plain `axum::serve` path
/// is used (identical to the non-`tls`-feature build).
#[cfg(feature = "tls")]
async fn spawn_server(
	listener: TcpListener,
	app: axum::Router,
	options: StartOptions,
) -> Result<JoinHandle<()>, StartError> {
	if let Some(tls) = options.tls {
		// Convert the tokio listener to a std listener; that
		// is the shape `axum_server::from_tcp_rustls` accepts,
		// and the conversion preserves the already-bound port.
		let std_listener = listener.into_std()?;
		let rustls_config = tls.into_rustls().await.map_err(StartError::Tls)?;
		Ok(tokio::spawn(async move {
			let _ = axum_server::from_tcp_rustls(std_listener, rustls_config)
				.serve(app.into_make_service())
				.await;
		}))
	} else {
		Ok(tokio::spawn(async move {
			let _ = axum::serve(listener, app).await;
		}))
	}
}
