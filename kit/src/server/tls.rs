//! TLS configuration for HTTPS-serving issuers.
//!
//! Compiled only when the `tls` feature is enabled. Holds the
//! `TlsConfig` struct callers populate to switch the issuer
//! from plain HTTP to HTTPS, plus the conversion to the
//! `RustlsConfig` shape that `axum-server` wants.
//!
//! Both PEM byte vectors are `Vec<u8>` rather than borrowed
//! slices because `RustlsConfig::from_pem` consumes them and
//! the construction call is one-shot.

use axum_server::tls_rustls::RustlsConfig;

/// PEM-encoded TLS material for the issuer.
///
/// Both fields are owned byte vectors so callers can supply the
/// cert and key from any source: a file they read into memory,
/// an in-memory generation step (e.g.
/// `rcgen::generate_simple_self_signed`), or a secret store.
/// The kit performs no caching or reloading; the cert is read
/// once at `start_with` time and lives for the issuer's
/// lifetime.
#[derive(Debug, Clone)]
pub struct TlsConfig {
	/// PEM-encoded certificate chain (leaf first).
	pub cert_pem: Vec<u8>,
	/// PEM-encoded PKCS#8 private key matching the leaf cert.
	pub key_pem: Vec<u8>,
}

impl TlsConfig {
	/// Builds the rustls-backed config the server module hands
	/// to `axum_server::from_tcp_rustls`. Async because
	/// `RustlsConfig::from_pem` reads and parses the PEM in a
	/// blocking-friendly way internally.
	///
	/// # Errors
	///
	/// Returns the underlying IO error from `RustlsConfig::from_pem`
	/// if the PEM bytes do not parse as a cert + key, or if the
	/// key does not match the cert.
	pub(crate) async fn into_rustls(self) -> Result<RustlsConfig, std::io::Error> {
		// rustls 0.23 ships without a default `CryptoProvider`
		// and panics at handshake time if none is installed.
		// The kit pins ring here so callers do not need to
		// remember this incantation. `install_default` returns
		// `Err` if a provider is already installed, which is
		// fine: subsequent calls in the same process are
		// no-ops, and we deliberately ignore the result.
		let _ = rustls::crypto::ring::default_provider().install_default();

		RustlsConfig::from_pem(self.cert_pem, self.key_pem).await
	}
}
