//! `mockoidc` binary entry point. Standalone OIDC issuer for
//! sidecar / container test deployments.
//!
//! Loads a TOML config, brings up a `MockIssuer` from
//! `mockoidc_kit` against the requested bind address and issuer
//! URL, pre-mints a JWT for each configured subject (so non-Rust
//! test clients can grab tokens from the startup log), and then
//! waits for SIGINT before returning. Everything operational
//! happens before `Ctrl+C`; the wait at the end exists only so
//! the kit's background server task keeps running until the
//! operator stops it.
//!
//! See `config.rs` for the TOML shape.

#![forbid(unsafe_code)]
// Pedantic complains that `Config` (`config::Config`) repeats
// the module name. The type is `pub(crate)` and never appears
// in a public path, so the repetition is invisible to anyone
// outside this crate.
#![allow(clippy::module_name_repetitions)]

mod config;

use std::path::PathBuf;
use std::process::ExitCode;

use clap::Parser;
use mockoidc_kit::{MockIssuer, SigningAlgorithm, StartOptions, SubjectBuilder};

use crate::config::{Config, ConfigError, SubjectConfig};

/// Console arguments. Single mandatory `--config` argument so
/// the operator must always be explicit about which config file
/// is in play—no implicit search for `mockoidc.toml` in CWD or
/// `$HOME` to silently bind a stale config.
#[derive(Debug, Parser)]
#[command(name = "mockoidc", version, about = "Standalone OIDC test issuer")]
struct Console {
	/// Path to the TOML config file describing the issuer.
	#[arg(short, long)]
	config: PathBuf,
}

#[tokio::main]
async fn main() -> ExitCode {
	let console = Console::parse();
	match run(console).await {
		Ok(()) => ExitCode::SUCCESS,
		Err(err) => {
			eprintln!("mockoidc: {err}");
			ExitCode::FAILURE
		}
	}
}

/// Real entry point. Returning `Result` from a nested function
/// (rather than from `main` directly) lets us surface a single
/// formatted error line via `eprintln!` while still using `?`
/// freely for propagation.
async fn run(console: Console) -> Result<(), RunError> {
	let config = Config::from_path(&console.config)?;

	// Refuse to start if the config requests TLS but the
	// binary was built without the feature. Silently
	// downgrading to HTTP would be a security surprise—an
	// operator who set `tls = { ... }` deserves a clear
	// "rebuild with --features tls" error, not a working
	// HTTP listener.
	#[cfg(not(feature = "tls"))]
	if config.tls.is_some() {
		return Err(RunError::TlsFeatureDisabled);
	}

	let options = build_start_options(&config)?;
	let issuer = MockIssuer::start_with(options)
		.await
		.map_err(RunError::Start)?;

	announce(&issuer, &config);
	mint_subjects(&issuer, &config);

	eprintln!("mockoidc: ready; press Ctrl+C to stop");
	tokio::signal::ctrl_c().await.map_err(RunError::Signal)?;
	eprintln!("mockoidc: shutting down");
	Ok(())
}

/// Translates `Config` into a `StartOptions`. Returns an error
/// when the signing algorithm name is unrecognised, and—on the
/// TLS path—when reading PEM files from disk fails before
/// constructing the kit's `TlsConfig`.
fn build_start_options(config: &Config) -> Result<StartOptions, RunError> {
	let algorithm = SigningAlgorithm::from_jws_name(&config.signing_algorithm)
		.ok_or_else(|| RunError::SigningAlgorithm(config.signing_algorithm.clone()))?;
	let mut options = StartOptions::new(algorithm).with_listen(config.listen);
	if let Some(issuer_url) = &config.issuer_url {
		options = options.with_issuer_url(issuer_url);
	}
	if let Some(admin_secret) = &config.admin_secret {
		options = options.with_admin_secret(admin_secret);
	}
	#[cfg(feature = "tls")]
	if let Some(tls) = &config.tls {
		let cert_pem = std::fs::read(&tls.cert_pem_file).map_err(|err| RunError::TlsRead {
			path: tls.cert_pem_file.display().to_string(),
			source: err,
		})?;
		let key_pem = std::fs::read(&tls.key_pem_file).map_err(|err| RunError::TlsRead {
			path: tls.key_pem_file.display().to_string(),
			source: err,
		})?;
		options = options.with_tls(mockoidc_kit::TlsConfig { cert_pem, key_pem });
	}
	Ok(options)
}

/// Logs the operator-facing startup banner: bind address,
/// advertised issuer URL, and whether `/mint` is enabled.
/// Always to stderr because the binary may later grow a
/// machine-readable stdout mode for things like a JSON token
/// dump.
fn announce(issuer: &MockIssuer, config: &Config) {
	eprintln!("mockoidc: listening on {}", issuer.addr());
	eprintln!("mockoidc: issuer URL {}", issuer.issuer());
	if config.admin_secret.is_some() {
		eprintln!("mockoidc: /mint endpoint enabled (bearer-protected)");
	}
}

/// Pre-mints one ID token per `[[subjects]]` entry in the
/// config and writes each token to stderr. The format is one
/// line per subject, prefixed with the `sub` so callers can
/// grep:
///
/// ```text
/// mockoidc: token sub=alice eyJhbGciOi...
/// ```
fn mint_subjects(issuer: &MockIssuer, config: &Config) {
	for subject in &config.subjects {
		let token = mint_subject(issuer, config, subject);
		eprintln!("mockoidc: token sub={} {token}", subject.sub);
	}
}

/// Builds a `SubjectBuilder` from a single `SubjectConfig` plus
/// the config-wide audience override and mints the token.
/// Lifted out of the iteration so the layering of audience and
/// claims reads top-to-bottom rather than nested inside a
/// `for` loop.
fn mint_subject(issuer: &MockIssuer, config: &Config, subject: &SubjectConfig) -> String {
	let mut builder: SubjectBuilder = issuer.subject(&subject.sub);
	if let Some(audience) = &config.audience {
		builder = builder.audience(audience);
	}
	for (key, value) in &subject.claims {
		builder = builder.claim(key.clone(), value.clone());
	}
	builder.mint_id_token()
}

/// Errors that can short-circuit `run`. Hand-rolled to keep
/// the binary out of `thiserror`/`anyhow` and to surface each
/// failure mode with an operator-friendly message.
#[derive(Debug)]
enum RunError {
	Config(ConfigError),
	Start(mockoidc_kit::StartError),
	Signal(std::io::Error),
	/// The `signing_algorithm` config value is not a recognised
	/// JWS name. The wrapped string is the offending value, so
	/// the operator sees what they typed alongside the valid
	/// options.
	SigningAlgorithm(String),
	/// Reading a PEM file specified under `[tls]` failed.
	/// Path is preserved in the message so the operator
	/// does not need to re-check their config to find the
	/// offending entry.
	#[cfg(feature = "tls")]
	TlsRead {
		path: String,
		source: std::io::Error,
	},
	/// Config requests TLS but the binary was built without
	/// the `tls` feature. Surfaces as a startup error so a
	/// misconfigured deployment does not silently downgrade
	/// to HTTP.
	#[cfg(not(feature = "tls"))]
	TlsFeatureDisabled,
}

impl From<ConfigError> for RunError {
	fn from(err: ConfigError) -> Self {
		Self::Config(err)
	}
}

impl std::fmt::Display for RunError {
	fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		match self {
			Self::Config(err) => write!(formatter, "{err}"),
			Self::Start(err) => write!(formatter, "starting issuer: {err}"),
			Self::Signal(err) => write!(formatter, "waiting for signal: {err}"),
			Self::SigningAlgorithm(value) => write!(
				formatter,
				"unrecognised signing_algorithm `{value}`; valid values are RS256 and ES256",
			),
			#[cfg(feature = "tls")]
			Self::TlsRead { path, source } => {
				write!(formatter, "reading TLS file {path}: {source}")
			}
			#[cfg(not(feature = "tls"))]
			Self::TlsFeatureDisabled => write!(
				formatter,
				"config requests TLS but binary was built without the `tls` feature; rebuild with `--features tls`",
			),
		}
	}
}

impl std::error::Error for RunError {
	fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
		match self {
			Self::Config(err) => Some(err),
			Self::Start(err) => Some(err),
			Self::Signal(err) => Some(err),
			Self::SigningAlgorithm(_) => None,
			#[cfg(feature = "tls")]
			Self::TlsRead { source, .. } => Some(source),
			#[cfg(not(feature = "tls"))]
			Self::TlsFeatureDisabled => None,
		}
	}
}
