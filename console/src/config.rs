//! TOML configuration types for the `mockoidc` binary.
//!
//! Loaded once at startup via `Config::from_path`. The shape
//! mirrors `mockoidc_kit::StartOptions` plus a list of subjects
//! to pre-mint tokens for, so the binary's responsibility is
//! just "translate TOML to kit calls" rather than carrying any
//! issuer-side semantics.
//!
//! Every field except `listen` is optional. The intent is that
//! a minimal config is small enough to read at a glance:
//!
//! ```toml
//! listen = "127.0.0.1:9090"
//! ```
//!
//! and adding subjects, an admin secret, or a custom issuer
//! URL is incremental rather than ceremony.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use serde::Deserialize;
use serde_json::Value;

/// Top-level config. Field order in the TOML file does not
/// matter; serde tolerates any order. Unknown top-level keys
/// produce a deserialise error so a typo in the config (e.g.
/// `admin-secret` instead of `admin_secret`) fails loudly
/// rather than being silently ignored.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Config {
	/// Address the issuer's HTTP server binds to. Required;
	/// no sensible default exists for a long-running binary
	/// (an ephemeral port would be useless because the
	/// operator could not reach it).
	pub listen: SocketAddr,

	/// JWS signing algorithm, as its canonical name (`"RS256"`
	/// or `"ES256"`). Required; there is no default signing
	/// algorithm, because it is a security-relevant choice the
	/// operator should make on purpose. Parsed and validated in
	/// `build_start_options`, which reports the valid values if
	/// the name is unrecognised.
	pub signing_algorithm: String,

	/// Externally advertised issuer URL. When omitted the
	/// kit derives one from the bind address; see
	/// `StartOptions::issuer_url`.
	#[serde(default)]
	pub issuer_url: Option<String>,

	/// Default `aud` claim for pre-minted tokens. When
	/// omitted the kit's default (`"mockoidc"`) applies.
	/// Per-subject audience override is not supported here
	/// yet; a deployment that needs different audiences per
	/// subject can mint via `/mint` instead.
	#[serde(default)]
	pub audience: Option<String>,

	/// Bearer secret guarding `POST /mint`. When omitted the
	/// `/mint` route is not registered.
	#[serde(default)]
	pub admin_secret: Option<String>,

	/// Subjects whose tokens are minted at startup and
	/// logged to stderr. An empty list (or omitted
	/// `subjects` table) is fine; the binary still serves
	/// discovery, JWKS, and—if `admin_secret` is set—`/mint`.
	#[serde(default)]
	pub subjects: Vec<SubjectConfig>,

	/// PEM-encoded TLS material for HTTPS serving. When
	/// present, the binary must be built with the `tls`
	/// feature; a TLS-configured deployment built without
	/// the feature reports a startup error rather than
	/// silently downgrading to HTTP.
	#[serde(default)]
	pub tls: Option<TlsFiles>,
}

/// File-system paths to PEM-encoded cert and key. The console
/// reads both files at startup and hands the bytes to
/// `mockoidc_kit::TlsConfig`. Paths are resolved relative to
/// the operator's working directory; sidecar deployments
/// typically use absolute paths under `/etc/mockoidc/` or a
/// secret-mount directory.
///
/// `#[allow(dead_code)]` on the fields because they are read
/// only under `cfg(feature = "tls")`. Without the feature the
/// struct still deserialises—so the binary can detect a
/// misconfigured "tls block but no feature" combination at
/// startup—but the fields themselves go unread, which would
/// otherwise trip the dead-code lint.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct TlsFiles {
	/// Path to the PEM-encoded certificate chain (leaf
	/// first).
	#[allow(dead_code)]
	pub cert_pem_file: PathBuf,
	/// Path to the PEM-encoded PKCS#8 private key matching
	/// the leaf cert.
	#[allow(dead_code)]
	pub key_pem_file: PathBuf,
}

/// A single pre-minted subject. `claims` is an arbitrary
/// table; the kit accepts whatever shape lands here without
/// further schema enforcement.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SubjectConfig {
	/// `sub` claim. Required; every minted token needs one.
	pub sub: String,

	/// Custom claims layered onto the standard JWT claim
	/// set. `BTreeMap` rather than `HashMap` so the
	/// resulting payload has stable key order.
	#[serde(default)]
	pub claims: BTreeMap<String, Value>,
}

impl Config {
	/// Reads and parses a TOML config from disk. Surfaces
	/// IO failures and TOML parse errors as
	/// `ConfigError` so the binary's `main` can format them
	/// with full context.
	pub(crate) fn from_path(path: &Path) -> Result<Self, ConfigError> {
		let contents = std::fs::read_to_string(path).map_err(|err| ConfigError::Read {
			path: path.display().to_string(),
			source: err,
		})?;
		toml::from_str(&contents).map_err(|err| ConfigError::Parse {
			path: path.display().to_string(),
			source: err,
		})
	}
}

/// Config-loading errors. Hand-rolled rather than via
/// `thiserror` to keep the binary's dependency surface
/// minimal—the binary's startup path runs once and is read by
/// operators tracing config issues, not callers chaining error
/// types.
#[derive(Debug)]
pub(crate) enum ConfigError {
	/// Reading the config file failed. Path is preserved for
	/// the error message so the operator does not need to
	/// re-check their `--config` argument.
	Read {
		path: String,
		source: std::io::Error,
	},
	/// Parsing the file as TOML failed. The wrapped
	/// `toml::de::Error` already includes line and column,
	/// so the error message points at the offending key.
	Parse {
		path: String,
		source: toml::de::Error,
	},
}

impl std::fmt::Display for ConfigError {
	fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		match self {
			Self::Read { path, source } => {
				write!(formatter, "reading config {path}: {source}")
			}
			Self::Parse { path, source } => {
				write!(formatter, "parsing config {path}: {source}")
			}
		}
	}
}

impl std::error::Error for ConfigError {
	fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
		match self {
			Self::Read { source, .. } => Some(source),
			Self::Parse { source, .. } => Some(source),
		}
	}
}
