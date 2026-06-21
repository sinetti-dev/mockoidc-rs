//! Subject builder—accumulates claims for an ID token, then signs.
//!
//! The mock's API surface for tests is the
//! `MockIssuer::subject(...)` entry point. This module hosts
//! the builder it returns. Claims are stored in a
//! `BTreeMap<String, Value>` so the resulting JWT payload has
//! stable key order—useful for snapshot tests on the consumer
//! side and for deterministic debugging when comparing payloads
//! across runs.
//!
//! "Subject" is the spelled-out JWT term for the entity a
//! token is about (RFC 7519 §4.1.2). It can refer to a person,
//! a service account, or a device; the kit is agnostic.
//!
//! Standard claims (`iss`, `sub`, `aud`, `iat`, `exp`) are
//! populated by `mint_id_token`. Custom claims set via `claim` win
//! over standards on key collision: an integration test that needs
//! to send a deliberately malformed `iss` to exercise a verifier's
//! rejection path can do so without a back-door API.
//!
//! Lifecycle knobs:
//!
//! - `.expires_in(Duration)` overrides the default one-hour
//!   lifetime, so a test can mint a deliberately short-lived
//!   token (or, combined with `.issued_at`, an already-expired
//!   one).
//! - `.issued_at(SystemTime)` overrides the `iat` claim, so a
//!   test can backdate or forward-date a token without manipulating
//!   the system clock.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::Serialize;
use serde_json::Value;

use crate::signer::Signer;

/// Default `aud` claim. Generic enough to be unsurprising in any
/// test context; tests that need a specific audience override via
/// `SubjectBuilder::audience`.
pub const DEFAULT_AUDIENCE: &str = "mockoidc";

/// Default token lifetime. One hour is a common access-token
/// default, long enough that no normal test should hit the `exp`
/// cliff during a single run. Tests can override per-call with
/// `SubjectBuilder::expires_in`.
pub const DEFAULT_LIFETIME: Duration = Duration::from_hours(1);

/// Builder for an ID token. Returned from
/// `MockIssuer::subject`. Owns a shared handle to the signing key
/// (an `Arc<Signer>`) and the issuer URL rather than the whole
/// `MockIssuer`, so the `subject` module has no dependency on the
/// `server` module. This breaks what would otherwise be a
/// circular import (the `server` module's `/mint` handler also
/// needs the `mint_id_token` free function from this module).
///
/// The `Arc<Signer>` is a snapshot of whichever key was current
/// when `MockIssuer::subject` was called. That matters once key
/// rotation exists: a builder minted after a `rotate()` uses the
/// new key, because `subject()` re-reads the current key each
/// time it is called.
pub struct SubjectBuilder {
	signer: Arc<Signer>,
	issuer_url: String,
	sub: String,
	audience: String,
	issued_at: Option<SystemTime>,
	lifetime: Duration,
	claims: BTreeMap<String, Value>,
}

impl SubjectBuilder {
	/// Constructs a builder bound to the given signer and
	/// issuer URL. Native callers usually go through
	/// `MockIssuer::subject`, which snapshots the current key.
	#[must_use]
	pub fn new(signer: Arc<Signer>, issuer_url: impl Into<String>, sub: String) -> Self {
		Self {
			signer,
			issuer_url: issuer_url.into(),
			sub,
			audience: DEFAULT_AUDIENCE.to_string(),
			issued_at: None,
			lifetime: DEFAULT_LIFETIME,
			claims: BTreeMap::new(),
		}
	}

	/// Sets the `aud` claim. Defaults to `"mockoidc"`.
	#[must_use]
	pub fn audience(mut self, audience: impl Into<String>) -> Self {
		self.audience = audience.into();
		self
	}

	/// Sets the token's lifetime—the duration between `iat`
	/// and `exp`. Defaults to one hour.
	///
	/// A duration of zero is allowed and produces a token whose
	/// `exp` equals `iat`, which jsonwebtoken's default
	/// `Validation` treats as expired (the boundary is
	/// inclusive). Combined with a backdated
	/// `.issued_at`, this is the natural way to exercise a
	/// verifier's expiry-rejection path.
	#[must_use]
	pub fn expires_in(mut self, lifetime: Duration) -> Self {
		self.lifetime = lifetime;
		self
	}

	/// Sets the `iat` claim explicitly. Defaults to
	/// `SystemTime::now()` evaluated at mint time, not at
	/// builder construction time, so a test that builds a
	/// `SubjectBuilder` and waits before minting still gets a
	/// fresh `iat` unless this knob is used.
	#[must_use]
	pub fn issued_at(mut self, issued_at: SystemTime) -> Self {
		self.issued_at = Some(issued_at);
		self
	}

	/// Adds a custom claim. Values are serialised through
	/// `serde_json` so any `Serialize` type works: strings,
	/// numbers, booleans, arrays, nested objects.
	///
	/// # Panics
	///
	/// Panics if the value cannot be converted to a
	/// `serde_json::Value`. In practice this only fires for
	/// types whose `Serialize` impl actively returns an error
	/// (e.g. a map keyed by a non-string), which is a
	/// programmer error, not a runtime condition tests should
	/// recover from.
	#[must_use]
	pub fn claim<V: Serialize>(mut self, key: impl Into<String>, value: V) -> Self {
		let value = serde_json::to_value(value).expect("claim value serialises to JSON");
		self.claims.insert(key.into(), value);
		self
	}

	/// Builds the claim payload and signs it as an RS256 JWT.
	///
	/// Standard claims (`iss`, `sub`, `aud`, `iat`, `exp`) are
	/// populated here; `iss` from the issuer URL, `iat` from
	/// `.issued_at` (or the system clock if unset), `exp` from
	/// `iat + lifetime`. Custom claims set via `claim` win over
	/// standards on key collision (see module docstring).
	///
	/// # Panics
	///
	/// Panics if `issued_at` is set to a `SystemTime` before
	/// the UNIX epoch, or if signing fails. Both are conditions
	/// a test environment should never hit; recovering would
	/// only obscure the underlying problem.
	#[must_use]
	pub fn mint_id_token(self) -> String {
		let spec = TokenSpec {
			sub: self.sub,
			audience: self.audience,
			issued_at: self.issued_at.unwrap_or_else(SystemTime::now),
			lifetime: self.lifetime,
			claims: self.claims,
		};
		mint_id_token(&self.signer, &self.issuer_url, spec)
	}
}

/// Everything the token-builder needs to know about the subject.
/// Bundles the per-token state so `mint_id_token` stays at three
/// arguments (signer, issuer URL, spec) and the
/// caller-controlled fields all sit in one place. The fields
/// match the `SubjectBuilder` knobs one-for-one so a future
/// `/mint` request body can be built from a `TokenSpec` without
/// translation work.
pub struct TokenSpec {
	pub sub: String,
	pub audience: String,
	pub issued_at: SystemTime,
	pub lifetime: Duration,
	pub claims: BTreeMap<String, Value>,
}

/// Builds and signs an ID token. Shared by `SubjectBuilder::mint_id_token`
/// (the embedded test entry point) and the server's `/mint` handler
/// (the over-the-wire admin entry point used by non-Rust test
/// clients), so the two paths can never diverge on which standard
/// claims are emitted or how custom claims are layered.
///
/// # Panics
///
/// Panics if `spec.issued_at` precedes the UNIX epoch, or if
/// the signer rejects the payload. Both indicate a programmer
/// error rather than a runtime condition tests should recover
/// from; a `Result` return would only push that judgement onto
/// every caller.
#[must_use]
pub fn mint_id_token(signer: &Signer, issuer_url: &str, spec: TokenSpec) -> String {
	let issued_at_secs = spec
		.issued_at
		.duration_since(UNIX_EPOCH)
		.expect("issued_at is post-epoch")
		.as_secs();
	// `saturating_add` clamps at `u64::MAX` rather than wrapping
	// if a caller passes a pathologically large `lifetime`. Sane
	// durations never see this branch; it just keeps the math
	// defined.
	let expires_at_secs = issued_at_secs.saturating_add(spec.lifetime.as_secs());

	// Layer the payload: standards first, then custom claims.
	// `BTreeMap::insert` returns the previous value (which we
	// ignore), so subsequent inserts of the same key overwrite.
	// That is the "custom claims win" semantics promised in the
	// `SubjectBuilder` module docstring and mirrored on the
	// `/mint` endpoint.
	let mut payload: BTreeMap<String, Value> = BTreeMap::new();
	payload.insert("iss".to_string(), Value::String(issuer_url.to_string()));
	payload.insert("sub".to_string(), Value::String(spec.sub));
	payload.insert("aud".to_string(), Value::String(spec.audience));
	payload.insert("iat".to_string(), Value::Number(issued_at_secs.into()));
	payload.insert("exp".to_string(), Value::Number(expires_at_secs.into()));
	for (key, value) in spec.claims {
		payload.insert(key, value);
	}

	// `serde_json::Map` and `BTreeMap` differ in their internal
	// representation; we collect into the JSON object form here
	// so `Signer::sign` receives a `Value::Object` and not a
	// generic map type that would round-trip through `to_value`.
	let claims = Value::Object(payload.into_iter().collect());
	signer.sign(&claims).expect("signing the id token succeeds")
}
