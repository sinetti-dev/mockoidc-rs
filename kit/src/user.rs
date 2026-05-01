//! User builder—accumulates claims for an ID token, then signs.
//!
//! The mock's API surface for tests is the `MockIssuer::user(...)`
//! entry point. This module hosts the builder it returns. Claims
//! are stored in a `BTreeMap<String, Value>` so the resulting JWT
//! payload has stable key order—useful for snapshot tests on the
//! consumer side and for deterministic debugging when comparing
//! payloads across runs.
//!
//! Standard claims (`iss`, `sub`, `aud`, `iat`, `exp`) are
//! populated by `mint_id_token`. Custom claims set via `claim` win
//! over standards on key collision: an integration test that needs
//! to send a deliberately malformed `iss` to exercise a verifier's
//! rejection path can do so without a back-door API.

use std::collections::BTreeMap;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::Serialize;
use serde_json::Value;

use crate::server::MockIssuer;

/// Default `aud` claim. Generic enough to be unsurprising in any
/// test context; tests that need a specific audience override via
/// `UserBuilder::audience`.
const DEFAULT_AUDIENCE: &str = "mockoidc";

/// Default token lifetime in seconds. One hour is a common
/// access-token default, long enough that no normal test should
/// hit the `exp` cliff during a single run.
const DEFAULT_LIFETIME_SECS: u64 = 3600;

/// Builder for an ID token. Returned from `MockIssuer::user`.
/// Borrows the issuer for the duration of the builder so the
/// signing key is guaranteed to outlive the `mint_id_token`
/// call—no risk of using a signer after the issuer's been
/// dropped.
pub struct UserBuilder<'issuer> {
	issuer: &'issuer MockIssuer,
	sub: String,
	audience: String,
	claims: BTreeMap<String, Value>,
}

impl<'issuer> UserBuilder<'issuer> {
	/// Crate-internal constructor used by `MockIssuer::user`.
	/// Public callers go through that entry point.
	pub(crate) fn new(issuer: &'issuer MockIssuer, sub: String) -> Self {
		Self {
			issuer,
			sub,
			audience: DEFAULT_AUDIENCE.to_string(),
			claims: BTreeMap::new(),
		}
	}

	/// Sets the `aud` claim. Defaults to `"mockoidc"`.
	#[must_use]
	pub fn audience(mut self, audience: impl Into<String>) -> Self {
		self.audience = audience.into();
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
	/// the system clock. Custom claims set via `claim` win over
	/// standards on key collision (see module docstring).
	///
	/// # Panics
	///
	/// Panics if the system clock is set before the UNIX
	/// epoch, or if signing fails. Both are conditions a test
	/// environment should never hit; recovering would only
	/// obscure the underlying problem.
	#[must_use]
	pub fn mint_id_token(self) -> String {
		let now = SystemTime::now()
			.duration_since(UNIX_EPOCH)
			.expect("system clock is post-epoch")
			.as_secs();

		// Layer the payload: standards first, then custom
		// claims. `BTreeMap::insert` returns the previous
		// value (which we ignore), so subsequent inserts of
		// the same key overwrite. That is exactly the "custom
		// claims win" semantics promised in the docstring.
		let mut payload: BTreeMap<String, Value> = BTreeMap::new();
		payload.insert("iss".to_string(), Value::String(self.issuer.issuer()));
		payload.insert("sub".to_string(), Value::String(self.sub));
		payload.insert("aud".to_string(), Value::String(self.audience));
		payload.insert("iat".to_string(), Value::Number(now.into()));
		payload.insert(
			"exp".to_string(),
			Value::Number((now + DEFAULT_LIFETIME_SECS).into()),
		);
		for (key, value) in self.claims {
			payload.insert(key, value);
		}

		// `serde_json::Map` and `BTreeMap` differ in their
		// internal representation; we collect into the JSON
		// object form here so `Signer::sign` receives a
		// `Value::Object` and not a generic map type that
		// would round-trip through `to_value`.
		let claims = Value::Object(payload.into_iter().collect());
		self.issuer
			.signer()
			.sign(&claims)
			.expect("signing the id token succeeds")
	}
}
