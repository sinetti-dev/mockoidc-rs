//! `OpenID` Connect Discovery 1.0 document builder.
//!
//! Pure JSON construction—no HTTP, no IO. Lives in the kit
//! (rather than buried inside the axum `discovery` handler) so
//! every backend (the axum HTTP layer, the `mockoidc-spin`
//! component, any future runtime) can build the same document
//! from the same logic. A regression here surfaces in every
//! consumer at once instead of drifting per-backend.
//!
//! The set of advertised endpoints and capabilities is
//! deliberately fixed: the kit's contract is exactly this
//! document, and changes to it should be a deliberate
//! coordinated update across both the function and the
//! discovery test in `kit/tests/discovery_jwks.rs`.

use serde_json::{Value, json};

/// Builds the OIDC discovery document for an issuer rooted at
/// `issuer_url`. Every URL in the returned document is absolute
/// and rooted at that base; `issuer_url` should match what the
/// running issuer actually serves under (no trailing slash,
/// scheme included).
///
/// Advertised endpoints:
///
/// - `authorization_endpoint`—OIDC Discovery 1.0 §3 REQUIRED.
///   The kit does not run authorisation flows; the URL resolves
///   to a 501 placeholder.
/// - `token_endpoint`—RFC 8693 token exchange.
/// - `jwks_uri`—the JSON Web Key Set.
/// - `userinfo_endpoint`—bearer-protected userinfo.
///
/// Advertised capabilities:
///
/// - RS256 only for `id_token_signing_alg_values_supported`.
/// - `id_token` only for `response_types_supported`.
/// - `public` only for `subject_types_supported`.
/// - `urn:ietf:params:oauth:grant-type:token-exchange` only
///   for `grant_types_supported`.
/// - `none` only for `token_endpoint_auth_methods_supported`.
#[must_use]
pub fn discovery_document(issuer_url: &str) -> Value {
	json!({
		"issuer": issuer_url,
		"authorization_endpoint": format!("{issuer_url}/authorize"),
		"token_endpoint": format!("{issuer_url}/token"),
		"jwks_uri": format!("{issuer_url}/jwks"),
		"userinfo_endpoint": format!("{issuer_url}/userinfo"),
		"id_token_signing_alg_values_supported": ["RS256"],
		"response_types_supported": ["id_token"],
		"subject_types_supported": ["public"],
		"grant_types_supported": ["urn:ietf:params:oauth:grant-type:token-exchange"],
		"token_endpoint_auth_methods_supported": ["none"],
	})
}
