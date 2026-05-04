//! `/userinfo` response shaping.
//!
//! Pure claim-bag transformation—no HTTP, no IO. The userinfo
//! response is the bearer's claim set with JWT-lifecycle claims
//! (`iss`, `aud`, `exp`, `iat`, `nbf`, `jti`) stripped, leaving
//! a clean attribute document. Lives in the kit (rather than
//! buried inside the axum userinfo handler) so every backend
//! produces the same response shape from the same logic.

use serde_json::Value;

/// JWT-only claim names that are stripped from the userinfo
/// response. These describe a token's lifecycle (where it came
/// from, who it's for, when it expires) rather than the
/// subject's attributes; including them in `/userinfo` would
/// muddy the response and risk leaking lifecycle metadata into
/// downstream systems that copy userinfo into headers or logs.
pub const JWT_ONLY_CLAIMS: &[&str] = &["iss", "aud", "exp", "iat", "nbf", "jti"];

/// Removes `JWT_ONLY_CLAIMS` from a JSON object in place. Does
/// nothing if the value is not an object; that case is
/// unreachable for tokens this issuer mints (RFC 7519 requires
/// JWT payloads to be objects), so silently no-op'ing is
/// preferable to panicking.
pub fn strip_jwt_only_claims(value: &mut Value) {
	if let Value::Object(object) = value {
		for claim in JWT_ONLY_CLAIMS {
			object.remove(*claim);
		}
	}
}
