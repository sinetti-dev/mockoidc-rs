//! `POST /introspect` — RFC 7662 token introspection.
//!
//! Reports whether a presented token is active and, when it is,
//! echoes its claims. The honest default verifies the token
//! against the issuer's key ring; under the `control` feature a
//! test may arm an override (per-token, then a catch-all default)
//! that replaces that verdict.
//!
//! Deliberately unauthenticated, matching how a resource server
//! calls a real authorisation server's introspection endpoint in
//! the gateway's flow. RFC 7662 §2.1 permits requiring client
//! authentication here; modelling client credentials is out of
//! scope for the mock, and the admin-gated surface stays limited
//! to `/mint`.

use axum::extract::{Form, State};
use axum::response::Json;
use serde::Deserialize;
use serde_json::{Value, json};

use super::AppState;

/// Form body for `POST /introspect` (RFC 7662 §2.1). Only `token`
/// is required; `token_type_hint` and any other RFC 7662 fields
/// are accepted and ignored (serde drops unknown form fields), as
/// the mock only deals in JWTs.
#[derive(Debug, Deserialize)]
pub(super) struct IntrospectRequest {
	token: String,
}

/// Answers an introspection request. A `control`-armed override
/// (per-token, then default) wins when present; otherwise the
/// token is verified against the issuer's active keys and answered
/// honestly. An outage armed on `Endpoint::Introspect` is handled
/// earlier by the control middleware and never reaches here.
pub(super) async fn introspect(
	State(state): State<AppState>,
	Form(request): Form<IntrospectRequest>,
) -> Json<Value> {
	#[cfg(feature = "control")]
	if let Some(response) = state.control.introspection_override(&request.token) {
		return Json(response);
	}

	let verdict = state
		.keys
		.read()
		.expect("key ring lock is not poisoned")
		.verify(&request.token, &state.issuer_url);

	match verdict {
		Ok(claims) => Json(active_response(claims)),
		Err(_) => Json(json!({ "active": false })),
	}
}

/// Builds an active RFC 7662 response: the verified token's claims
/// with `active: true` set. `Signer::verify` always returns a JSON
/// object, so the insert is well-defined.
fn active_response(mut claims: Value) -> Value {
	if let Value::Object(map) = &mut claims {
		map.insert("active".to_string(), Value::Bool(true));
	}
	claims
}
