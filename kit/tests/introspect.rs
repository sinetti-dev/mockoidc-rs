//! Token introspection (RFC 7662) integration tests.
//!
//! `POST /introspect` answers whether a presented token is active
//! and, if so, echoes its claims. Its honest default verifies the
//! token against the issuer's own key ring—useful with no test
//! wiring. The `control`-gated overrides let a test pin an exact
//! answer (force inactive, return a custom claim set) or, via the
//! v0.0.4 fault lever, make the endpoint fail closed.

#![cfg(feature = "native")]

use std::time::{Duration, SystemTime};

use mockoidc_kit::{MockIssuer, SigningAlgorithm};
use serde_json::Value;

/// Introspects a token against an issuer, returning the parsed
/// RFC 7662 response body.
async fn introspect(issuer: &MockIssuer, token: &str) -> Value {
	reqwest::Client::new()
		.post(format!("{}/introspect", issuer.issuer()))
		.form(&[("token", token)])
		.send()
		.await
		.expect("post introspect")
		.json()
		.await
		.expect("parse introspection json")
}

/// A valid, unexpired token this issuer minted introspects as
/// active, with its claims echoed in the response.
#[tokio::test]
async fn active_for_valid_minted_token() {
	let issuer = MockIssuer::start(SigningAlgorithm::Rs256)
		.await
		.expect("start issuer");

	let token = issuer
		.subject("alice")
		.claim("groups", serde_json::json!(["engineering"]))
		.mint_id_token();

	let body = introspect(&issuer, &token).await;
	assert_eq!(body["active"], Value::Bool(true));
	assert_eq!(body["sub"], "alice");
	assert_eq!(body["groups"], serde_json::json!(["engineering"]));
}

/// An expired token introspects as inactive.
#[tokio::test]
async fn inactive_for_expired_token() {
	let issuer = MockIssuer::start(SigningAlgorithm::Rs256)
		.await
		.expect("start issuer");

	let expired = issuer
		.subject("alice")
		.issued_at(SystemTime::now() - Duration::from_hours(2))
		.expires_in(Duration::from_hours(1))
		.mint_id_token();

	let body = introspect(&issuer, &expired).await;
	assert_eq!(body["active"], Value::Bool(false));
}

/// A token signed by a different issuer introspects as inactive
/// (its signature does not verify against this issuer's keys).
#[tokio::test]
async fn inactive_for_foreign_token() {
	let issuer = MockIssuer::start(SigningAlgorithm::Rs256)
		.await
		.expect("start issuer");
	let other = MockIssuer::start(SigningAlgorithm::Rs256)
		.await
		.expect("start other issuer");

	let foreign = other.subject("alice").mint_id_token();

	let body = introspect(&issuer, &foreign).await;
	assert_eq!(body["active"], Value::Bool(false));
}

/// Discovery advertises the introspection endpoint on both
/// well-known paths so a consumer can discover it.
#[tokio::test]
async fn discovery_advertises_introspection_endpoint() {
	let issuer = MockIssuer::start(SigningAlgorithm::Rs256)
		.await
		.expect("start issuer");

	for path in [
		"/.well-known/openid-configuration",
		"/.well-known/oauth-authorization-server",
	] {
		let document: Value = reqwest::get(format!("{}{path}", issuer.issuer()))
			.await
			.expect("fetch discovery")
			.json()
			.await
			.expect("parse discovery json");
		assert_eq!(
			document["introspection_endpoint"],
			Value::String(format!("{}/introspect", issuer.issuer())),
			"introspection_endpoint on {path}",
		);
	}
}

/// A per-token override wins over the honest verdict: a valid
/// token pinned inactive introspects as inactive.
#[cfg(feature = "control")]
#[tokio::test]
async fn override_forces_inactive() {
	let issuer = MockIssuer::start(SigningAlgorithm::Rs256)
		.await
		.expect("start issuer");
	let token = issuer.subject("alice").mint_id_token();

	issuer.set_introspection(&token, serde_json::json!({ "active": false }));

	let body = introspect(&issuer, &token).await;
	assert_eq!(body["active"], Value::Bool(false));
}

/// A default override returns a custom claim set verbatim for any
/// token without a specific override.
#[cfg(feature = "control")]
#[tokio::test]
async fn override_custom_claims() {
	let issuer = MockIssuer::start(SigningAlgorithm::Rs256)
		.await
		.expect("start issuer");

	issuer.set_introspection_default(serde_json::json!({
		"active": true,
		"sub": "custom-subject",
		"scope": "read write",
	}));

	let body = introspect(&issuer, "any-token-at-all").await;
	assert_eq!(body["active"], Value::Bool(true));
	assert_eq!(body["sub"], "custom-subject");
	assert_eq!(body["scope"], "read write");
}

/// Clearing the overrides returns the endpoint to its honest
/// default.
#[cfg(feature = "control")]
#[tokio::test]
async fn clear_introspection_restores_honest_default() {
	let issuer = MockIssuer::start(SigningAlgorithm::Rs256)
		.await
		.expect("start issuer");
	let token = issuer.subject("alice").mint_id_token();

	issuer.set_introspection(&token, serde_json::json!({ "active": false }));
	assert_eq!(
		introspect(&issuer, &token).await["active"],
		Value::Bool(false)
	);

	issuer.clear_introspection();
	assert_eq!(
		introspect(&issuer, &token).await["active"],
		Value::Bool(true)
	);
}

/// The outage lever makes `/introspect` fail closed: a consumer
/// that must deny on an unreachable introspection endpoint can be
/// driven through that path.
#[cfg(feature = "control")]
#[tokio::test]
async fn outage_makes_introspect_fail_closed() {
	use mockoidc_kit::{Endpoint, FaultResponse};
	use reqwest::StatusCode;

	let issuer = MockIssuer::start(SigningAlgorithm::Rs256)
		.await
		.expect("start issuer");
	let token = issuer.subject("alice").mint_id_token();

	issuer.fail(Endpoint::Introspect, FaultResponse::new(503));

	let status = reqwest::Client::new()
		.post(format!("{}/introspect", issuer.issuer()))
		.form(&[("token", token.as_str())])
		.send()
		.await
		.expect("post introspect")
		.status();
	assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
}
