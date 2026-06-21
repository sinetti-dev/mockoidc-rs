//! Test-control affordance integration tests.
//!
//! These exercise the native-only `control` surface: levers a test
//! pulls on a running `MockIssuer` to make it misbehave on purpose
//! (outage injection, discovery tampering) and a synchronisation
//! primitive (per-endpoint hit counters and a next-request await).
//! None of this is an OIDC contract change—the affordances are
//! inert until a test arms them, and they compile only under the
//! `control` feature.

#![cfg(feature = "control")]

use std::time::Duration;

use mockoidc_kit::{Endpoint, FaultResponse, MockIssuer, SigningAlgorithm};
use reqwest::StatusCode;
use serde_json::Value;

/// Arming a fault flips an endpoint to the configured status;
/// recovering restores normal service.
#[tokio::test]
async fn fault_overrides_endpoint_then_recovers() {
	let issuer = MockIssuer::start(SigningAlgorithm::Rs256)
		.await
		.expect("start issuer");
	let jwks_url = format!("{}/jwks", issuer.issuer());

	issuer.fail(Endpoint::Jwks, FaultResponse::new(503));
	let faulted = reqwest::get(&jwks_url).await.expect("fetch jwks");
	assert_eq!(faulted.status(), StatusCode::SERVICE_UNAVAILABLE);

	issuer.recover(Endpoint::Jwks);
	let recovered = reqwest::get(&jwks_url).await.expect("fetch jwks");
	assert_eq!(recovered.status(), StatusCode::OK);
}

/// A configurable fault body and status come back verbatim, so a
/// test can drive (for example) a 429 rate-limit page.
#[tokio::test]
async fn fault_serves_configured_status_and_body() {
	let issuer = MockIssuer::start(SigningAlgorithm::Rs256)
		.await
		.expect("start issuer");

	issuer.fail(
		Endpoint::Userinfo,
		FaultResponse::new(429).with_body("slow down", "text/plain"),
	);
	let response = reqwest::Client::new()
		.get(format!("{}/userinfo", issuer.issuer()))
		.bearer_auth("irrelevant")
		.send()
		.await
		.expect("fetch userinfo");

	assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
	assert_eq!(response.text().await.expect("body"), "slow down");
}

/// A scoped fault guard clears the fault when it drops, so a test
/// cannot leak a fault into the next case.
#[tokio::test]
async fn scoped_fault_clears_on_drop() {
	let issuer = MockIssuer::start(SigningAlgorithm::Rs256)
		.await
		.expect("start issuer");
	let token_url = format!("{}/token", issuer.issuer());

	{
		let _guard = issuer.fail_scoped(Endpoint::Token, FaultResponse::new(503));
		let faulted = reqwest::Client::new()
			.post(&token_url)
			.send()
			.await
			.expect("post token");
		assert_eq!(faulted.status(), StatusCode::SERVICE_UNAVAILABLE);
	}

	// Guard dropped: the endpoint serves normally again. `/token`
	// with no body is a 400 (invalid_request), not the 503 fault.
	let recovered = reqwest::Client::new()
		.post(&token_url)
		.send()
		.await
		.expect("post token");
	assert_ne!(recovered.status(), StatusCode::SERVICE_UNAVAILABLE);
}

/// Faulting the OIDC well-known path to 404 leaves the RFC 8414
/// fallback path serving normally—the exact shape of a client's
/// preference-order fallback test.
#[tokio::test]
async fn fault_on_oidc_path_leaves_rfc8414_fallback_serving() {
	let issuer = MockIssuer::start(SigningAlgorithm::Rs256)
		.await
		.expect("start issuer");

	issuer.fail(Endpoint::OidcDiscovery, FaultResponse::new(404));

	let oidc = reqwest::get(format!(
		"{}/.well-known/openid-configuration",
		issuer.issuer()
	))
	.await
	.expect("fetch oidc");
	assert_eq!(oidc.status(), StatusCode::NOT_FOUND);

	let fallback = reqwest::get(format!(
		"{}/.well-known/oauth-authorization-server",
		issuer.issuer()
	))
	.await
	.expect("fetch rfc8414");
	assert_eq!(fallback.status(), StatusCode::OK);
}

/// Tampering mutates the served discovery document (on both
/// well-known paths) so its hash no longer matches a pinned value;
/// restoring returns the canonical body.
#[tokio::test]
async fn tamper_mutates_both_discovery_paths_then_restores() {
	let issuer = MockIssuer::start(SigningAlgorithm::Rs256)
		.await
		.expect("start issuer");
	let oidc_url = format!("{}/.well-known/openid-configuration", issuer.issuer());
	let rfc_url = format!("{}/.well-known/oauth-authorization-server", issuer.issuer());

	issuer.tamper_discovery(|document| {
		document["issuer"] = Value::String("https://attacker.example".to_string());
	});

	let oidc: Value = reqwest::get(&oidc_url)
		.await
		.expect("fetch oidc")
		.json()
		.await
		.expect("json");
	let rfc: Value = reqwest::get(&rfc_url)
		.await
		.expect("fetch rfc8414")
		.json()
		.await
		.expect("json");
	assert_eq!(oidc["issuer"], "https://attacker.example");
	assert_eq!(rfc["issuer"], "https://attacker.example");

	issuer.restore_discovery();
	let restored: Value = reqwest::get(&oidc_url)
		.await
		.expect("fetch oidc")
		.json()
		.await
		.expect("json");
	assert_eq!(restored["issuer"], Value::String(issuer.issuer()));
}

/// Each request to a tracked endpoint bumps its hit counter, so a
/// cache test can assert exactly how many times a path was fetched.
#[tokio::test]
async fn request_counter_tracks_endpoint_hits() {
	let issuer = MockIssuer::start(SigningAlgorithm::Rs256)
		.await
		.expect("start issuer");
	let jwks_url = format!("{}/jwks", issuer.issuer());

	assert_eq!(issuer.request_count(Endpoint::Jwks), 0);
	reqwest::get(&jwks_url).await.expect("fetch jwks");
	reqwest::get(&jwks_url).await.expect("fetch jwks");
	assert_eq!(issuer.request_count(Endpoint::Jwks), 2);
}

/// `next_request` resolves on the next hit to the named endpoint,
/// letting a test act precisely after (say) a JWKS refetch instead
/// of sleeping.
#[tokio::test]
async fn next_request_resolves_on_the_next_hit() {
	let issuer = MockIssuer::start(SigningAlgorithm::Rs256)
		.await
		.expect("start issuer");
	let jwks_url = format!("{}/jwks", issuer.issuer());

	let waiter = issuer.next_request(Endpoint::Jwks);
	// Fire the request after we are already waiting.
	tokio::spawn(async move {
		reqwest::get(&jwks_url).await.expect("fetch jwks");
	});

	tokio::time::timeout(Duration::from_secs(5), waiter)
		.await
		.expect("next_request resolved before timeout");
}
