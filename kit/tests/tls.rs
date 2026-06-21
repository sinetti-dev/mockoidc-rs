//! TLS-serving issuer integration tests.
//!
//! Compiled only when the `tls` feature is enabled. A single
//! happy-path test that proves the rustls-backed serving path
//! actually exercises real TLS: generate a self-signed cert,
//! start the issuer with that material, fetch discovery over
//! HTTPS, and assert the discovery doc advertises an
//! `https://` issuer.
//!
//! Cert verification is disabled on the client because rcgen
//! produces a self-signed cert with no chain to a root. The
//! test is about whether TLS terminates at all, not about
//! trust-store integration—that would belong in a deployment
//! integration test, not a kit unit test.

#![cfg(feature = "tls")]

use mockoidc_kit::{MockIssuer, SigningAlgorithm, StartOptions, TlsConfig};
use rcgen::generate_simple_self_signed;
use serde_json::Value;

#[tokio::test]
async fn issuer_serves_https_with_self_signed_cert() {
	// `rcgen::generate_simple_self_signed` produces a cert
	// with the supplied subject alternative names and a
	// matching ECDSA key. We add `127.0.0.1` because the
	// loopback bind defaults to that address; without it,
	// strict hostname verification would reject the
	// connection even with `danger_accept_invalid_certs`
	// (some reqwest builds split cert validation from
	// hostname validation).
	let cert = generate_simple_self_signed(vec!["localhost".to_string(), "127.0.0.1".to_string()])
		.expect("generate self-signed cert");
	let cert_pem = cert.cert.pem().into_bytes();
	let key_pem = cert.key_pair.serialize_pem().into_bytes();

	let issuer = MockIssuer::start_with(
		StartOptions::new(SigningAlgorithm::Rs256).with_tls(TlsConfig { cert_pem, key_pem }),
	)
	.await
	.expect("start tls issuer");

	// Default issuer URL when TLS is configured switches to
	// `https://`. This is the load-bearing assertion: a
	// regression that left the URL on `http://` would mean
	// discovery consumers compute the wrong `iss` and reject
	// every token.
	assert!(
		issuer.issuer().starts_with("https://"),
		"issuer URL is https: {}",
		issuer.issuer(),
	);

	// Connect with cert verification disabled. The cert is
	// self-signed and has no path to a real root, so a
	// production-style verifier would (correctly) reject it.
	// We turn the check off because this test is about TLS
	// termination and discovery shape, not trust validation.
	let client = reqwest::Client::builder()
		.danger_accept_invalid_certs(true)
		.build()
		.expect("build https client");

	let url = format!("{}/.well-known/openid-configuration", issuer.issuer());
	let document: Value = client
		.get(&url)
		.send()
		.await
		.expect("fetch discovery over https")
		.json()
		.await
		.expect("parse discovery json");

	let advertised_issuer = document["issuer"].as_str().expect("issuer field");
	assert!(
		advertised_issuer.starts_with("https://"),
		"discovery advertises https issuer: {advertised_issuer}",
	);
	assert_eq!(advertised_issuer, issuer.issuer());
}
