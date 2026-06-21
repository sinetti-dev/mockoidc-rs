//! Worked end-to-end example for the embedded use case.
//!
//! Boots a `MockIssuer`, mints an ID token for a synthetic
//! subject, fetches the issuer's JWKS, and verifies the token
//! against it. Run with:
//!
//! ```sh
//! cargo run -p mockoidc-kit --example embedded
//! ```
//!
//! The example exists alongside the integration tests as a
//! single-file walkthrough: a developer landing on the repo
//! cold can read this in one pass to understand what the kit
//! is for and how it is meant to be used in their own
//! integration tests.

use std::error::Error;

use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode};
use mockoidc_kit::{MockIssuer, SigningAlgorithm};
use serde_json::{Value, json};

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
	// 1. Boot the issuer. By default it binds to a loopback
	// ephemeral port; `issuer.issuer()` is the URL clients
	// should treat as the OIDC issuer base.
	let issuer = MockIssuer::start(SigningAlgorithm::Rs256).await?;
	println!("issuer is up at {}", issuer.issuer());

	// 2. Mint a token for a synthetic subject. Claims are an
	// arbitrary JSON bag; structure them however your
	// service-under-test expects them.
	let token = issuer
		.subject("alice")
		.claim("email", "alice@example.com")
		.claim("groups", json!(["admins", "engineers"]))
		.mint_id_token();
	println!("minted token (first 32 chars): {}…", &token[..32]);

	// 3. Fetch the JWKS the same way a real verifier would.
	// The discovery document advertises the `jwks_uri`; we
	// hard-code the path here for brevity.
	let jwks: Value = reqwest::get(format!("{}/jwks", issuer.issuer()))
		.await?
		.json()
		.await?;
	let key = &jwks["keys"][0];
	let modulus = key["n"].as_str().expect("modulus");
	let exponent = key["e"].as_str().expect("exponent");

	// 4. Verify the token against the JWKS. This is the
	// happy-path canary: if signing, JWK publication, and
	// verification all agree, your service-under-test will
	// accept tokens from this mock.
	let decoding = DecodingKey::from_rsa_components(modulus, exponent)?;
	let mut validation = Validation::new(Algorithm::RS256);
	validation.set_issuer(&[issuer.issuer()]);
	validation.set_audience(&["mockoidc"]);
	let decoded = decode::<Value>(&token, &decoding, &validation)?;

	println!(
		"verified: sub={}, aud={}",
		decoded.claims["sub"], decoded.claims["aud"]
	);
	println!("custom claim email={}", decoded.claims["email"]);
	println!("custom claim groups={}", decoded.claims["groups"]);

	Ok(())
}
