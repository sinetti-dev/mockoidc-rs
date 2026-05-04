//! RSA keypair, JWT signing, JWK publication.
//!
//! The signer owns the issuer's signing key for the lifetime of a
//! single `MockIssuer`. We generate a fresh 2048-bit RSA key on
//! every `start()` so two issuers running in the same test process
//! never share keys—any cross-contamination would be a test bug
//! worth catching.
//!
//! The module's public surface is intentionally small: `new`,
//! `sign`, `verify`, `jwks`. The signer holds both an
//! `EncodingKey` (for issuance) and a `DecodingKey` (for
//! verification) derived from the same RSA keypair, so the
//! `/userinfo` handler can validate inbound bearers without
//! re-fetching its own JWKS.

use base64ct::{Base64UrlUnpadded, Encoding};
use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Header, Validation, decode, encode};
use rsa::pkcs1::EncodeRsaPrivateKey;
use rsa::traits::PublicKeyParts;
use rsa::{RsaPrivateKey, RsaPublicKey};
use serde_json::{Value, json};

/// RSA modulus size in bits. 2048 is the OIDC-recommended minimum
/// and the common production setting; smaller drops below the
/// recommendation, larger only slows tests down (a 4096-bit keygen
/// on a laptop is a multi-second cost we'd pay on every
/// `MockIssuer::start`).
const KEY_BITS: usize = 2048;

/// Default key identifier when the caller has not supplied
/// one via `StartOptions::with_kid`. The mock does not rotate
/// keys, so a fixed default is fine—and tests that need a
/// specific kid (to assert that a verifier honours the JWT
/// header's `kid` field) override via the start option.
pub const DEFAULT_KID: &str = "mockoidc-key-1";

/// Holds the signing key in the format `jsonwebtoken` wants for
/// issuance, a matching decoding key for verifying inbound
/// bearers (e.g. on the `/userinfo` handler), and a pre-built
/// JWK in the format JWKS consumers expect. All three are
/// derived from a single `RsaPrivateKey` at construction time;
/// the private key itself is dropped afterwards because it is no
/// longer needed. `kid` is the key identifier embedded in the
/// JWK and every signed token's header.
///
/// Public so callers outside the kit (notably the `mockoidc-spin`
/// crate, which wraps the same primitives behind a Spin HTTP
/// component) can construct and use one without going through
/// `MockIssuer`. Native callers should usually go through
/// `MockIssuer` instead—it bundles the signer with an HTTP
/// server.
pub struct Signer {
	encoding_key: EncodingKey,
	decoding_key: DecodingKey,
	public_jwk: Value,
	kid: String,
}

/// Errors that can occur while constructing a `Signer`.
///
/// These are vanishingly rare on a working machine—`rsa` keypair
/// generation only fails if the system RNG is broken, and DER
/// encoding only fails on internal `rsa` bugs—but we propagate
/// rather than panic so that `MockIssuer::start()` returns a
/// recoverable error to the caller. Hand-rolled `Error` impl
/// avoids pulling `thiserror` for two variants.
///
/// Made `pub` (rather than `pub(crate)`) because `StartError::Signer`
/// exposes this variant in the crate's public API; the tighter
/// visibility would force callers to match on a type they cannot
/// name.
#[derive(Debug)]
pub enum SignerError {
	/// RSA keypair generation failed (typically a broken system RNG).
	KeyGeneration(rsa::Error),
	/// PKCS#1 DER encoding of the freshly generated private key failed.
	Encoding(rsa::pkcs1::Error),
	/// Building the verification key from the freshly generated
	/// public key components failed. This should be unreachable
	/// in practice: the components come from a keypair we just
	/// generated and base64-encoded ourselves.
	Decoding(jsonwebtoken::errors::Error),
}

impl std::fmt::Display for SignerError {
	fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		match self {
			Self::KeyGeneration(err) => {
				write!(formatter, "rsa keypair generation failed: {err}")
			}
			Self::Encoding(err) => {
				write!(formatter, "rsa private key encoding failed: {err}")
			}
			Self::Decoding(err) => {
				write!(formatter, "rsa verification key build failed: {err}")
			}
		}
	}
}

impl std::error::Error for SignerError {
	fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
		match self {
			Self::KeyGeneration(err) => Some(err),
			Self::Encoding(err) => Some(err),
			Self::Decoding(err) => Some(err),
		}
	}
}

impl Signer {
	/// Generates a fresh 2048-bit RSA keypair and stages the
	/// signing key (PKCS#1 DER for `jsonwebtoken`), the matching
	/// verification key (built from the public modulus and
	/// exponent), and the public JWK (JSON for the JWKS
	/// endpoint).
	///
	/// Synchronous and CPU-bound. Keypair generation typically
	/// takes 50-200 ms on modern hardware—long enough to
	/// noticeably stall a single-threaded async executor.
	/// Native callers (`MockIssuer::start_with`) wrap this in
	/// `tokio::task::spawn_blocking` to keep their runtime
	/// responsive; `wasm32-wasip1` and Spin callers run it
	/// directly because their runtime model is request-driven
	/// rather than long-lived task scheduling.
	///
	/// # Errors
	///
	/// `SignerError::KeyGeneration` if the system RNG fails
	/// (vanishingly rare). `SignerError::Encoding` if the
	/// freshly generated key fails to serialise as PKCS#1 DER
	/// (an internal `rsa` bug). `SignerError::Decoding` if
	/// `jsonwebtoken` rejects the verification-key components
	/// we just generated and base64-encoded ourselves
	/// (unreachable in practice).
	pub fn new(kid: String) -> Result<Self, SignerError> {
		// `rand::thread_rng()` from rand 0.8 satisfies `rsa`
		// 0.9's `CryptoRngCore` bound via the shared `rand_core`
		// 0.6.
		let mut rng = rand::thread_rng();
		let private_key =
			RsaPrivateKey::new(&mut rng, KEY_BITS).map_err(SignerError::KeyGeneration)?;
		let public_key = RsaPublicKey::from(&private_key);

		// Encode the private key as PKCS#1 DER for
		// `jsonwebtoken`. `from_rsa_der` expects the legacy
		// PKCS#1 wire format (RSAPrivateKey SEQUENCE), not
		// PKCS#8.
		let der = private_key.to_pkcs1_der().map_err(SignerError::Encoding)?;
		let encoding_key = EncodingKey::from_rsa_der(der.as_bytes());

		// Compute the public components once, then reuse them
		// for both the verification key and the JWK so the two
		// can never drift apart (e.g. by encoding the modulus
		// differently in one place than the other).
		let modulus = Base64UrlUnpadded::encode_string(&public_key.n().to_bytes_be());
		let exponent = Base64UrlUnpadded::encode_string(&public_key.e().to_bytes_be());
		let decoding_key =
			DecodingKey::from_rsa_components(&modulus, &exponent).map_err(SignerError::Decoding)?;
		let public_jwk = build_jwk(&kid, &modulus, &exponent);

		Ok(Self {
			encoding_key,
			decoding_key,
			public_jwk,
			kid,
		})
	}

	/// Returns a JWKS containing the single signing key. Cloned
	/// per call because tests run concurrently and we don't want
	/// them sharing a serde tree by reference.
	#[must_use]
	pub fn jwks(&self) -> Value {
		json!({ "keys": [self.public_jwk.clone()] })
	}

	/// Signs the given claims tree as an RS256 JWT with the
	/// configured `kid`. The `claims` value must be a JSON
	/// object—token payloads are always objects per RFC 7519.
	/// The caller honours that invariant; `jsonwebtoken` will
	/// produce a runtime error otherwise.
	///
	/// # Errors
	///
	/// Returns the underlying `jsonwebtoken::errors::Error` if
	/// signing fails. Surfacing the upstream error type keeps
	/// the kit thin; callers can match on `ErrorKind` or wrap
	/// it.
	pub fn sign(&self, claims: &Value) -> Result<String, jsonwebtoken::errors::Error> {
		let mut header = Header::new(Algorithm::RS256);
		header.kid = Some(self.kid.clone());
		encode(&header, claims, &self.encoding_key)
	}

	/// Verifies an inbound JWT against this issuer's signing
	/// key. The token must be RS256, must carry an `iss` claim
	/// equal to `expected_issuer`, and must not be expired.
	/// Audience is deliberately not validated—`/userinfo` is
	/// shared across audiences in the standard OIDC flow, and a
	/// strict `aud` check here would reject access tokens that
	/// were minted for a different relying party than the test
	/// happens to have configured.
	///
	/// # Errors
	///
	/// Returns the underlying `jsonwebtoken::errors::Error` if
	/// verification fails (signature mismatch, wrong issuer,
	/// expired token, malformed JWT).
	pub fn verify(
		&self,
		token: &str,
		expected_issuer: &str,
	) -> Result<Value, jsonwebtoken::errors::Error> {
		let mut validation = Validation::new(Algorithm::RS256);
		validation.set_issuer(&[expected_issuer]);
		validation.validate_aud = false;
		decode::<Value>(token, &self.decoding_key, &validation).map(|data| data.claims)
	}
}

/// Builds the JWK representation of an RSA public key per RFC 7517
/// §4 and RFC 7518 §6.3. Modulus and exponent are emitted as
/// base64url-unpadded big-endian byte strings, the format every
/// JWKS consumer expects. The components are computed once in
/// `Signer::new` and threaded through here so the JWK and the
/// `DecodingKey` see the exact same bytes.
fn build_jwk(kid: &str, modulus: &str, exponent: &str) -> Value {
	json!({
		"kty": "RSA",
		"use": "sig",
		"alg": "RS256",
		"kid": kid,
		"n": modulus,
		"e": exponent,
	})
}
