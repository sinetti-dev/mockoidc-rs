//! RSA keypair, JWT signing, JWK publication.
//!
//! The signer owns the issuer's signing key for the lifetime
//! of a single `MockIssuer` (or, on the Spin path, for the
//! lifetime of one cold start before the keypair is re-read
//! from KV). We generate a fresh 2048-bit RSA key on every
//! `new()` so two issuers running in the same test process
//! never share keys—any cross-contamination would be a test
//! bug worth catching.
//!
//! The module's public surface is small: `new`, `sign`,
//! `verify`, `jwks`. Hand-rolled JWS via `rsa` + `sha2` +
//! `base64ct` (rather than `jsonwebtoken`) is what makes this
//! module compile to `wasm32-wasip1`: jsonwebtoken pulls
//! `ring`, which fails to build for that target.

use std::time::{SystemTime, UNIX_EPOCH};

use base64ct::{Base64UrlUnpadded, Encoding};
use rsa::pkcs1::{DecodeRsaPrivateKey, EncodeRsaPrivateKey};
use rsa::pkcs1v15::{Signature, SigningKey, VerifyingKey};
use rsa::signature::{RandomizedSigner, SignatureEncoding, Verifier};
use rsa::traits::PublicKeyParts;
use rsa::{RsaPrivateKey, RsaPublicKey};
use serde_json::{Value, json};
use sha2::Sha256;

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

/// Holds the signing primitives (`SigningKey` / `VerifyingKey`,
/// both bound to SHA-256) and a pre-built JWK in the format
/// JWKS consumers expect. All three are derived from a single
/// `RsaPrivateKey` at construction time; the private key
/// itself is dropped after the signing keys take ownership.
/// `kid` is the key identifier embedded in the JWK and every
/// signed token's header.
///
/// Public so callers outside the kit (notably the `mockoidc-spin`
/// crate, which wraps the same primitives behind a Spin HTTP
/// component) can construct and use one without going through
/// `MockIssuer`. Native callers should usually go through
/// `MockIssuer` instead—it bundles the signer with an HTTP
/// server.
pub struct Signer {
	signing_key: SigningKey<Sha256>,
	verifying_key: VerifyingKey<Sha256>,
	public_jwk: Value,
	kid: String,
}

/// Errors returned by `Signer` construction, signing, and
/// verification. Hand-rolled rather than via `thiserror` to
/// keep the kit's dep tree small.
///
/// Made `pub` because `StartError::Signer` exposes this type
/// in the kit's public API; the tighter visibility would force
/// callers to match on a type they cannot name.
#[derive(Debug)]
pub enum SignerError {
	/// RSA keypair generation failed (typically a broken
	/// system RNG).
	KeyGeneration(rsa::Error),
	/// PKCS#1 DER round-trip failed (`to_pkcs1_der` or
	/// `from_pkcs1_der`). Used by the Spin path that
	/// persists the keypair across invocations via Spin KV;
	/// surfaces both export and import errors.
	Pkcs1(rsa::pkcs1::Error),
	/// JSON serialisation of the JWT header or payload
	/// failed. Unreachable for the kit's own call sites
	/// (which always pass `serde_json::Value` objects), but
	/// surfaced rather than panicked in case a future caller
	/// passes something unusual.
	Serialize(serde_json::Error),
	/// The token does not parse as three base64url segments
	/// separated by dots, or the signature segment does not
	/// decode.
	Malformed,
	/// The JWT signature did not verify against this signer's
	/// public key.
	BadSignature,
	/// A required claim was missing from the JWT payload.
	/// `&'static str` is the claim name (`"iss"`, `"exp"`).
	MissingClaim(&'static str),
	/// The `iss` claim did not match the expected issuer URL
	/// passed to `verify`.
	IssuerMismatch,
	/// The token's `exp` is in the past relative to the
	/// system clock at verify time.
	Expired,
	/// `SystemTime::now()` is before the UNIX epoch—an
	/// implausible system clock state we still report rather
	/// than panic.
	ClockBeforeEpoch,
}

impl std::fmt::Display for SignerError {
	fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		match self {
			Self::KeyGeneration(err) => {
				write!(formatter, "rsa keypair generation failed: {err}")
			}
			Self::Pkcs1(err) => write!(formatter, "rsa pkcs1 der round-trip failed: {err}"),
			Self::Serialize(err) => write!(formatter, "json serialise/deserialise failed: {err}"),
			Self::Malformed => write!(formatter, "jwt is not three base64url segments"),
			Self::BadSignature => write!(formatter, "jwt signature did not verify"),
			Self::MissingClaim(name) => write!(formatter, "jwt missing required claim {name}"),
			Self::IssuerMismatch => {
				write!(formatter, "jwt iss claim does not match expected issuer")
			}
			Self::Expired => write!(formatter, "jwt exp claim is in the past"),
			Self::ClockBeforeEpoch => write!(formatter, "system clock is before the UNIX epoch"),
		}
	}
}

impl std::error::Error for SignerError {
	fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
		match self {
			Self::KeyGeneration(err) => Some(err),
			Self::Pkcs1(err) => Some(err),
			Self::Serialize(err) => Some(err),
			_ => None,
		}
	}
}

impl Signer {
	/// Generates a fresh 2048-bit RSA keypair and stages the
	/// signing primitives plus a pre-built public JWK.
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
	/// `SignerError::KeyGeneration` if the system RNG fails.
	pub fn new(kid: String) -> Result<Self, SignerError> {
		// `rand::thread_rng()` from rand 0.8 satisfies `rsa`
		// 0.9's `CryptoRngCore` bound via the shared
		// `rand_core` 0.6.
		let mut rng = rand::thread_rng();
		let private_key =
			RsaPrivateKey::new(&mut rng, KEY_BITS).map_err(SignerError::KeyGeneration)?;
		Ok(Self::from_private_key(kid, private_key))
	}

	/// Shared construction body for `new` and
	/// `from_pkcs1_der`. Takes ownership of the private key
	/// (the `SigningKey` consumes it); derives the
	/// `VerifyingKey` and the JWK from the matching public
	/// key. Lifted out so the keygen and DER-restore paths
	/// agree byte-for-byte on JWK construction and
	/// signing-key wiring.
	fn from_private_key(kid: String, private_key: RsaPrivateKey) -> Self {
		let public_key = RsaPublicKey::from(&private_key);

		// JWK is built from the public modulus and exponent.
		// We do this before constructing the signing keys so
		// the JWK does not need a clone of either.
		let modulus = Base64UrlUnpadded::encode_string(&public_key.n().to_bytes_be());
		let exponent = Base64UrlUnpadded::encode_string(&public_key.e().to_bytes_be());
		let public_jwk = build_jwk(&kid, &modulus, &exponent);

		// `SigningKey<Sha256>` consumes the private key;
		// `VerifyingKey<Sha256>` consumes the public key.
		let signing_key = SigningKey::<Sha256>::new(private_key);
		let verifying_key = VerifyingKey::<Sha256>::new(public_key);

		Self {
			signing_key,
			verifying_key,
			public_jwk,
			kid,
		}
	}

	/// Restores a `Signer` from a previously generated RSA
	/// private key in PKCS#1 DER form, paired with the `kid`
	/// it should advertise. Used by the Spin component to
	/// rehydrate the issuer's signing key from KV across
	/// invocations: a Spin component is a fresh process per
	/// request, so generating a new key every time would
	/// invalidate every previously minted token.
	///
	/// # Errors
	///
	/// `SignerError::Pkcs1` if the bytes are not a valid
	/// PKCS#1 DER-encoded RSA private key.
	pub fn from_pkcs1_der(kid: String, pkcs1_der: &[u8]) -> Result<Self, SignerError> {
		let private_key = RsaPrivateKey::from_pkcs1_der(pkcs1_der).map_err(SignerError::Pkcs1)?;
		Ok(Self::from_private_key(kid, private_key))
	}

	/// Exports the signing key in PKCS#1 DER form. Round-trips
	/// with `from_pkcs1_der`, suitable for storing in a
	/// key-value backend (Spin KV, etc.). Sensitive material;
	/// the caller is responsible for the storage's
	/// confidentiality.
	///
	/// # Errors
	///
	/// `SignerError::Pkcs1` if the underlying `rsa` crate
	/// rejects its own key during DER encoding (an internal
	/// bug; effectively unreachable).
	pub fn to_pkcs1_der(&self) -> Result<Vec<u8>, SignerError> {
		self.signing_key
			.as_ref()
			.to_pkcs1_der()
			.map(|der| der.as_bytes().to_vec())
			.map_err(SignerError::Pkcs1)
	}

	/// Returns the `kid` embedded in the JWK and every signed
	/// token's header. Useful for the Spin component, which
	/// stores the kid alongside the keypair in KV and reads
	/// both back on cold start.
	#[must_use]
	pub fn kid(&self) -> &str {
		&self.kid
	}

	/// Returns a JWKS containing the single signing key. Cloned
	/// per call because tests run concurrently and we don't
	/// want them sharing a serde tree by reference.
	#[must_use]
	pub fn jwks(&self) -> Value {
		json!({ "keys": [self.public_jwk.clone()] })
	}

	/// Signs the given claims tree as an RS256 JWT with the
	/// configured `kid`. The `claims` value must be a JSON
	/// object—token payloads are always objects per RFC 7519.
	/// The caller honours that invariant; this implementation
	/// will accept any `Value` and serialise it verbatim.
	///
	/// # Errors
	///
	/// `SignerError::Serialize` if the header or payload
	/// fails to serialise (unreachable for `serde_json::Value`
	/// objects).
	pub fn sign(&self, claims: &Value) -> Result<String, SignerError> {
		// JWT header. `typ` is conventional but optional;
		// emitting it makes the token self-describing for
		// debuggers that decode the header.
		let header = json!({
			"typ": "JWT",
			"alg": "RS256",
			"kid": self.kid,
		});
		let header_json = serde_json::to_vec(&header).map_err(SignerError::Serialize)?;
		let payload_json = serde_json::to_vec(claims).map_err(SignerError::Serialize)?;

		let header_b64 = Base64UrlUnpadded::encode_string(&header_json);
		let payload_b64 = Base64UrlUnpadded::encode_string(&payload_json);
		// JWS Compact Serialization signing input is
		// `<header>.<payload>` per RFC 7515 §3.
		let signing_input = format!("{header_b64}.{payload_b64}");

		// `sign_with_rng` takes randomness for the PKCS#1 v1.5
		// blinding step. The signature is fixed-length (modulus
		// size in bytes), so `to_bytes()` is the canonical
		// serialisation.
		let mut rng = rand::thread_rng();
		let signature: Signature = self
			.signing_key
			.sign_with_rng(&mut rng, signing_input.as_bytes());
		let signature_b64 = Base64UrlUnpadded::encode_string(&signature.to_bytes());

		Ok(format!("{signing_input}.{signature_b64}"))
	}

	/// Verifies an inbound JWT against this issuer's signing
	/// key. The token must be RS256, must carry an `iss` claim
	/// equal to `expected_issuer`, and must not be expired.
	///
	/// Audience is deliberately not validated—`/userinfo` is
	/// shared across audiences in the standard OIDC flow, and
	/// a strict `aud` check here would reject access tokens
	/// that were minted for a different relying party than the
	/// test happens to have configured.
	///
	/// # Errors
	///
	/// `SignerError::Malformed` for tokens that don't parse,
	/// `SignerError::BadSignature` for tokens whose signature
	/// doesn't verify, `SignerError::MissingClaim` /
	/// `IssuerMismatch` / `Expired` for the corresponding
	/// validation failures, `SignerError::Serialize` for a
	/// payload that is not valid JSON,
	/// `SignerError::ClockBeforeEpoch` for a corrupt system
	/// clock.
	pub fn verify(&self, token: &str, expected_issuer: &str) -> Result<Value, SignerError> {
		let mut parts = token.splitn(3, '.');
		let header_b64 = parts.next().ok_or(SignerError::Malformed)?;
		let payload_b64 = parts.next().ok_or(SignerError::Malformed)?;
		let signature_b64 = parts.next().ok_or(SignerError::Malformed)?;

		let signature_bytes =
			Base64UrlUnpadded::decode_vec(signature_b64).map_err(|_| SignerError::Malformed)?;
		let signature =
			Signature::try_from(signature_bytes.as_slice()).map_err(|_| SignerError::Malformed)?;
		let signing_input = format!("{header_b64}.{payload_b64}");

		self.verifying_key
			.verify(signing_input.as_bytes(), &signature)
			.map_err(|_| SignerError::BadSignature)?;

		let payload_bytes =
			Base64UrlUnpadded::decode_vec(payload_b64).map_err(|_| SignerError::Malformed)?;
		let claims: Value =
			serde_json::from_slice(&payload_bytes).map_err(SignerError::Serialize)?;

		validate_issuer(&claims, expected_issuer)?;
		validate_expiry(&claims)?;

		Ok(claims)
	}
}

/// Validates the `iss` claim against the expected issuer URL.
/// Lifted out of `verify` so the validation steps read
/// top-to-bottom rather than nested behind a chain of
/// `ok_or`/`?`.
fn validate_issuer(claims: &Value, expected_issuer: &str) -> Result<(), SignerError> {
	let iss = claims
		.get("iss")
		.and_then(Value::as_str)
		.ok_or(SignerError::MissingClaim("iss"))?;
	if iss == expected_issuer {
		Ok(())
	} else {
		Err(SignerError::IssuerMismatch)
	}
}

/// Validates that the `exp` claim is in the future relative
/// to the system clock. RFC 7519 §4.1.4 specifies `exp` as a
/// `NumericDate` (seconds since epoch), so we read it as a
/// `u64`.
fn validate_expiry(claims: &Value) -> Result<(), SignerError> {
	let exp = claims
		.get("exp")
		.and_then(Value::as_u64)
		.ok_or(SignerError::MissingClaim("exp"))?;
	let now = SystemTime::now()
		.duration_since(UNIX_EPOCH)
		.map_err(|_| SignerError::ClockBeforeEpoch)?
		.as_secs();
	if now < exp {
		Ok(())
	} else {
		Err(SignerError::Expired)
	}
}

/// Builds the JWK representation of an RSA public key per RFC 7517
/// §4 and RFC 7518 §6.3. Modulus and exponent are emitted as
/// base64url-unpadded big-endian byte strings, the format every
/// JWKS consumer expects. The components are computed once in
/// `Signer::new` and threaded through here so the JWK and the
/// `VerifyingKey` see the same key material.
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
