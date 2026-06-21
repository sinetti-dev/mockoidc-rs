//! Signing keypair, JWT signing, JWK publication.
//!
//! The signer owns the issuer's signing key for the lifetime
//! of a single `MockIssuer` (or, on the Spin path, for the
//! lifetime of one cold start before the keypair is re-read
//! from KV). The algorithm is chosen explicitly at construction
//! time—there is no default—and one signer carries exactly one
//! key in one algorithm. Two issuers running in the same test
//! process never share keys: each `new()` generates fresh
//! material, so any cross-contamination would be a test bug
//! worth catching.
//!
//! Two algorithms are supported:
//!
//! - **RS256**: RSA PKCS#1 v1.5 over SHA-256, via `rsa` + `sha2`.
//! - **ES256**: ECDSA on P-256 over SHA-256, via `p256`.
//!
//! Both are hand-rolled JWS (rather than via `jsonwebtoken`)
//! because that is what makes this module compile to
//! `wasm32-wasip1`: jsonwebtoken pulls `ring`, which fails to
//! build for that target, whereas `rsa` and `p256` are both
//! pure Rust.

use std::time::{SystemTime, UNIX_EPOCH};

use base64ct::{Base64UrlUnpadded, Encoding};
use p256::ecdsa::signature::Signer as _;
use p256::ecdsa::{
	Signature as EcdsaSignature, SigningKey as EcdsaSigningKey, VerifyingKey as EcdsaVerifyingKey,
};
use rsa::pkcs1::{DecodeRsaPrivateKey, EncodeRsaPrivateKey};
use rsa::pkcs1v15::{
	Signature as RsaSignature, SigningKey as RsaSigningKey, VerifyingKey as RsaVerifyingKey,
};
// `signature::Verifier` and `SignatureEncoding` come from the
// shared `signature` crate that both `rsa` and `p256` re-export,
// so importing them once via the `rsa` path puts the `.verify`
// and `.to_bytes`/`from_slice` methods in scope for both the RSA
// and ECDSA keys.
use rsa::signature::{RandomizedSigner, SignatureEncoding, Verifier as _};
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

/// The JWS signature algorithm a `Signer` uses. Chosen explicitly
/// at construction time; there is no `Default` impl, because the
/// algorithm is a security-relevant choice the caller should make
/// on purpose rather than inherit silently.
///
/// This is the single source of truth for the three things that
/// vary per algorithm: the JWT header `alg` string, the JWK
/// `kty`/`alg`/key-component shape, and which keypair the signer
/// carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SigningAlgorithm {
	/// RSA PKCS#1 v1.5 over SHA-256.
	Rs256,
	/// ECDSA on the NIST P-256 curve over SHA-256.
	Es256,
}

impl SigningAlgorithm {
	/// The JWS `alg` header value (RFC 7518 §3.1) for this
	/// algorithm. Also the value advertised in a JWK's `alg`.
	#[must_use]
	pub fn jws_name(self) -> &'static str {
		match self {
			Self::Rs256 => "RS256",
			Self::Es256 => "ES256",
		}
	}

	/// Parses an algorithm from its canonical JWS name
	/// (`"RS256"` / `"ES256"`). Used by the console config and
	/// the Spin variable to turn an operator-supplied string
	/// into the enum. Returns `None` for any other value so the
	/// caller can surface a "valid values are …" error.
	#[must_use]
	pub fn from_jws_name(name: &str) -> Option<Self> {
		match name {
			"RS256" => Some(Self::Rs256),
			"ES256" => Some(Self::Es256),
			_ => None,
		}
	}
}

/// The RS256 signing primitives (PKCS#1 v1.5 over SHA-256). Held
/// behind a `Box` in `Keys` because an RSA-2048 keypair is far
/// larger than a P-256 one; inlining it would bloat every `Keys`
/// value to the RSA size (clippy's `large_enum_variant`).
struct Rs256Keys {
	signing_key: RsaSigningKey<Sha256>,
	verifying_key: RsaVerifyingKey<Sha256>,
}

/// The ES256 signing primitives (ECDSA on P-256). Small enough to
/// inline in the `Keys` enum directly.
struct Es256Keys {
	signing_key: EcdsaSigningKey,
	verifying_key: EcdsaVerifyingKey,
}

/// The signing primitives for one algorithm. RS256 carries the
/// `rsa` PKCS#1 v1.5 signing/verifying keys (boxed for size);
/// ES256 carries the `p256` ECDSA keys. Each variant owns both
/// halves so signing and verification never re-derive the public
/// key.
enum Keys {
	Rs256(Box<Rs256Keys>),
	Es256(Es256Keys),
}

/// Holds the signing primitives for the chosen algorithm and a
/// pre-built public JWK in the format JWKS consumers expect.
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
	keys: Keys,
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
	/// `from_pkcs1_der`) for an RS256 key. Used by the Spin
	/// path that persists the keypair across invocations via
	/// Spin KV; surfaces both export and import errors.
	Pkcs1(rsa::pkcs1::Error),
	/// SEC1 DER round-trip failed for an ES256 key, or the
	/// stored bytes are not a valid P-256 secret key. The EC
	/// counterpart of `Pkcs1`, used on the same Spin
	/// persistence path.
	Sec1(p256::pkcs8::der::Error),
	/// The DER bytes handed to `from_der` did not decode as a
	/// valid P-256 secret key.
	Es256Key(p256::elliptic_curve::Error),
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
			Self::Sec1(err) => write!(formatter, "ec sec1 der round-trip failed: {err}"),
			Self::Es256Key(err) => write!(formatter, "ec secret key decode failed: {err}"),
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
			Self::Sec1(err) => Some(err),
			Self::Es256Key(err) => Some(err),
			Self::Serialize(err) => Some(err),
			_ => None,
		}
	}
}

impl Signer {
	/// Generates a fresh keypair in the requested algorithm and
	/// stages the signing primitives plus a pre-built public JWK.
	///
	/// Synchronous and CPU-bound. RSA keypair generation
	/// typically takes 50-200 ms on modern hardware—long enough
	/// to noticeably stall a single-threaded async executor;
	/// P-256 keygen is comparatively instant. Native callers
	/// (`MockIssuer::start_with`) wrap this in
	/// `tokio::task::spawn_blocking` to keep their runtime
	/// responsive; `wasm32-wasip1` and Spin callers run it
	/// directly because their runtime model is request-driven
	/// rather than long-lived task scheduling.
	///
	/// # Errors
	///
	/// `SignerError::KeyGeneration` if the system RNG fails
	/// during RSA keygen. ES256 keygen does not surface an
	/// error path.
	pub fn new(kid: String, algorithm: SigningAlgorithm) -> Result<Self, SignerError> {
		match algorithm {
			SigningAlgorithm::Rs256 => {
				// `rand::thread_rng()` from rand 0.8 satisfies
				// `rsa` 0.9's `CryptoRngCore` bound via the shared
				// `rand_core` 0.6.
				let mut rng = rand::thread_rng();
				let private_key =
					RsaPrivateKey::new(&mut rng, KEY_BITS).map_err(SignerError::KeyGeneration)?;
				Ok(Self::from_rsa_private_key(kid, &private_key))
			}
			SigningAlgorithm::Es256 => {
				// `p256` consumes the same rand_core 0.6 RNG `rsa`
				// uses, so `thread_rng()` works for both.
				let mut rng = rand::thread_rng();
				let signing_key = EcdsaSigningKey::random(&mut rng);
				Ok(Self::from_ecdsa_signing_key(kid, signing_key))
			}
		}
	}

	/// Shared RS256 construction body. Takes the private key by
	/// reference (the `SigningKey` clones it); derives the
	/// `VerifyingKey` and the JWK from the matching public key.
	/// Both the keygen and DER-restore paths funnel through here
	/// so they agree byte-for-byte on JWK construction and
	/// signing-key wiring.
	fn from_rsa_private_key(kid: String, private_key: &RsaPrivateKey) -> Self {
		let public_key = RsaPublicKey::from(private_key);

		// JWK is built from the public modulus and exponent. We
		// do this before constructing the signing keys so the JWK
		// does not need a clone of either.
		let modulus = Base64UrlUnpadded::encode_string(&public_key.n().to_bytes_be());
		let exponent = Base64UrlUnpadded::encode_string(&public_key.e().to_bytes_be());
		let public_jwk = build_rsa_jwk(&kid, &modulus, &exponent);

		let signing_key = RsaSigningKey::<Sha256>::new(private_key.clone());
		let verifying_key = RsaVerifyingKey::<Sha256>::new(public_key);

		Self {
			keys: Keys::Rs256(Box::new(Rs256Keys {
				signing_key,
				verifying_key,
			})),
			public_jwk,
			kid,
		}
	}

	/// Shared ES256 construction body. Derives the verifying key
	/// and the EC JWK (the public point's `x`/`y` coordinates)
	/// from the signing key. Both keygen and DER-restore funnel
	/// through here.
	fn from_ecdsa_signing_key(kid: String, signing_key: EcdsaSigningKey) -> Self {
		let verifying_key = *signing_key.verifying_key();

		// The uncompressed encoded point is `04 || x || y`; `x()`
		// and `y()` return the 32-byte big-endian coordinates,
		// which RFC 7518 §6.2.1.2 wants base64url-unpadded.
		let point = verifying_key.to_encoded_point(false);
		let x_coordinate =
			Base64UrlUnpadded::encode_string(point.x().expect("p-256 point has an x coordinate"));
		let y_coordinate =
			Base64UrlUnpadded::encode_string(point.y().expect("p-256 point has a y coordinate"));
		let public_jwk = build_ec_jwk(&kid, &x_coordinate, &y_coordinate);

		Self {
			keys: Keys::Es256(Es256Keys {
				signing_key,
				verifying_key,
			}),
			public_jwk,
			kid,
		}
	}

	/// Restores a `Signer` from a previously generated key in DER
	/// form, paired with the algorithm it was generated under and
	/// the `kid` it should advertise. Used by the Spin component
	/// to rehydrate the issuer's signing key from KV across
	/// invocations: a Spin component is a fresh process per
	/// request, so generating a new key every time would
	/// invalidate every previously minted token. The algorithm
	/// tag travels alongside the bytes in KV so RS256 (PKCS#1)
	/// and ES256 (SEC1) keys are decoded with the right codec.
	///
	/// # Errors
	///
	/// `SignerError::Pkcs1` if an RS256 blob is not valid PKCS#1
	/// DER; `SignerError::Es256Key` if an ES256 blob is not a
	/// valid SEC1-encoded P-256 secret key.
	pub fn from_der(
		kid: String,
		algorithm: SigningAlgorithm,
		der: &[u8],
	) -> Result<Self, SignerError> {
		match algorithm {
			SigningAlgorithm::Rs256 => {
				let private_key = RsaPrivateKey::from_pkcs1_der(der).map_err(SignerError::Pkcs1)?;
				Ok(Self::from_rsa_private_key(kid, &private_key))
			}
			SigningAlgorithm::Es256 => {
				let secret = p256::SecretKey::from_sec1_der(der).map_err(SignerError::Es256Key)?;
				let signing_key = EcdsaSigningKey::from(&secret);
				Ok(Self::from_ecdsa_signing_key(kid, signing_key))
			}
		}
	}

	/// Exports the signing key in its algorithm's native DER form
	/// (PKCS#1 for RS256, SEC1 for ES256). Round-trips with
	/// `from_der` given the same algorithm tag, suitable for
	/// storing in a key-value backend (Spin KV, etc.). Sensitive
	/// material; the caller is responsible for the storage's
	/// confidentiality.
	///
	/// # Errors
	///
	/// `SignerError::Pkcs1` / `SignerError::Sec1` if the
	/// underlying crate rejects its own key during DER encoding
	/// (an internal bug; effectively unreachable).
	pub fn to_der(&self) -> Result<Vec<u8>, SignerError> {
		match &self.keys {
			Keys::Rs256(rsa) => rsa
				.signing_key
				.as_ref()
				.to_pkcs1_der()
				.map(|der| der.as_bytes().to_vec())
				.map_err(SignerError::Pkcs1),
			Keys::Es256(ec) => {
				let secret = p256::SecretKey::from(&ec.signing_key);
				secret
					.to_sec1_der()
					.map(|der| der.to_vec())
					.map_err(SignerError::Sec1)
			}
		}
	}

	/// The algorithm this signer was constructed with. The Spin
	/// component stores it alongside the keypair in KV and reads
	/// it back on cold start to pick the right DER codec.
	#[must_use]
	pub fn algorithm(&self) -> SigningAlgorithm {
		match &self.keys {
			Keys::Rs256(_) => SigningAlgorithm::Rs256,
			Keys::Es256(_) => SigningAlgorithm::Es256,
		}
	}

	/// Returns the `kid` embedded in the JWK and every signed
	/// token's header. Useful for the Spin component, which
	/// stores the kid alongside the keypair in KV and reads both
	/// back on cold start.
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

	/// Returns this signer's single public JWK (the element a
	/// single-key `jwks()` wraps in its `keys` array). Used by the
	/// native key ring to assemble a multi-key JWKS from several
	/// signers without each contributing its own `keys` wrapper.
	#[must_use]
	pub fn public_jwk(&self) -> Value {
		self.public_jwk.clone()
	}

	/// Signs the given claims tree as a JWT in this signer's
	/// algorithm, with the configured `kid`. The `claims` value
	/// must be a JSON object—token payloads are always objects
	/// per RFC 7519. The caller honours that invariant; this
	/// implementation will accept any `Value` and serialise it
	/// verbatim.
	///
	/// # Errors
	///
	/// `SignerError::Serialize` if the header or payload fails to
	/// serialise (unreachable for `serde_json::Value` objects).
	pub fn sign(&self, claims: &Value) -> Result<String, SignerError> {
		// JWT header. `typ` is conventional but optional;
		// emitting it makes the token self-describing for
		// debuggers that decode the header. `alg` reflects the
		// signer's algorithm so a verifier picks the right
		// primitive.
		let header = json!({
			"typ": "JWT",
			"alg": self.algorithm().jws_name(),
			"kid": self.kid,
		});
		let header_json = serde_json::to_vec(&header).map_err(SignerError::Serialize)?;
		let payload_json = serde_json::to_vec(claims).map_err(SignerError::Serialize)?;

		let header_b64 = Base64UrlUnpadded::encode_string(&header_json);
		let payload_b64 = Base64UrlUnpadded::encode_string(&payload_json);
		// JWS Compact Serialization signing input is
		// `<header>.<payload>` per RFC 7515 §3.
		let signing_input = format!("{header_b64}.{payload_b64}");

		let signature_b64 = match &self.keys {
			Keys::Rs256(rsa) => {
				// `sign_with_rng` takes randomness for the PKCS#1
				// v1.5 blinding step. The signature is
				// fixed-length (modulus size in bytes), so
				// `to_bytes()` is the canonical serialisation.
				let mut rng = rand::thread_rng();
				let signature: RsaSignature = rsa
					.signing_key
					.sign_with_rng(&mut rng, signing_input.as_bytes());
				Base64UrlUnpadded::encode_string(&signature.to_bytes())
			}
			Keys::Es256(ec) => {
				// ECDSA over SHA-256 (the `Signer` impl hashes
				// internally). JWS ES256 wants the fixed 64-byte
				// `r ‖ s` concatenation (RFC 7518 §3.4), which is
				// exactly what `Signature::to_bytes` yields—not
				// the ASN.1 DER form `p256` uses elsewhere.
				let signature: EcdsaSignature = ec.signing_key.sign(signing_input.as_bytes());
				Base64UrlUnpadded::encode_string(&signature.to_bytes())
			}
		};

		Ok(format!("{signing_input}.{signature_b64}"))
	}

	/// Verifies an inbound JWT against this issuer's signing
	/// key. The token must carry an `iss` claim equal to
	/// `expected_issuer` and must not be expired. The signature
	/// is checked with whichever algorithm this signer holds.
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
		let signing_input = format!("{header_b64}.{payload_b64}");

		match &self.keys {
			Keys::Rs256(rsa) => {
				let signature = RsaSignature::try_from(signature_bytes.as_slice())
					.map_err(|_| SignerError::Malformed)?;
				rsa.verifying_key
					.verify(signing_input.as_bytes(), &signature)
					.map_err(|_| SignerError::BadSignature)?;
			}
			Keys::Es256(ec) => {
				let signature = EcdsaSignature::from_slice(&signature_bytes)
					.map_err(|_| SignerError::Malformed)?;
				ec.verifying_key
					.verify(signing_input.as_bytes(), &signature)
					.map_err(|_| SignerError::BadSignature)?;
			}
		}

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
/// JWKS consumer expects.
fn build_rsa_jwk(kid: &str, modulus: &str, exponent: &str) -> Value {
	json!({
		"kty": "RSA",
		"use": "sig",
		"alg": "RS256",
		"kid": kid,
		"n": modulus,
		"e": exponent,
	})
}

/// Builds the JWK representation of a P-256 public key per RFC 7517
/// §4 and RFC 7518 §6.2.1. `x` and `y` are the base64url-unpadded
/// big-endian affine coordinates of the public point.
fn build_ec_jwk(kid: &str, x_coordinate: &str, y_coordinate: &str) -> Value {
	json!({
		"kty": "EC",
		"use": "sig",
		"alg": "ES256",
		"crv": "P-256",
		"kid": kid,
		"x": x_coordinate,
		"y": y_coordinate,
	})
}
