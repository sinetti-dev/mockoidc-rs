//! The rotating set of signing keys behind a running issuer.
//!
//! A fresh issuer has a ring of exactly one key, so its
//! observable behaviour is identical to a single signer. Rotation
//! grows the ring: the freshly generated key becomes *current*
//! (used for minting), and the previously current key becomes
//! *retiring*—still published in the JWKS and still able to verify
//! tokens it signed, but no longer minting. A retired key leaves
//! the ring only when explicitly expired, never on a timer, so a
//! test controls the overlap window deterministically with no
//! sleeping.
//!
//! Native-only: rotation mutates a long-lived `MockIssuer`, which
//! the Spin component (a fresh process per request) has no handle
//! to. The Spin backend keeps publishing its single KV-persisted
//! key.

use std::sync::Arc;

use serde_json::{Value, json};

use crate::signer::{Signer, SignerError, SigningAlgorithm};

/// An ordered set of signing keys: one current key plus zero or
/// more retiring ones. Each key is a self-contained `Signer` (its
/// own keypair, `kid`, and algorithm), so a ring may hold a mix of
/// RS256 and ES256 keys across a cross-algorithm rotation.
pub(super) struct KeyRing {
	current: Arc<Signer>,
	retiring: Vec<Arc<Signer>>,
	/// Algorithm used for the next `rotate()` (the family the ring
	/// is currently rolling in). `rotate_to` updates it.
	algorithm: SigningAlgorithm,
	/// Base `kid` the first key was given; rotations derive their
	/// `kid` by suffixing the generation counter.
	kid_seed: String,
	/// Monotonic rotation counter. The first key is generation 1
	/// and keeps the bare seed; generation N (N > 1) derives
	/// `<seed>-<N>`.
	generation: u32,
}

impl KeyRing {
	/// Starts a ring holding a single current key. `kid_seed` is
	/// the `kid` that key already carries; later rotations suffix
	/// the generation counter onto it.
	pub(super) fn new(current: Arc<Signer>, algorithm: SigningAlgorithm, kid_seed: String) -> Self {
		Self {
			current,
			retiring: Vec::new(),
			algorithm,
			kid_seed,
			generation: 1,
		}
	}

	/// A shared handle to the current key—the one minting uses.
	/// Cloned so the caller can sign without holding the ring lock.
	pub(super) fn current(&self) -> Arc<Signer> {
		Arc::clone(&self.current)
	}

	/// Builds a JWKS containing every active key (current first,
	/// then retiring in rotation order). A consumer selects the
	/// right key by the `kid` in each token's header.
	pub(super) fn jwks(&self) -> Value {
		let keys: Vec<Value> = self.signers().map(|signer| signer.public_jwk()).collect();
		json!({ "keys": keys })
	}

	/// Verifies a token against whichever active key signed it.
	/// Tries the current key first, then each retiring key, so a
	/// token from a key still inside its grace window validates.
	/// Returns the last error if no active key accepts the token.
	pub(super) fn verify(&self, token: &str, expected_issuer: &str) -> Result<Value, SignerError> {
		let mut last_error = SignerError::Malformed;
		for signer in self.signers() {
			match signer.verify(token, expected_issuer) {
				Ok(claims) => return Ok(claims),
				Err(error) => last_error = error,
			}
		}
		Err(last_error)
	}

	/// Rotates in a new current key in the ring's current
	/// algorithm, retiring the previous current key. Returns the
	/// new key's derived `kid`.
	///
	/// # Errors
	///
	/// Propagates `SignerError` from keypair generation (RS256
	/// only, on a broken RNG).
	pub(super) fn rotate(&mut self) -> Result<String, SignerError> {
		let algorithm = self.algorithm;
		self.rotate_into(algorithm, None)
	}

	/// Rotates in a new current key in `algorithm`, which becomes
	/// the ring's algorithm for subsequent `rotate()` calls. Lets a
	/// test roll an issuer from one signature family to another and
	/// assert both key shapes coexist during the overlap.
	///
	/// # Errors
	///
	/// Propagates `SignerError` from keypair generation.
	pub(super) fn rotate_to(&mut self, algorithm: SigningAlgorithm) -> Result<String, SignerError> {
		self.rotate_into(algorithm, None)
	}

	/// Rotates in a new current key in the ring's current
	/// algorithm with a caller-supplied `kid`, for tests that
	/// assert a specific identifier rather than the derived one.
	///
	/// # Errors
	///
	/// Propagates `SignerError` from keypair generation.
	pub(super) fn rotate_with_kid(&mut self, kid: String) -> Result<String, SignerError> {
		let algorithm = self.algorithm;
		self.rotate_into(algorithm, Some(kid))
	}

	/// Shared rotation body: bump the generation, mint a new key
	/// (deriving its `kid` from the seed unless one is supplied),
	/// retire the old current key, and adopt the new algorithm.
	fn rotate_into(
		&mut self,
		algorithm: SigningAlgorithm,
		kid: Option<String>,
	) -> Result<String, SignerError> {
		self.generation += 1;
		let kid = kid.unwrap_or_else(|| format!("{}-{}", self.kid_seed, self.generation));
		let signer = Arc::new(Signer::new(kid.clone(), algorithm)?);
		let previous = std::mem::replace(&mut self.current, signer);
		self.retiring.push(previous);
		self.algorithm = algorithm;
		Ok(kid)
	}

	/// Drops a retiring key from the ring by `kid`, ending its
	/// grace window: it leaves the JWKS and can no longer verify.
	/// Returns whether a key with that `kid` was present. The
	/// current key cannot be expired (it is never in the retiring
	/// set).
	pub(super) fn expire(&mut self, kid: &str) -> bool {
		let before = self.retiring.len();
		self.retiring.retain(|signer| signer.kid() != kid);
		self.retiring.len() != before
	}

	/// Iterates every active key, current first.
	fn signers(&self) -> impl Iterator<Item = &Arc<Signer>> {
		std::iter::once(&self.current).chain(self.retiring.iter())
	}
}
