//! Lightweight OIDC issuer for Rust integration tests.
//!
//! Embed in a tokio test, point an OIDC client at the returned URL,
//! mint ID tokens against deterministic fixtures, and verify them
//! through the issuer's JWKS. The kit targets the read-only surface
//! of the `OpenID` Connect Discovery and Core specs—`/.well-known/openid-configuration`,
//! the JWKS, and `/userinfo`—and deliberately does not implement
//! an interactive authorisation flow. Tokens are minted directly
//! through the builder API rather than redeemed from an
//! authorisation code.
//!
//! # Example
//!
//! ```no_run
//! # use mockoidc_kit::{MockIssuer, SigningAlgorithm};
//! # use serde_json::json;
//! # async fn run() {
//! // The signing algorithm is chosen explicitly; there is no default.
//! let issuer = MockIssuer::start(SigningAlgorithm::Rs256).await.unwrap();
//! let token = issuer
//!     .subject("alice")
//!     .claim("email", "alice@example.com")
//!     .claim("groups", json!(["admins"]))
//!     .mint_id_token();
//! // Use `token` as a bearer in your integration test.
//! # }
//! ```
//!
//! # Module layout
//!
//! - `server`—the `MockIssuer` type and its axum app
//! - `signer`—the signing keypair (RS256 or ES256), JWT
//!   signing, and JWK publication
//! - `subject`—the `SubjectBuilder` returned from
//!   `MockIssuer::subject`
//!
//! All three are private modules; the public surface is the
//! re-exports below. Internal coupling is intentional—the modules
//! exist to keep functions short (per the workspace's clippy
//! `too_many_lines` budget), not to be reused independently.

#![forbid(unsafe_code)]
#![allow(clippy::module_name_repetitions)]

pub mod discovery;
pub mod userinfo;

#[cfg(feature = "native")]
mod server;
mod signer;
mod subject;

#[cfg(feature = "tls")]
pub use server::TlsConfig;
#[cfg(feature = "control")]
pub use server::{Endpoint, FaultGuard, FaultResponse};
#[cfg(feature = "native")]
pub use server::{MockIssuer, StartError, StartOptions};
pub use signer::{DEFAULT_KID, Signer, SignerError, SigningAlgorithm};
pub use subject::{DEFAULT_AUDIENCE, DEFAULT_LIFETIME, SubjectBuilder, TokenSpec, mint_id_token};
