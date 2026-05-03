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
//! # use mockoidc_kit::MockIssuer;
//! # use serde_json::json;
//! # async fn run() {
//! let issuer = MockIssuer::start().await.unwrap();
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
//! - `signer`—RSA keypair, JWT signing, JWK publication
//! - `subject`—the `SubjectBuilder` returned from
//!   `MockIssuer::subject`
//!
//! All three are private modules; the public surface is the
//! re-exports below. Internal coupling is intentional—the modules
//! exist to keep functions short (per the workspace's clippy
//! `too_many_lines` budget), not to be reused independently.

#![forbid(unsafe_code)]
// `module_name_repetitions` fires on `signer::Signer`, but the type
// is `pub(crate)` and never appears in a public path, so the
// repetition is invisible to consumers of the crate.
#![allow(clippy::module_name_repetitions)]

mod server;
mod signer;
mod subject;

#[cfg(feature = "tls")]
pub use server::TlsConfig;
pub use server::{MockIssuer, StartError, StartOptions};
pub use signer::SignerError;
pub use subject::SubjectBuilder;
