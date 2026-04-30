//! `mockoidc` binary entry point. Standalone OIDC issuer for sidecar /
//! container test deployments.

#![forbid(unsafe_code)]

fn main() {
	println!(
		"mockoidc {} — endpoint wiring lands incrementally",
		env!("CARGO_PKG_VERSION")
	);
}
