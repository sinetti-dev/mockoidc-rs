# mockoidc-rs

A lightweight OIDC issuer for Rust integration tests. Targets the read-only surface of the `OpenID` Connect Core/Discovery 1.0 spec (`/.well-known/openid-configuration`, JWKS, `/userinfo`) plus an admin-gated `/mint` endpoint for non-Rust test clients.

The project ships as a Cargo workspace with three crates:

| Path       | Package            | Purpose                                                                            |
|---         |---                 |---                                                                                 |
| `kit/`     | `mockoidc-kit`     | Library API. Embed in a tokio test, get a runnable issuer.                         |
| `console/` | `mockoidc-console` | Binary `mockoidc`. Standalone issuer for sidecar / container test deployments.     |
| `spin/`    | `mockoidc-spin`    | Spin component (`wasm32-wasip1`). Deploy as a Spin app or via SpinKube to a k8s cluster. |

## Embedded usage (Rust integration tests)

```rust
use mockoidc_kit::{MockIssuer, SigningAlgorithm};
use serde_json::json;

#[tokio::test]
async fn my_service_accepts_oidc_tokens() {
    // The signing algorithm is chosen explicitly; there is no default.
    let issuer = MockIssuer::start(SigningAlgorithm::Rs256).await.unwrap();

    let token = issuer
        .subject("alice")
        .claim("email", "alice@example.com")
        .claim("groups", json!(["admins"]))
        .mint_id_token();

    // Point your service-under-test at `issuer.issuer()` and send
    // the bearer in the `Authorization` header.
    // Verify the token round-trips through the issuer's JWKS.
}
```

A more complete walkthrough lives in [`kit/examples/embedded.rs`](kit/examples/embedded.rs); run it with `cargo run -p mockoidc-kit --example embedded`.

### Token lifecycle knobs

```rust
use std::time::{Duration, SystemTime};

let expired = issuer
    .subject("alice")
    .issued_at(SystemTime::now() - Duration::from_secs(7200))
    .expires_in(Duration::from_secs(3600))
    .mint_id_token();
```

`expires_in` and `issued_at` cover both the short-lifetime testing case and the already-expired rejection-path case.

### Signing algorithm

The issuer signs with exactly one algorithm, chosen explicitly at start—there is no default. Pass `SigningAlgorithm::Rs256` (RSA PKCS#1 v1.5, broadly compatible) or `SigningAlgorithm::Es256` (ECDSA on P-256) to `MockIssuer::start` / `StartOptions::new`. Discovery advertises both as the capability surface; the JWKS and token header carry the concrete algorithm of the running key. ES256 is built on pure-Rust `p256`, so it is available on the Spin/wasm backend too.

### Key rotation

A running issuer can rotate its signing key, which is how you exercise a verifier's JWKS-cache behaviour across an overlap window:

```rust
let new_kid = issuer.rotate().unwrap();        // new current key; old key keeps verifying
// ...assert tokens from the old key still validate, the new key's kid is published...
issuer.expire(&old_kid);                        // end the old key's grace window
```

A fresh issuer holds one key and publishes exactly that, unchanged, until `rotate()` is called. The retired key stays in the JWKS and keeps verifying tokens it signed until `expire(kid)` removes it—expiry is explicit, never time-based, so tests stay deterministic with no sleeping. `rotate_to(algorithm)` rolls into a different signature family (e.g. RS256 → ES256, both shapes coexist during the overlap); `rotate_with_kid(kid)` sets an exact identifier. Derived `kid`s follow `<seed>-<generation>`. Rotation is native-only; the Spin backend rotates by clearing its persisted key (see below).

### Test-control affordances (`control` feature)

The optional `control` feature adds in-process levers for driving failure and timing scenarios against a verifier-under-test. It is native-only and additive on `native`; the default build and the wasm/Spin build never carry it, and the affordances are inert until a test arms them.

```rust
use mockoidc_kit::{Endpoint, FaultResponse};

// Outage injection: force an endpoint to a configured response.
issuer.fail(Endpoint::Jwks, FaultResponse::new(503));
issuer.recover(Endpoint::Jwks);
let _guard = issuer.fail_scoped(Endpoint::Token, FaultResponse::new(503)); // clears on drop

// Discovery tampering: serve a non-canonical document (so a
// pinned hash no longer matches), on both well-known paths.
issuer.tamper_discovery(|doc| { doc["issuer"] = "https://attacker.example".into(); });
issuer.restore_discovery();

// Synchronisation: count hits, or await the next one instead of sleeping.
let n = issuer.request_count(Endpoint::Jwks);
issuer.next_request(Endpoint::Jwks).await;

// Introspection overrides: pin an exact /introspect answer.
issuer.set_introspection(&token, serde_json::json!({ "active": false }));
issuer.set_introspection_default(serde_json::json!({ "active": true, "scope": "read" }));
issuer.clear_introspection();
```

`/introspect` itself works without the feature—its honest default verifies the presented token against the issuer's active keys and reports `active` plus the token's claims. The overrides above (and `fail(Endpoint::Introspect, …)` for a fail-closed outage) are the `control`-gated test levers on top of it.

Faulting `Endpoint::OidcDiscovery` to 404 while the RFC 8414 path keeps serving is how you exercise a client's discovery fallback order. Enable with `--features mockoidc-kit/control` (or `control` on the kit directly).

### Custom issuer URL

```rust
use mockoidc_kit::{MockIssuer, SigningAlgorithm, StartOptions};

let issuer = MockIssuer::start_with(
    StartOptions::new(SigningAlgorithm::Rs256).with_issuer_url("http://mockoidc:9090"),
)
.await
.unwrap();
```

Required when the bind address is not how clients reach the mock (e.g. the mock binds to `0.0.0.0` inside a container but is reached as `http://mockoidc:9090` over the container network).

## Sidecar usage (standalone binary)

Build:

```sh
cargo build --release -p mockoidc-console
```

Run with a TOML config:

```sh
target/release/mockoidc --config examples/sidecar.toml
```

Minimal config (see [`examples/sidecar.toml`](console/examples/sidecar.toml)):

```toml
listen = "127.0.0.1:9090"
signing_algorithm = "RS256"

[[subjects]]
sub = "alice"

[subjects.claims]
email = "alice@example.com"
groups = ["admins"]
```

The binary logs each subject's pre-minted token to stderr at startup so non-Rust test clients can grab them without speaking the kit's Rust API:

```text
mockoidc: listening on 127.0.0.1:9090
mockoidc: issuer URL http://127.0.0.1:9090
mockoidc: token sub=alice eyJhbGciOiJSUzI1NiIs...
mockoidc: ready; press Ctrl+C to stop
```

### Runtime token minting (`/mint`)

When `admin_secret` is set, the binary additionally exposes `POST /mint` for non-Rust clients that need fresh tokens at runtime:

```toml
listen = "127.0.0.1:9090"
admin_secret = "test-admin-secret"
```

```sh
curl -X POST http://127.0.0.1:9090/mint \
    -H 'Authorization: Bearer test-admin-secret' \
    -H 'Content-Type: application/json' \
    -d '{
        "sub": "bob",
        "aud": "my-relying-party",
        "expires_in_secs": 600,
        "email": "bob@example.com",
        "groups": ["engineering"]
    }'
# {"access_token":"eyJhbGciOiJSUzI1NiIs...","token":"eyJhbGciOiJSUzI1NiIs...","token_type":"Bearer","expires_in":600}
```

The request body is shaped like the JWT payload you want back: `aud` is the audience, and any field outside the known set (`sub`, `aud`, `expires_in_secs`, `claims`) becomes a custom claim on the token. An explicit `claims` object is still accepted for callers that prefer to nest; on a key collision a top-level field wins. The response follows the OAuth 2.0 token shape (`access_token`, `token_type`, `expires_in`).

Two deprecated aliases are accepted for one release cycle: `audience` in the request (use `aud`) and `token` in the response (use `access_token`).

Without `admin_secret` the route is not registered and every `/mint` request returns 404.

## Endpoint reference

| Method | Path                                  | Purpose                                                                |
|---     |---                                    |---                                                                     |
| GET    | `/.well-known/openid-configuration`   | OIDC discovery document.                                               |
| GET    | `/.well-known/oauth-authorization-server` | RFC 8414 fallback; identical document to the OIDC path.           |
| GET    | `/jwks`                               | JSON Web Key Set: the active signing keys (one for a fresh issuer; more during a rotation overlap), each RS256 RSA-2048 or ES256 P-256 with its own `kid`. |
| GET    | `/userinfo`                           | Bearer-protected. Returns claims with JWT-lifecycle fields stripped.   |
| POST   | `/userinfo`                           | Same as GET, with the bearer in the header or in `access_token` body.  |
| GET    | `/authorize`                          | 501 placeholder. The kit does not run authorisation flows.             |
| POST   | `/token`                              | RFC 8693 token exchange. Trades a verified subject token for a fresh one. |
| POST   | `/introspect`                         | RFC 7662 token introspection. Honest by default (verifies against the active keys); `control` can override per token. |
| POST   | `/mint`                               | Admin-only. Mints a JWT from a JSON request. Disabled by default.      |

## Configuration reference (`mockoidc-console`)

| Key             | Type                            | Default        | Purpose                                                                              |
|---              |---                              |---             |---                                                                                   |
| `listen`        | socket address                  | required       | Bind address. `0.0.0.0:9090` for sidecar deployments.                                |
| `signing_algorithm` | `"RS256"` or `"ES256"`      | required       | JWS signing algorithm. No default; choose explicitly.                               |
| `issuer_url`    | string                          | `http://{addr}`| Externally advertised issuer URL. Set when `listen` is not how clients reach you.    |
| `audience`      | string                          | `mockoidc`     | Default `aud` claim for pre-minted tokens.                                           |
| `admin_secret`  | string                          | (unset)        | Bearer secret for `POST /mint`. Setting this enables the route.                      |
| `[[subjects]]`     | table array                     | `[]`           | Subjects to pre-mint tokens for at startup.                                       |
| `subjects.sub`     | string                          | required       | Subject identifier (`sub` claim).                                                 |
| `subjects.claims`  | table of arbitrary JSON values  | `{}`           | Extra claims to embed in the token.                                               |

Three ready-to-run configs ship in [`console/examples/`](console/examples/):

- [`sidecar.toml`](console/examples/sidecar.toml) — minimal sidecar setup.
- [`sidecar-with-mint.toml`](console/examples/sidecar-with-mint.toml) — adds the admin `/mint` endpoint.
- [`sidecar-with-tls.toml`](console/examples/sidecar-with-tls.toml) — serves HTTPS via rustls (requires the `tls` cargo feature).

## Spin deployment

For deploying mockoidc as a Spin component (locally via `spin up` or in-cluster via SpinKube), see [`spin/spin.toml`](spin/spin.toml) and [`spin/k8s/sample-app.yaml`](spin/k8s/sample-app.yaml).

Build the component:

```sh
cargo build -p mockoidc-spin --target wasm32-wasip1 --release
```

Run locally:

```sh
spin up --from spin/spin.toml --variable issuer_url=http://127.0.0.1:3000
```

Configuration is read from Spin variables: `issuer_url` (required), `signing_algorithm` (required, `RS256` or `ES256`), `audience` (default `mockoidc`), `admin_secret` (empty disables `/mint`). The signing keypair persists in Spin's default KV store across cold starts, tagged with its algorithm so it is decoded with the right codec; deleting the KV slot rotates it on the next request—useful for testing verifier behaviour through key rotations.

The same kit's pure-logic surface (signer, claim builders, response builders) is shared with the native console, so tokens minted by one backend verify cleanly against the other.

## HTTPS

Off by default. Build with the `tls` feature on either crate to enable rustls-backed HTTPS serving:

```sh
# kit only — embed an HTTPS issuer in a Rust integration test
cargo build -p mockoidc-kit --features tls

# console binary — serve HTTPS in a sidecar deployment
cargo build --release -p mockoidc-console --features tls
```

In the kit, `StartOptions::with_tls(TlsConfig { cert_pem, key_pem })` switches the issuer to HTTPS and flips the default issuer URL scheme from `http://` to `https://`. In the console, add a `[tls]` block to the TOML config (see [`sidecar-with-tls.toml`](console/examples/sidecar-with-tls.toml)). The binary refuses to start when the config has TLS but the binary was built without the feature, rather than silently downgrading to HTTP.

## Building and testing

```sh
cargo build --workspace
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all -- --check
```

## License

LGPL-3.0 — see [`LICENSE.txt`](LICENSE.txt).
