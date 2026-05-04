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
use mockoidc_kit::MockIssuer;
use serde_json::json;

#[tokio::test]
async fn my_service_accepts_oidc_tokens() {
    let issuer = MockIssuer::start().await.unwrap();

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

### Custom issuer URL

```rust
use mockoidc_kit::{MockIssuer, StartOptions};

let issuer = MockIssuer::start_with(
    StartOptions::default().with_issuer_url("http://mockoidc:9090"),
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
        "audience": "my-relying-party",
        "expires_in_secs": 600,
        "claims": {"email": "bob@example.com"}
    }'
# {"token":"eyJhbGciOiJSUzI1NiIs..."}
```

Without `admin_secret` the route is not registered and every `/mint` request returns 404.

## Endpoint reference

| Method | Path                                  | Purpose                                                                |
|---     |---                                    |---                                                                     |
| GET    | `/.well-known/openid-configuration`   | OIDC discovery document.                                               |
| GET    | `/jwks`                               | JSON Web Key Set (one RS256 RSA-2048 key, static `kid`).               |
| GET    | `/userinfo`                           | Bearer-protected. Returns claims with JWT-lifecycle fields stripped.   |
| POST   | `/userinfo`                           | Same as GET, with the bearer in the header or in `access_token` body.  |
| GET    | `/authorize`                          | 501 placeholder. The kit does not run authorisation flows.             |
| POST   | `/token`                              | RFC 8693 token exchange. Trades a verified subject token for a fresh one. |
| POST   | `/mint`                               | Admin-only. Mints a JWT from a JSON request. Disabled by default.      |

## Configuration reference (`mockoidc-console`)

| Key             | Type                            | Default        | Purpose                                                                              |
|---              |---                              |---             |---                                                                                   |
| `listen`        | socket address                  | required       | Bind address. `0.0.0.0:9090` for sidecar deployments.                                |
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

Configuration is read from Spin variables: `issuer_url` (required), `audience` (default `mockoidc`), `admin_secret` (empty disables `/mint`). The RSA keypair persists in Spin's default KV store across cold starts; deleting the KV slot rotates it on the next request—useful for testing verifier behaviour through key rotations.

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
