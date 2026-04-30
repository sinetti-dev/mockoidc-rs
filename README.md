# mockoidc-rs

Lightweight OIDC issuer for Rust integration tests. Cargo workspace.

## Crates

| Path | Package | Purpose |
|---|---|---|
| `kit/` | `mockoidc-kit` | Library API. Embed in a tokio test, get a runnable issuer. |
| `console/` | `mockoidc-console` | Binary `mockoidc`. Standalone issuer for sidecar / container test deployments. |

## License

LGPL-3.0 — see [`LICENSE.txt`](LICENSE.txt).
