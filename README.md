# Vectrune Cloudflare (`@CloudflareWorker`)

Native Vectrune add-on for bundling, deploying, and managing **Cloudflare Workers** directly from `.rune` apps — with zero `wrangler` or Node runtime dependencies.

Supports two Worker authoring modes:
1. **Pure `.rune` Workers (`source = "app.rune"`):** Bundles your `.rune` REST app with an embedded 70 KB Rune-on-V8 runtime (`runtime/rune-rest-runtime.js`) into a single self-contained Cloudflare Worker ES module, with optional edge-cached JSON `preload` URLs injected into `@Memory`.
2. **Custom ES Module Workers (`script_path = "worker.js"`):** Deploys any standard Cloudflare Worker JS module (such as Vectrune's `mcp.vectrune.com` public MCP worker).

## Declared Section & Actions

`vectrune.toml` contributes:
- Section: `@CloudflareWorker/<instance>`
- Actions:
  - `cloudflare.bundle <instance> <options>` — builds the deployable ES module (`{"output_path": "..."}` optional).
  - `cloudflare.deploy <instance> <options>` — bundles and uploads the Worker via the Cloudflare REST API, binds `vars`, and optionally attaches `custom_domain`. Supports `{"dry_run": true}`.
  - `cloudflare.status <instance> {}` — checks whether the script exists, its `modified_on` / `etag`, and bound custom domains.
  - `cloudflare.delete <instance> {}` — deletes the Worker script from Cloudflare.

## Configuration Fields

| Field | Required | Description |
| --- | --- | --- |
| `script_name` | Yes | Cloudflare Worker script name (1–63 lowercase alphanumeric, `-`, `_`). |
| `source` | One of `source` / `script_path` | Path to a `.rune` REST app to bundle into a Cloudflare Worker. |
| `script_path` | One of `source` / `script_path` | Path to an existing ES module Worker JS file. |
| `compatibility_date` | No | Cloudflare Workers compatibility date (default `2025-03-01`). |
| `custom_domain` | No | Hostname to bind to the Worker (e.g. `mcp.vectrune.com`). |
| `zone_id` / `zone_id_env` | No | Cloudflare Zone ID; if omitted, auto-resolved from `custom_domain`. |
| `account_id` / `account_id_env` | No | Cloudflare Account ID (defaults to env `CLOUDFLARE_ACCOUNT_ID`). |
| `api_token_env` | No | Env var holding the Cloudflare API token (defaults to `CLOUDFLARE_API_TOKEN`). Secrets are never stored in `.rune` files. |
| `vars` | No | Map of plain-text environment variables bound on the Worker. |
| `preload` | No | Map of `@Memory` key → JSON URL fetched and edge-cached via `ETag` before running `.rune` routes. |
| `preload_ttl_seconds` | No | Edge cache TTL for `preload` URLs (default `300`). |
| `output_dir` | No | Base directory for relative `output_path` writes during `bundle`/`deploy` (defaults to `./dist`). Absolute paths, `..` traversal, symlinks, and non-`.js`/`.mjs` filenames are rejected. |

## Security Notes

- **Bind local management apps to loopback (`host = 127.0.0.1`)** to block other machines on your network from reaching them.
- **Require an explicit auth header (such as `Authorization: Bearer ...`) on mutating routes** (`/deploy`, `/bundle`, `/delete`, `/waf`). Binding to `127.0.0.1` alone does not stop another website open in your browser from sending a cross-site request to localhost—requiring a non-simple auth header does.
- **Do not pass raw HTTP request bodies directly** into `cloudflare.bundle` or `cloudflare.deploy`; construct an explicit allowlisted options object instead.
- **`cloudflare.waf_apply` is non-destructive:** it inspects the zone's existing `http_ratelimit` entrypoint ruleset and uses `POST .../rules` (to add) or `PATCH .../rules/{rule_id}` (to update its own managed rule in place), leaving all other rate-limit rules in the zone untouched. It only calls `PUT .../entrypoint` when Cloudflare explicitly returns HTTP 404 with error code `10003` ("could not find entrypoint ruleset"), and fails safely if duplicate matching rules are present.

## Local Build & Approval

```sh
cargo build --release
LIBRARY="$(pwd)/target/release/libvectrune_cloudflare.dylib" # .so on Linux
vectrune native inspect "$LIBRARY"
vectrune native approve "$LIBRARY" --sha256 <SHA256> --package cloudflare --project <YOUR_PROJECT>
```

Set credentials in your shell before deploying:

```sh
export CLOUDFLARE_ACCOUNT_ID="your-account-id"
export CLOUDFLARE_API_TOKEN="your-api-token"
```

## Examples

- [`examples/hello_edge.rune`](examples/hello_edge.rune) + [`examples/deploy_hello_edge.rune`](examples/deploy_hello_edge.rune): Bundle and deploy a pure `.rune` REST API to Cloudflare Workers.
- [`examples/mcp_worker.rune`](examples/mcp_worker.rune): Deploy `mcp.vectrune.com` declaratively.
