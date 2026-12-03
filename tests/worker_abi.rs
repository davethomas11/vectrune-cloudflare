use serde_json::{json, Value};
use std::ffi::c_void;
use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::thread;
use tempfile::TempDir;
use vectrune_cloudflare::{
    vectrune_extension_abi_version, vectrune_extension_create, vectrune_extension_destroy,
    vectrune_extension_free, vectrune_extension_invoke, Buffer,
};

unsafe fn call_create(config: &Value) -> (i32, *mut c_void, Value) {
    let bytes = serde_json::to_vec(config).unwrap();
    let mut instance: *mut c_void = std::ptr::null_mut();
    let mut out = Buffer {
        data: std::ptr::null_mut(),
        len: 0,
    };
    let status = vectrune_extension_create(bytes.as_ptr(), bytes.len(), &mut instance, &mut out);
    let body = if out.data.is_null() {
        Value::Null
    } else {
        let slice = std::slice::from_raw_parts(out.data, out.len);
        let parsed = serde_json::from_slice(slice).unwrap();
        vectrune_extension_free(out);
        parsed
    };
    (status, instance, body)
}

unsafe fn call_invoke(instance: *mut c_void, req: &Value) -> (i32, Value) {
    let bytes = serde_json::to_vec(req).unwrap();
    let mut out = Buffer {
        data: std::ptr::null_mut(),
        len: 0,
    };
    let status = vectrune_extension_invoke(instance, bytes.as_ptr(), bytes.len(), &mut out);
    let body = if out.data.is_null() {
        Value::Null
    } else {
        let slice = std::slice::from_raw_parts(out.data, out.len);
        let parsed = serde_json::from_slice(slice).unwrap();
        vectrune_extension_free(out);
        parsed
    };
    (status, body)
}

#[test]
fn abi_discovery_returns_cloudflare_descriptor() {
    assert_eq!(vectrune_extension_abi_version(), 1);
    unsafe {
        let (status, instance, _) = call_create(&json!({}));
        assert_eq!(status, 0);
        assert!(!instance.is_null());

        let (inv_status, desc) = call_invoke(
            instance,
            &json!({"version": 1, "action": "extension.describe", "input": null}),
        );
        assert_eq!(inv_status, 0);
        assert_eq!(desc["owner"], "cloudflare");
        assert_eq!(
            desc["sections"],
            json!(["CloudflareWorker", "CloudflareWAF"])
        );
        assert_eq!(
            desc["actions"],
            json!([
                "cloudflare.bundle",
                "cloudflare.deploy",
                "cloudflare.status",
                "cloudflare.delete",
                "cloudflare.waf_apply",
                "cloudflare.waf_status"
            ])
        );
        vectrune_extension_destroy(instance);
    }
}

#[test]
fn bundle_rune_worker_and_execute_in_node() {
    let dir = TempDir::new().unwrap();
    let rune_path = dir.path().join("app.rune");
    let out_path = dir.path().join("worker.mjs");
    fs::write(
        &rune_path,
        r#"@App
type = REST
cors = *

@Route/GET /hello
run:
    respond 200 {"message": "Hello from Rune Edge!"}

@Route/POST /echo
run:
    payload = parse-json body
    respond 200 {"echo": payload}
"#,
    )
    .unwrap();

    unsafe {
        let (status, instance, _) = call_create(&json!({
            "worker": {
                "script_name": "hello-edge",
                "source": rune_path.to_str().unwrap(),
                "output_dir": dir.path().to_str().unwrap()
            }
        }));
        assert_eq!(status, 0);

        let (inv_status, resp) = call_invoke(
            instance,
            &json!({
                "version": 1,
                "action": "extension.execute",
                "input": {
                    "action": "cloudflare.bundle",
                    "input": { "output_path": "worker.mjs" }
                }
            }),
        );
        assert_eq!(inv_status, 0);
        assert_eq!(resp["outcome"], "acknowledged");
        assert_eq!(resp["result"]["mode"], "rune");
        assert!(out_path.is_file());

        vectrune_extension_destroy(instance);
    }

    // Execute the generated Cloudflare Worker ES module in Node to verify real HTTP handling!
    let check_script = r#"
import { pathToFileURL } from 'node:url';
const { default: worker } = await import(pathToFileURL(process.env.WORKER_PATH).href);
const getResp = await worker.fetch(new Request('https://example.com/hello'), {});
if (getResp.status !== 200) throw new Error('GET failed: ' + getResp.status);
const getJson = await getResp.json();
if (getJson.message !== 'Hello from Rune Edge!') throw new Error('Unexpected GET body: ' + JSON.stringify(getJson));

const postResp = await worker.fetch(new Request('https://example.com/echo', {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({ ok: true, n: 42 })
}), {});
if (postResp.status !== 200) throw new Error('POST failed: ' + postResp.status);
const postJson = await postResp.json();
if (postJson.echo.n !== 42) throw new Error('Unexpected POST body: ' + JSON.stringify(postJson));
console.log('RUNE_WORKER_OK');
"#;

    let output = Command::new("node")
        .env("WORKER_PATH", &out_path)
        .args(["--input-type=module", "-e", check_script])
        .output()
        .expect("run node to verify generated worker");
    assert!(
        output.status.success(),
        "node failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains("RUNE_WORKER_OK"));
}

#[test]
fn deploy_status_and_delete_against_mock_cloudflare_api() {
    let dir = TempDir::new().unwrap();
    let script_path = dir.path().join("worker.js");
    fs::write(
        &script_path,
        "export default { fetch() { return new Response('ok'); } };\n",
    )
    .unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let seen_requests = Arc::new(Mutex::new(Vec::<String>::new()));
    let seen_clone = Arc::clone(&seen_requests);

    let server = thread::spawn(move || {
        // Expect 6 requests: PUT script, GET zones, PUT domains, GET scripts, GET domains, DELETE script
        for _ in 0..6 {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = vec![0u8; 65536];
            let n = stream.read(&mut buf).unwrap_or(0);
            let req_text = String::from_utf8_lossy(&buf[..n]).to_string();
            let first_line = req_text.lines().next().unwrap_or("").to_string();
            seen_clone.lock().unwrap().push(first_line.clone());

            let body = if first_line
                .starts_with("PUT /accounts/acc-123/workers/scripts/vectrune-mcp")
            {
                r#"{"success":true,"result":{"id":"vectrune-mcp","etag":"etag-1"}}"#
            } else if first_line.starts_with("GET /zones?name=vectrune.com") {
                r#"{"success":true,"result":[{"id":"zone-999","name":"vectrune.com"}]}"#
            } else if first_line.starts_with("PUT /accounts/acc-123/workers/domains") {
                r#"{"success":true,"result":{"hostname":"mcp.vectrune.com","service":"vectrune-mcp"}}"#
            } else if first_line.starts_with("GET /accounts/acc-123/workers/scripts") {
                r#"{"success":true,"result":[{"id":"vectrune-mcp","etag":"etag-1","modified_on":"2026-12-02T00:00:00Z"}]}"#
            } else if first_line.starts_with("GET /accounts/acc-123/workers/domains") {
                r#"{"success":true,"result":[{"hostname":"mcp.vectrune.com","service":"vectrune-mcp"}]}"#
            } else if first_line
                .starts_with("DELETE /accounts/acc-123/workers/scripts/vectrune-mcp")
            {
                r#"{"success":true,"result":{}}"#
            } else {
                r#"{"success":false,"errors":[{"message":"unexpected route"}]}"#
            };

            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = stream.write_all(response.as_bytes());
        }
    });

    std::env::set_var("TEST_CF_TOKEN", "secret-test-token");

    unsafe {
        let (status, instance, _) = call_create(&json!({
            "worker": {
                "script_name": "vectrune-mcp",
                "script_path": script_path.to_str().unwrap(),
                "custom_domain": "mcp.vectrune.com",
                "account_id": "acc-123",
                "api_token_env": "TEST_CF_TOKEN",
                "api_base": format!("http://{addr}"),
                "vars": { "DOCS_INDEX_URL": "https://vectrune.com/docs-index.json" }
            }
        }));
        assert_eq!(status, 0);

        let (_, deploy_resp) = call_invoke(
            instance,
            &json!({
                "version": 1,
                "action": "extension.execute",
                "input": { "action": "cloudflare.deploy", "input": {} }
            }),
        );
        assert_eq!(deploy_resp["outcome"], "acknowledged");
        assert_eq!(deploy_resp["result"]["deployed"], true);
        assert_eq!(deploy_resp["result"]["custom_domain"], "mcp.vectrune.com");

        let (_, status_resp) = call_invoke(
            instance,
            &json!({
                "version": 1,
                "action": "extension.execute",
                "input": { "action": "cloudflare.status", "input": {} }
            }),
        );
        assert_eq!(status_resp["outcome"], "acknowledged");
        assert_eq!(status_resp["result"]["exists"], true);
        assert_eq!(
            status_resp["result"]["custom_domains"],
            json!(["mcp.vectrune.com"])
        );

        let (_, delete_resp) = call_invoke(
            instance,
            &json!({
                "version": 1,
                "action": "extension.execute",
                "input": { "action": "cloudflare.delete", "input": {} }
            }),
        );
        assert_eq!(delete_resp["outcome"], "acknowledged");
        assert_eq!(delete_resp["result"]["deleted"], true);

        vectrune_extension_destroy(instance);
    }

    server.join().unwrap();
    assert_eq!(seen_requests.lock().unwrap().len(), 6);
}

#[test]
fn bundle_and_deploy_reject_unsafe_output_paths() {
    let dir = TempDir::new().unwrap();
    let outside = TempDir::new().unwrap();
    let script_path = dir.path().join("worker.js");
    fs::write(
        &script_path,
        "export default { fetch() { return new Response('ok'); } };\n",
    )
    .unwrap();

    let outside_file = outside.path().join("pwned.js");
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&outside_file, dir.path().join("link.js")).unwrap();
    }

    unsafe {
        let (status, instance, _) = call_create(&json!({
            "worker": {
                "script_name": "safe-paths",
                "script_path": script_path.to_str().unwrap(),
                "output_dir": dir.path().to_str().unwrap()
            }
        }));
        assert_eq!(status, 0);

        for bad_path in [
            outside_file.to_str().unwrap(),
            "../escape.js",
            "sub/../../escape.js",
            "",
            "app.rune",
            ".env",
            #[cfg(unix)]
            "link.js",
        ] {
            let (_, bundle_resp) = call_invoke(
                instance,
                &json!({
                    "version": 1,
                    "action": "extension.execute",
                    "input": {
                        "action": "cloudflare.bundle",
                        "input": { "output_path": bad_path }
                    }
                }),
            );
            assert_eq!(
                bundle_resp["outcome"], "failed",
                "bundle must reject unsafe path '{bad_path}'"
            );

            let (_, deploy_resp) = call_invoke(
                instance,
                &json!({
                    "version": 1,
                    "action": "extension.execute",
                    "input": {
                        "action": "cloudflare.deploy",
                        "input": { "dry_run": true, "output_path": bad_path }
                    }
                }),
            );
            assert_eq!(
                deploy_resp["outcome"], "failed",
                "deploy must reject unsafe path '{bad_path}'"
            );
        }

        assert!(!outside_file.exists());
        vectrune_extension_destroy(instance);
    }
}

#[test]
fn waf_apply_preserves_existing_zone_rules_and_updates_in_place() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let seen = Arc::new(Mutex::new(Vec::<String>::new()));
    let seen_clone = Arc::clone(&seen);

    let server = thread::spawn(move || {
        // Call 1 (add to existing ruleset with unrelated rule):
        //   1. GET /zones?name=vectrune.com
        //   2. GET /zones/zone-999/rulesets/phases/http_ratelimit/entrypoint (returns existing unrelated rule)
        //   3. POST /zones/zone-999/rulesets/ruleset-1/rules (must NOT PUT!)
        // Call 2 (update existing Vectrune rule in place):
        //   4. GET /zones?name=vectrune.com
        //   5. GET /zones/zone-999/rulesets/phases/http_ratelimit/entrypoint (returns unrelated + our rule)
        //   6. PATCH /zones/zone-999/rulesets/ruleset-1/rules/rule-vectrune (must NOT PUT!)
        // Call 3 (waf_status):
        //   7. GET /zones?name=vectrune.com
        //   8. GET /zones/zone-999/rulesets/phases/http_ratelimit/entrypoint
        let mut entrypoint_gets = 0u32;
        for _ in 0..8 {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = vec![0u8; 65536];
            let n = stream.read(&mut buf).unwrap_or(0);
            let req_text = String::from_utf8_lossy(&buf[..n]).to_string();
            let first_line = req_text.lines().next().unwrap_or("").to_string();
            seen_clone.lock().unwrap().push(first_line.clone());

            let body = if first_line.starts_with("GET /zones?name=vectrune.com") {
                r#"{"success":true,"result":[{"id":"zone-999","name":"vectrune.com"}]}"#
            } else if first_line
                .starts_with("GET /zones/zone-999/rulesets/phases/http_ratelimit/entrypoint")
            {
                entrypoint_gets += 1;
                if entrypoint_gets == 1 {
                    r#"{"success":true,"result":{"id":"ruleset-1","rules":[{"id":"rule-other","ref":"existing_other","action":"block","expression":"(http.host eq \"daystra.com\")","description":"Keep me"}]}}"#
                } else {
                    r#"{"success":true,"result":{"id":"ruleset-1","rules":[{"id":"rule-other","ref":"existing_other","action":"block","expression":"(http.host eq \"daystra.com\")","description":"Keep me"},{"id":"rule-vectrune","ref":"vectrune_ratelimit_mcp_vectrune_com","action":"block","expression":"(http.host eq \"mcp.vectrune.com\")","description":"Vectrune rate limit for mcp.vectrune.com"}]}}"#
                }
            } else if first_line.starts_with("POST /zones/zone-999/rulesets/ruleset-1/rules")
                || first_line
                    .starts_with("PATCH /zones/zone-999/rulesets/ruleset-1/rules/rule-vectrune")
            {
                r#"{"success":true,"result":{"id":"ruleset-1","rules":[{"id":"rule-other"},{"id":"rule-vectrune"}]}}"#
            } else {
                r#"{"success":false,"errors":[{"message":"unexpected route"}]}"#
            };

            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = stream.write_all(response.as_bytes());
        }
    });

    unsafe {
        let (status, instance, _) = call_create(&json!({
            "waf": {
                "hostname": "mcp.vectrune.com",
                "requests_per_period": 20,
                "period": 10,
                "mitigation_timeout": 10,
                "api_base": format!("http://{addr}")
            }
        }));
        assert_eq!(status, 0);

        let (_, add_resp) = call_invoke(
            instance,
            &json!({
                "version": 1,
                "action": "extension.execute",
                "input": { "action": "cloudflare.waf_apply", "input": { "api_token": "tok-123" } }
            }),
        );
        assert_eq!(add_resp["outcome"], "acknowledged");
        assert_eq!(add_resp["result"]["applied"], true);
        assert_eq!(add_resp["result"]["operation"], "added_rule");
        assert_eq!(add_resp["result"]["ruleset_id"], "ruleset-1");

        let (_, update_resp) = call_invoke(
            instance,
            &json!({
                "version": 1,
                "action": "extension.execute",
                "input": { "action": "cloudflare.waf_apply", "input": { "api_token": "tok-123" } }
            }),
        );
        assert_eq!(update_resp["outcome"], "acknowledged");
        assert_eq!(update_resp["result"]["applied"], true);
        assert_eq!(update_resp["result"]["operation"], "updated_rule");

        let (_, status_resp) = call_invoke(
            instance,
            &json!({
                "version": 1,
                "action": "extension.execute",
                "input": { "action": "cloudflare.waf_status", "input": { "api_token": "tok-123" } }
            }),
        );
        assert_eq!(status_resp["outcome"], "acknowledged");
        assert_eq!(status_resp["result"]["configured"], true);
        assert_eq!(status_resp["result"]["matching_rules"], 1);
        assert_eq!(status_resp["result"]["other_rules_count"], 1);

        vectrune_extension_destroy(instance);
    }

    server.join().unwrap();
    let requests = seen.lock().unwrap();
    assert!(
        requests.iter().all(|r| !r.starts_with("PUT ")),
        "waf_apply must never PUT/replace an existing entrypoint ruleset: {requests:?}"
    );
    assert!(requests
        .iter()
        .any(|r| r.starts_with("POST /zones/zone-999/rulesets/ruleset-1/rules")));
    assert!(requests
        .iter()
        .any(|r| r.starts_with("PATCH /zones/zone-999/rulesets/ruleset-1/rules/rule-vectrune")));
}

#[test]
fn waf_apply_creates_entrypoint_when_missing() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();

    let server = thread::spawn(move || {
        // Expect 3 requests: GET zones, GET entrypoint (404), PUT entrypoint (200)
        for _ in 0..3 {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = vec![0u8; 65536];
            let n = stream.read(&mut buf).unwrap_or(0);
            let req_text = String::from_utf8_lossy(&buf[..n]).to_string();
            let first_line = req_text.lines().next().unwrap_or("").to_string();

            let (status_line, body) = if first_line.starts_with("GET /zones?name=vectrune.com") {
                (
                    "HTTP/1.1 200 OK",
                    r#"{"success":true,"result":[{"id":"zone-999","name":"vectrune.com"}]}"#,
                )
            } else if first_line
                .starts_with("GET /zones/zone-999/rulesets/phases/http_ratelimit/entrypoint")
            {
                (
                    "HTTP/1.1 404 Not Found",
                    r#"{"success":false,"errors":[{"code":10003,"message":"ruleset not found"}]}"#,
                )
            } else if first_line
                .starts_with("PUT /zones/zone-999/rulesets/phases/http_ratelimit/entrypoint")
            {
                (
                    "HTTP/1.1 200 OK",
                    r#"{"success":true,"result":{"id":"ruleset-new","rules":[{"id":"rule-1"}]}}"#,
                )
            } else {
                (
                    "HTTP/1.1 400 Bad Request",
                    r#"{"success":false,"errors":[{"message":"unexpected route"}]}"#,
                )
            };

            let response = format!(
                "{status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = stream.write_all(response.as_bytes());
        }
    });

    unsafe {
        let (status, instance, _) = call_create(&json!({
            "waf": {
                "hostname": "mcp.vectrune.com",
                "requests_per_period": 20,
                "period": 10,
                "mitigation_timeout": 10,
                "api_base": format!("http://{addr}")
            }
        }));
        assert_eq!(status, 0);

        let (_, apply_resp) = call_invoke(
            instance,
            &json!({
                "version": 1,
                "action": "extension.execute",
                "input": { "action": "cloudflare.waf_apply", "input": { "api_token": "tok-123" } }
            }),
        );
        assert_eq!(apply_resp["outcome"], "acknowledged");
        assert_eq!(apply_resp["result"]["applied"], true);
        assert_eq!(apply_resp["result"]["operation"], "created_ruleset");
        assert_eq!(apply_resp["result"]["ruleset_id"], "ruleset-new");

        vectrune_extension_destroy(instance);
    }

    server.join().unwrap();
}

#[test]
fn waf_apply_rejects_non_10003_404_and_duplicate_matches() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let seen = Arc::new(Mutex::new(Vec::<String>::new()));
    let seen_clone = Arc::clone(&seen);

    let server = thread::spawn(move || {
        // 1-2: GET zones, GET entrypoint -> generic 404 (not code 10003) -> must fail without PUT
        // 3-4: GET zones, GET entrypoint -> 200 with 2 matching rules -> must fail without PATCH
        let mut entrypoint_gets = 0u32;
        for _ in 0..4 {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = vec![0u8; 65536];
            let n = stream.read(&mut buf).unwrap_or(0);
            let req_text = String::from_utf8_lossy(&buf[..n]).to_string();
            let first_line = req_text.lines().next().unwrap_or("").to_string();
            seen_clone.lock().unwrap().push(first_line.clone());

            let (status_line, body) = if first_line.starts_with("GET /zones?name=vectrune.com") {
                (
                    "HTTP/1.1 200 OK",
                    r#"{"success":true,"result":[{"id":"zone-999","name":"vectrune.com"}]}"#,
                )
            } else if first_line
                .starts_with("GET /zones/zone-999/rulesets/phases/http_ratelimit/entrypoint")
            {
                entrypoint_gets += 1;
                if entrypoint_gets == 1 {
                    (
                        "HTTP/1.1 404 Not Found",
                        r#"{"success":false,"errors":[{"code":7003,"message":"Could not route to endpoint"}]}"#,
                    )
                } else {
                    (
                        "HTTP/1.1 200 OK",
                        r#"{"success":true,"result":{"id":"ruleset-1","rules":[{"id":"r1","action":"block","expression":"(http.host eq \"mcp.vectrune.com\")","description":"Vectrune rate limit for mcp.vectrune.com"},{"id":"r2","action":"block","expression":"(http.host eq \"mcp.vectrune.com\")","description":"Vectrune rate limit for mcp.vectrune.com"}]}}"#,
                    )
                }
            } else {
                (
                    "HTTP/1.1 400 Bad Request",
                    r#"{"success":false,"errors":[{"message":"unexpected route"}]}"#,
                )
            };

            let response = format!(
                "{status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = stream.write_all(response.as_bytes());
        }
    });

    unsafe {
        let (status, instance, _) = call_create(&json!({
            "waf": {
                "hostname": "mcp.vectrune.com",
                "requests_per_period": 20,
                "period": 10,
                "mitigation_timeout": 10,
                "api_base": format!("http://{addr}")
            }
        }));
        assert_eq!(status, 0);

        let (_, resp1) = call_invoke(
            instance,
            &json!({
                "version": 1,
                "action": "extension.execute",
                "input": { "action": "cloudflare.waf_apply", "input": { "api_token": "tok-123" } }
            }),
        );
        assert_eq!(resp1["outcome"], "failed");

        let (_, resp2) = call_invoke(
            instance,
            &json!({
                "version": 1,
                "action": "extension.execute",
                "input": { "action": "cloudflare.waf_apply", "input": { "api_token": "tok-123" } }
            }),
        );
        assert_eq!(resp2["outcome"], "failed");

        vectrune_extension_destroy(instance);
    }

    server.join().unwrap();
    let requests = seen.lock().unwrap();
    assert!(
        requests
            .iter()
            .all(|r| !r.starts_with("PUT ") && !r.starts_with("PATCH ") && !r.starts_with("POST ")),
        "expected no write requests on generic 404 or duplicate matches: {requests:?}"
    );
}
