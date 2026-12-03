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
                "cloudflare.waf.apply",
                "cloudflare.waf.status"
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
                "source": rune_path.to_str().unwrap()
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
                    "input": { "output_path": out_path.to_str().unwrap() }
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
fn waf_apply_and_status_against_mock_cloudflare_api() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();

    let server = thread::spawn(move || {
        // Expect 4 requests: GET zones, PUT entrypoint, GET zones, GET entrypoint
        for _ in 0..4 {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = vec![0u8; 65536];
            let n = stream.read(&mut buf).unwrap_or(0);
            let req_text = String::from_utf8_lossy(&buf[..n]).to_string();
            let first_line = req_text.lines().next().unwrap_or("").to_string();

            let body = if first_line.starts_with("GET /zones?name=vectrune.com") {
                r#"{"success":true,"result":[{"id":"zone-999","name":"vectrune.com"}]}"#
            } else if first_line
                .starts_with("PUT /zones/zone-999/rulesets/phases/http_ratelimit/entrypoint")
                || first_line
                    .starts_with("GET /zones/zone-999/rulesets/phases/http_ratelimit/entrypoint")
            {
                r#"{"success":true,"result":{"id":"ruleset-1","rules":[{"action":"block"}]}}"#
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

        let (_, apply_resp) = call_invoke(
            instance,
            &json!({
                "version": 1,
                "action": "extension.execute",
                "input": { "action": "cloudflare.waf.apply", "input": { "api_token": "tok-123" } }
            }),
        );
        assert_eq!(apply_resp["outcome"], "acknowledged");
        assert_eq!(apply_resp["result"]["applied"], true);
        assert_eq!(apply_resp["result"]["ruleset_id"], "ruleset-1");

        let (_, status_resp) = call_invoke(
            instance,
            &json!({
                "version": 1,
                "action": "extension.execute",
                "input": { "action": "cloudflare.waf.status", "input": { "api_token": "tok-123" } }
            }),
        );
        assert_eq!(status_resp["outcome"], "acknowledged");
        assert_eq!(status_resp["result"]["configured"], true);

        vectrune_extension_destroy(instance);
    }

    server.join().unwrap();
}
