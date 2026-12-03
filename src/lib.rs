//! Vectrune native extension v1 ABI for Cloudflare Workers (@CloudflareWorker).

use serde::Deserialize;
use serde_json::{json, Value};
use std::{ffi::c_void, panic::catch_unwind, ptr, slice};

pub mod waf;
pub mod worker;

use waf::{CloudflareWaf, WafConfig};
use worker::{AuthInput, BundleInput, CloudflareWorker, DeployInput, WorkerConfig, WorkerError};

const MAX_INPUT_BYTES: usize = 8 * 1024 * 1024;
const INVALID: i32 = 1;
const INTERNAL: i32 = 3;
const INVALID_JSON: &[u8] = br#"{"error":"invalid input"}"#;
const INTERNAL_JSON: &[u8] = br#"{"error":"internal connector error"}"#;
const CREATED_JSON: &[u8] = br#"{"created":true}"#;

#[repr(C)]
pub struct Buffer {
    pub data: *mut u8,
    pub len: usize,
}

struct Instance {
    worker: Option<CloudflareWorker>,
    waf: Option<CloudflareWaf>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    worker: Option<WorkerConfig>,
    waf: Option<WafConfig>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    version: u32,
    action: String,
    input: Value,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Execute {
    action: String,
    input: Value,
}

fn outcome_from_result(result: Result<Value, WorkerError>) -> (i32, Vec<u8>) {
    let payload = match result {
        Ok(value) => json!({"outcome": "acknowledged", "result": value}),
        Err(WorkerError::InvalidConfig(_) | WorkerError::Failed(_)) => json!({"outcome": "failed"}),
        Err(WorkerError::Unknown(_)) => json!({"outcome": "unknown"}),
    };
    (
        0,
        serde_json::to_vec(&payload).expect("serializable outcome"),
    )
}

fn execute(instance: &mut Instance, input: Value) -> (i32, Vec<u8>) {
    let Ok(request) = serde_json::from_value::<Execute>(input) else {
        return (INVALID, INVALID_JSON.to_vec());
    };
    if request.action.starts_with("cloudflare.waf.") {
        let Some(waf) = instance.waf.as_ref() else {
            return (0, br#"{"outcome":"failed"}"#.to_vec());
        };
        let parsed = if request.input.is_null() {
            Ok(AuthInput::default())
        } else {
            serde_json::from_value::<AuthInput>(request.input)
        };
        let Ok(args) = parsed else {
            return (0, br#"{"outcome":"failed"}"#.to_vec());
        };
        return match request.action.as_str() {
            "cloudflare.waf.apply" => outcome_from_result(waf.apply(args)),
            "cloudflare.waf.status" => outcome_from_result(waf.status(args)),
            _ => (INVALID, INVALID_JSON.to_vec()),
        };
    }

    let Some(worker) = instance.worker.as_ref() else {
        return (0, br#"{"outcome":"failed"}"#.to_vec());
    };

    match request.action.as_str() {
        "cloudflare.bundle" => {
            let parsed = if request.input.is_null() {
                Ok(BundleInput::default())
            } else {
                serde_json::from_value::<BundleInput>(request.input)
            };
            match parsed {
                Ok(args) => outcome_from_result(
                    worker
                        .bundle(args)
                        .map(|report| serde_json::to_value(report).unwrap_or(Value::Null)),
                ),
                Err(_) => (0, br#"{"outcome":"failed"}"#.to_vec()),
            }
        }
        "cloudflare.deploy" => {
            let parsed = if request.input.is_null() {
                Ok(DeployInput::default())
            } else {
                serde_json::from_value::<DeployInput>(request.input)
            };
            match parsed {
                Ok(args) => outcome_from_result(worker.deploy(args)),
                Err(_) => (0, br#"{"outcome":"failed"}"#.to_vec()),
            }
        }
        "cloudflare.status" => {
            let parsed = if request.input.is_null() {
                Ok(AuthInput::default())
            } else {
                serde_json::from_value::<AuthInput>(request.input)
            };
            match parsed {
                Ok(args) => outcome_from_result(worker.status(args)),
                Err(_) => (0, br#"{"outcome":"failed"}"#.to_vec()),
            }
        }
        "cloudflare.delete" => {
            let parsed = if request.input.is_null() {
                Ok(AuthInput::default())
            } else {
                serde_json::from_value::<AuthInput>(request.input)
            };
            match parsed {
                Ok(args) => outcome_from_result(worker.delete(args)),
                Err(_) => (0, br#"{"outcome":"failed"}"#.to_vec()),
            }
        }
        _ => (INVALID, INVALID_JSON.to_vec()),
    }
}

unsafe fn input<'a>(data: *const u8, len: usize) -> Option<&'a [u8]> {
    if data.is_null() || len > MAX_INPUT_BYTES {
        return None;
    }
    Some(slice::from_raw_parts(data, len))
}

unsafe fn response(out: *mut Buffer, data: &[u8]) {
    let bytes = data.to_vec().into_boxed_slice();
    (*out) = Buffer {
        len: bytes.len(),
        data: Box::into_raw(bytes) as *mut u8,
    };
}

#[no_mangle]
pub extern "C" fn vectrune_extension_abi_version() -> u32 {
    1
}

/// # Safety
/// Pointers must satisfy the Vectrune extension v1 ABI.
#[no_mangle]
pub unsafe extern "C" fn vectrune_extension_create(
    config: *const u8,
    len: usize,
    instance: *mut *mut c_void,
    out: *mut Buffer,
) -> i32 {
    if instance.is_null() || out.is_null() {
        return INVALID;
    }
    *instance = ptr::null_mut();
    *out = Buffer {
        data: ptr::null_mut(),
        len: 0,
    };
    match catch_unwind(|| {
        let config = match input(config, len)
            .and_then(|bytes| serde_json::from_slice::<Config>(bytes).ok())
        {
            Some(config) => config,
            None => {
                response(out, INVALID_JSON);
                return INVALID;
            }
        };
        let worker = match config.worker {
            Some(cfg) => match CloudflareWorker::new(cfg) {
                Ok(worker) => Some(worker),
                Err(WorkerError::InvalidConfig(_)) => {
                    response(out, INVALID_JSON);
                    return INVALID;
                }
                Err(_) => {
                    response(out, INTERNAL_JSON);
                    return INTERNAL;
                }
            },
            None => None,
        };
        let waf = match config.waf {
            Some(cfg) => match CloudflareWaf::new(cfg) {
                Ok(waf) => Some(waf),
                Err(WorkerError::InvalidConfig(_)) => {
                    response(out, INVALID_JSON);
                    return INVALID;
                }
                Err(_) => {
                    response(out, INTERNAL_JSON);
                    return INTERNAL;
                }
            },
            None => None,
        };
        response(out, CREATED_JSON);
        *instance = Box::into_raw(Box::new(Instance { worker, waf })).cast();
        0
    }) {
        Ok(status) => status,
        Err(_) => {
            if !(*out).data.is_null() {
                vectrune_extension_free(ptr::read(out));
            }
            response(out, INTERNAL_JSON);
            INTERNAL
        }
    }
}

/// # Safety
/// Pointers and instance lifetime must satisfy the Vectrune extension v1 ABI.
#[no_mangle]
pub unsafe extern "C" fn vectrune_extension_invoke(
    instance: *mut c_void,
    request: *const u8,
    len: usize,
    out: *mut Buffer,
) -> i32 {
    if out.is_null() {
        return INVALID;
    }
    *out = Buffer {
        data: ptr::null_mut(),
        len: 0,
    };
    match catch_unwind(|| {
        let request =
            input(request, len).and_then(|bytes| serde_json::from_slice::<Request>(bytes).ok());
        let (status, body) = match request {
            Some(request) if !instance.is_null() && request.version == 1 => {
                let instance = &mut *instance.cast::<Instance>();
                match (request.action.as_str(), request.input) {
                    ("extension.describe", Value::Null) => (
                        0,
                        br#"{"version":1,"owner":"cloudflare","sections":["CloudflareWorker","CloudflareWAF"],"actions":["cloudflare.bundle","cloudflare.deploy","cloudflare.status","cloudflare.delete","cloudflare.waf.apply","cloudflare.waf.status"],"execution":1}"#.to_vec(),
                    ),
                    ("extension.execute", input) => execute(instance, input),
                    _ => (INVALID, INVALID_JSON.to_vec()),
                }
            }
            _ => (INVALID, INVALID_JSON.to_vec()),
        };
        response(out, &body);
        status
    }) {
        Ok(status) => status,
        Err(_) => {
            if !(*out).data.is_null() {
                vectrune_extension_free(ptr::read(out));
            }
            response(out, INTERNAL_JSON);
            INTERNAL
        }
    }
}

/// # Safety
/// Buffer must have been allocated by this library.
#[no_mangle]
pub unsafe extern "C" fn vectrune_extension_free(buffer: Buffer) {
    if !buffer.data.is_null() {
        let _ = catch_unwind(|| {
            let slice = ptr::slice_from_raw_parts_mut(buffer.data, buffer.len);
            drop(Box::from_raw(slice));
        });
    }
}

/// # Safety
/// Instance must have been created by `vectrune_extension_create` and not yet destroyed.
#[no_mangle]
pub unsafe extern "C" fn vectrune_extension_destroy(instance: *mut c_void) {
    if !instance.is_null() {
        let _ = catch_unwind(|| {
            drop(Box::from_raw(instance.cast::<Instance>()));
        });
    }
}
