use reqwest::blocking::{multipart, Client};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{json, Value};

pub(crate) fn deserialize_u32_lossy<'de, D>(deserializer: D) -> Result<u32, D::Error>
where
    D: Deserializer<'de>,
{
    let val = Value::deserialize(deserializer)?;
    if let Some(u) = val.as_u64() {
        return u32::try_from(u).map_err(serde::de::Error::custom);
    }
    if let Some(f) = val.as_f64() {
        if f.is_finite() && f >= 0.0 && f.fract() == 0.0 && f <= u32::MAX as f64 {
            return Ok(f as u32);
        }
    }
    Err(serde::de::Error::custom("expected non-negative integer"))
}

pub(crate) fn deserialize_opt_u64_lossy<'de, D>(deserializer: D) -> Result<Option<u64>, D::Error>
where
    D: Deserializer<'de>,
{
    let val = Option::<Value>::deserialize(deserializer)?;
    match val {
        None | Some(Value::Null) => Ok(None),
        Some(v) => {
            if let Some(u) = v.as_u64() {
                return Ok(Some(u));
            }
            if let Some(f) = v.as_f64() {
                if f.is_finite() && f >= 0.0 && f.fract() == 0.0 {
                    return Ok(Some(f as u64));
                }
            }
            Err(serde::de::Error::custom("expected non-negative integer"))
        }
    }
}
use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

const DEFAULT_API_BASE: &str = "https://api.cloudflare.com/client/v4";
const DEFAULT_COMPATIBILITY_DATE: &str = "2025-03-01";
const DEFAULT_ACCOUNT_ID_ENV: &str = "CLOUDFLARE_ACCOUNT_ID";
const DEFAULT_API_TOKEN_ENV: &str = "CLOUDFLARE_API_TOKEN";
const DEFAULT_PRELOAD_TTL_SECS: u64 = 300;
const RUNE_REST_RUNTIME_JS: &str = include_str!("../runtime/rune-rest-runtime.js");

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkerConfig {
    pub script_name: String,
    #[serde(default)]
    pub source: Option<String>,
    #[serde(default)]
    pub script_path: Option<String>,
    #[serde(default)]
    pub compatibility_date: Option<String>,
    #[serde(default)]
    pub custom_domain: Option<String>,
    #[serde(default)]
    pub zone_id: Option<String>,
    #[serde(default)]
    pub zone_id_env: Option<String>,
    #[serde(default)]
    pub account_id: Option<String>,
    #[serde(default)]
    pub account_id_env: Option<String>,
    #[serde(default)]
    pub api_token_env: Option<String>,
    #[serde(default)]
    pub vars: BTreeMap<String, String>,
    #[serde(default)]
    pub preload: BTreeMap<String, String>,
    #[serde(default, deserialize_with = "deserialize_opt_u64_lossy")]
    pub preload_ttl_seconds: Option<u64>,
    #[serde(default)]
    pub root_post_path: Option<String>,
    #[serde(default)]
    pub output_dir: Option<String>,
    #[serde(default)]
    pub api_base: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct BundleInput {
    #[serde(default)]
    pub output_path: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct DeployInput {
    #[serde(default)]
    pub dry_run: bool,
    #[serde(default)]
    pub output_path: Option<String>,
    #[serde(default)]
    pub account_id: Option<String>,
    #[serde(default)]
    pub api_token: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct AuthInput {
    #[serde(default)]
    pub account_id: Option<String>,
    #[serde(default)]
    pub api_token: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct BundleReport {
    pub script_name: String,
    pub mode: String,
    pub bytes: usize,
    pub compatibility_date: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub output_path: Option<String>,
    pub vars_count: usize,
    pub preload_count: usize,
}

#[derive(Debug)]
pub enum WorkerError {
    InvalidConfig(String),
    Failed(String),
    Unknown(String),
}

pub struct CloudflareWorker {
    config: WorkerConfig,
    client: Client,
}

fn valid_script_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 63
        && !name.starts_with('-')
        && !name.ends_with('-')
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
}

fn valid_hostname(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 253
        && host.contains('.')
        && !host.starts_with('.')
        && !host.ends_with('.')
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
}

fn valid_env_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

impl CloudflareWorker {
    pub fn new(config: WorkerConfig) -> Result<Self, WorkerError> {
        if !valid_script_name(&config.script_name) {
            return Err(WorkerError::InvalidConfig(
                "script_name must be 1-63 lowercase ASCII letters, digits, hyphens, or underscores"
                    .to_string(),
            ));
        }
        if config.source.is_some() == config.script_path.is_some() {
            return Err(WorkerError::InvalidConfig(
                "Specify exactly one of 'source' (.rune file) or 'script_path' (JS module)"
                    .to_string(),
            ));
        }
        if let Some(ref domain) = config.custom_domain {
            if !valid_hostname(domain) {
                return Err(WorkerError::InvalidConfig(
                    "custom_domain must be a valid hostname".to_string(),
                ));
            }
        }
        for env_opt in [
            config.account_id_env.as_deref(),
            config.api_token_env.as_deref(),
            config.zone_id_env.as_deref(),
        ]
        .into_iter()
        .flatten()
        {
            if !valid_env_name(env_opt) {
                return Err(WorkerError::InvalidConfig(format!(
                    "Invalid environment variable name: {env_opt}"
                )));
            }
        }
        if let Some(ref base) = config.api_base {
            if !(base.starts_with("https://")
                || base.starts_with("http://127.0.0.1")
                || base.starts_with("http://localhost"))
            {
                return Err(WorkerError::InvalidConfig(
                    "api_base must use https:// (or localhost/127.0.0.1 for tests)".to_string(),
                ));
            }
        }

        let client = Client::builder()
            .timeout(Duration::from_secs(30))
            .build()
            .map_err(|e| WorkerError::Failed(format!("Failed to build HTTP client: {e}")))?;

        Ok(Self { config, client })
    }

    fn compatibility_date(&self) -> &str {
        self.config
            .compatibility_date
            .as_deref()
            .unwrap_or(DEFAULT_COMPATIBILITY_DATE)
    }

    fn api_base(&self) -> &str {
        self.config
            .api_base
            .as_deref()
            .unwrap_or(DEFAULT_API_BASE)
            .trim_end_matches('/')
    }

    fn resolve_account_id(&self, override_id: Option<&str>) -> Result<String, WorkerError> {
        if let Some(id) = override_id {
            if !id.trim().is_empty() {
                return Ok(id.trim().to_string());
            }
        }
        if let Some(ref id) = self.config.account_id {
            if !id.trim().is_empty() {
                return Ok(id.trim().to_string());
            }
        }
        let env_name = self
            .config
            .account_id_env
            .as_deref()
            .unwrap_or(DEFAULT_ACCOUNT_ID_ENV);
        env::var(env_name)
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
            .ok_or_else(|| {
                WorkerError::Failed(format!(
                    "Missing Cloudflare account ID (set {env_name}, account_id, or pass via @Vault)"
                ))
            })
    }

    fn resolve_api_token(&self, override_token: Option<&str>) -> Result<String, WorkerError> {
        if let Some(tok) = override_token {
            if !tok.trim().is_empty() {
                return Ok(tok.trim().to_string());
            }
        }
        let env_name = self
            .config
            .api_token_env
            .as_deref()
            .unwrap_or(DEFAULT_API_TOKEN_ENV);
        env::var(env_name)
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
            .ok_or_else(|| {
                WorkerError::Failed(format!(
                    "Missing Cloudflare API token (set {env_name} or pass via @Vault)"
                ))
            })
    }

    fn resolve_zone_id(&self, token: &str, domain: &str) -> Result<String, WorkerError> {
        if let Some(ref id) = self.config.zone_id {
            if !id.trim().is_empty() {
                return Ok(id.trim().to_string());
            }
        }
        if let Some(ref env_name) = self.config.zone_id_env {
            if let Ok(val) = env::var(env_name) {
                if !val.trim().is_empty() {
                    return Ok(val.trim().to_string());
                }
            }
        }

        // Look up the root zone (last two labels, e.g. vectrune.com for mcp.vectrune.com)
        let labels: Vec<&str> = domain.split('.').collect();
        let root_domain = if labels.len() >= 2 {
            format!("{}.{}", labels[labels.len() - 2], labels[labels.len() - 1])
        } else {
            domain.to_string()
        };

        let url = format!("{}/zones?name={root_domain}", self.api_base());
        let resp = self
            .client
            .get(&url)
            .bearer_auth(token)
            .send()
            .map_err(|e| WorkerError::Failed(format!("Failed to query Cloudflare zones: {e}")))?;
        let status = resp.status();
        let body: Value = resp
            .json()
            .map_err(|e| WorkerError::Failed(format!("Invalid zones response: {e}")))?;
        if !status.is_success() || body.get("success").and_then(Value::as_bool) != Some(true) {
            return Err(WorkerError::Failed(format!(
                "Cloudflare zones lookup failed (HTTP {status})"
            )));
        }
        body.get("result")
            .and_then(Value::as_array)
            .and_then(|arr| arr.first())
            .and_then(|z| z.get("id"))
            .and_then(Value::as_str)
            .map(String::from)
            .ok_or_else(|| {
                WorkerError::Failed(format!(
                    "No Cloudflare zone found for '{root_domain}'. Provide zone_id or add the domain to Cloudflare."
                ))
            })
    }

    pub fn build_worker_script(&self) -> Result<(String, &'static str), WorkerError> {
        if let Some(ref script_path) = self.config.script_path {
            let content = fs::read_to_string(script_path).map_err(|e| {
                WorkerError::Failed(format!("Failed to read script_path '{script_path}': {e}"))
            })?;
            return Ok((content, "script"));
        }

        let source_path = self.config.source.as_deref().unwrap();
        let rune_source = fs::read_to_string(source_path).map_err(|e| {
            WorkerError::Failed(format!("Failed to read Rune source '{source_path}': {e}"))
        })?;
        let bundled = render_rune_worker_module(
            &rune_source,
            &self.config.preload,
            self.config
                .preload_ttl_seconds
                .unwrap_or(DEFAULT_PRELOAD_TTL_SECS),
            self.config.root_post_path.as_deref(),
        );
        Ok((bundled, "rune"))
    }

    fn write_bundle_output(&self, out_path: &str, script: &str) -> Result<String, WorkerError> {
        if out_path.is_empty() || out_path.contains('\0') {
            return Err(WorkerError::Failed(
                "output_path must be a non-empty relative path".to_string(),
            ));
        }
        let rel = Path::new(out_path);
        if rel.is_absolute() {
            return Err(WorkerError::Failed(
                "output_path must be a relative path within the configured output_dir".to_string(),
            ));
        }
        let mut clean_rel = PathBuf::new();
        for comp in rel.components() {
            match comp {
                Component::Normal(part) => clean_rel.push(part),
                Component::CurDir => {}
                Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                    return Err(WorkerError::Failed(
                        "output_path cannot contain parent traversal ('..') or root components"
                            .to_string(),
                    ));
                }
            }
        }
        if clean_rel.as_os_str().is_empty() {
            return Err(WorkerError::Failed(
                "output_path must name a file".to_string(),
            ));
        }
        let has_js_ext = clean_rel
            .extension()
            .and_then(|ext| ext.to_str())
            .is_some_and(|ext| ext.eq_ignore_ascii_case("js") || ext.eq_ignore_ascii_case("mjs"));
        if !has_js_ext {
            return Err(WorkerError::Failed(
                "output_path must end with .js or .mjs".to_string(),
            ));
        }

        let base_dir = match self.config.output_dir.as_deref() {
            Some(dir) if !dir.trim().is_empty() => PathBuf::from(dir),
            _ => {
                let cwd = env::current_dir().map_err(|e| {
                    WorkerError::Failed(format!("Failed to resolve working directory: {e}"))
                })?;
                let default_dist = cwd.join("dist");
                if !default_dist.exists() {
                    fs::create_dir_all(&default_dist).map_err(|e| {
                        WorkerError::Failed(format!("Failed to create default dist directory: {e}"))
                    })?;
                }
                default_dist
            }
        };
        let canonical_base = fs::canonicalize(&base_dir).map_err(|e| {
            WorkerError::Failed(format!(
                "Failed to resolve output base directory '{}': {e}",
                base_dir.display()
            ))
        })?;
        let target = canonical_base.join(&clean_rel);

        // Ensure no existing ancestor directory escapes the base directory via symlinks.
        let mut ancestor = target.parent();
        while let Some(dir) = ancestor {
            if dir.exists() {
                let canonical_ancestor = fs::canonicalize(dir).map_err(|e| {
                    WorkerError::Failed(format!("Failed to inspect output directory: {e}"))
                })?;
                if !canonical_ancestor.starts_with(&canonical_base) {
                    return Err(WorkerError::Failed(
                        "output_path escapes the allowed output directory".to_string(),
                    ));
                }
                break;
            }
            ancestor = dir.parent();
        }

        // Refuse to overwrite a symlink target.
        if let Ok(meta) = fs::symlink_metadata(&target) {
            if meta.file_type().is_symlink() {
                return Err(WorkerError::Failed(
                    "output_path cannot target a symbolic link".to_string(),
                ));
            }
        }

        if let Some(parent) = target.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).map_err(|e| {
                    WorkerError::Failed(format!("Failed to create output directory: {e}"))
                })?;
            }
        }
        fs::write(&target, script).map_err(|e| {
            WorkerError::Failed(format!(
                "Failed to write bundle to '{}': {e}",
                clean_rel.display()
            ))
        })?;
        Ok(clean_rel.to_string_lossy().into_owned())
    }

    pub fn bundle(&self, input: BundleInput) -> Result<BundleReport, WorkerError> {
        let (script, mode) = self.build_worker_script()?;
        let written_path = match input.output_path.as_deref() {
            Some(out_path) => Some(self.write_bundle_output(out_path, &script)?),
            None => None,
        };
        Ok(BundleReport {
            script_name: self.config.script_name.clone(),
            mode: mode.to_string(),
            bytes: script.len(),
            compatibility_date: self.compatibility_date().to_string(),
            output_path: written_path,
            vars_count: self.config.vars.len(),
            preload_count: self.config.preload.len(),
        })
    }

    pub fn deploy(&self, input: DeployInput) -> Result<Value, WorkerError> {
        let (script, mode) = self.build_worker_script()?;
        if let Some(ref out_path) = input.output_path {
            self.write_bundle_output(out_path, &script)?;
        }
        if input.dry_run {
            return Ok(json!({
                "deployed": false,
                "dry_run": true,
                "script_name": self.config.script_name,
                "mode": mode,
                "bytes": script.len(),
                "compatibility_date": self.compatibility_date(),
                "custom_domain": self.config.custom_domain,
            }));
        }

        let account_id = self.resolve_account_id(input.account_id.as_deref())?;
        let token = self.resolve_api_token(input.api_token.as_deref())?;

        let bindings: Vec<Value> = self
            .config
            .vars
            .iter()
            .map(|(k, v)| {
                json!({
                    "type": "plain_text",
                    "name": k,
                    "text": v,
                })
            })
            .collect();

        let metadata = json!({
            "main_module": "worker.js",
            "compatibility_date": self.compatibility_date(),
            "bindings": bindings,
        });

        let form = multipart::Form::new()
            .part(
                "metadata",
                multipart::Part::text(metadata.to_string())
                    .mime_str("application/json")
                    .map_err(|e| WorkerError::Failed(e.to_string()))?,
            )
            .part(
                "worker.js",
                multipart::Part::text(script.clone())
                    .file_name("worker.js")
                    .mime_str("application/javascript+module")
                    .map_err(|e| WorkerError::Failed(e.to_string()))?,
            );

        let upload_url = format!(
            "{}/accounts/{}/workers/scripts/{}",
            self.api_base(),
            account_id,
            self.config.script_name
        );

        let resp = self
            .client
            .put(&upload_url)
            .bearer_auth(&token)
            .multipart(form)
            .send()
            .map_err(|e| {
                WorkerError::Unknown(format!("Network error uploading Worker script: {e}"))
            })?;

        let status = resp.status();
        let body: Value = resp
            .json()
            .map_err(|e| WorkerError::Unknown(format!("Invalid deploy response JSON: {e}")))?;

        if !status.is_success() || body.get("success").and_then(Value::as_bool) != Some(true) {
            return Err(WorkerError::Failed(format!(
                "Cloudflare Worker upload rejected (HTTP {status})"
            )));
        }

        let mut domain_bound = None;
        if let Some(ref domain) = self.config.custom_domain {
            let zone_id = self.resolve_zone_id(&token, domain)?;
            let domain_url = format!(
                "{}/accounts/{}/workers/domains",
                self.api_base(),
                account_id
            );
            let domain_payload = json!({
                "environment": "production",
                "hostname": domain,
                "service": self.config.script_name,
                "zone_id": zone_id,
            });
            let d_resp = self
                .client
                .put(&domain_url)
                .bearer_auth(&token)
                .json(&domain_payload)
                .send()
                .map_err(|e| {
                    WorkerError::Unknown(format!(
                        "Worker uploaded, but custom domain binding failed: {e}"
                    ))
                })?;
            let d_status = d_resp.status();
            let d_body: Value = d_resp.json().unwrap_or(Value::Null);
            if !d_status.is_success()
                || d_body.get("success").and_then(Value::as_bool) != Some(true)
            {
                return Err(WorkerError::Unknown(format!(
                    "Worker uploaded, but binding custom_domain '{domain}' failed (HTTP {d_status})"
                )));
            }
            domain_bound = Some(domain.clone());
        }

        Ok(json!({
            "deployed": true,
            "script_name": self.config.script_name,
            "mode": mode,
            "bytes": script.len(),
            "compatibility_date": self.compatibility_date(),
            "custom_domain": domain_bound,
            "id": body.pointer("/result/id").cloned().unwrap_or(Value::Null),
            "etag": body.pointer("/result/etag").cloned().unwrap_or(Value::Null),
        }))
    }

    pub fn status(&self, input: AuthInput) -> Result<Value, WorkerError> {
        let account_id = self.resolve_account_id(input.account_id.as_deref())?;
        let token = self.resolve_api_token(input.api_token.as_deref())?;

        let scripts_url = format!(
            "{}/accounts/{}/workers/scripts",
            self.api_base(),
            account_id
        );
        let resp = self
            .client
            .get(&scripts_url)
            .bearer_auth(&token)
            .send()
            .map_err(|e| WorkerError::Failed(format!("Failed to query scripts: {e}")))?;
        let http_status = resp.status();
        let body: Value = resp
            .json()
            .map_err(|e| WorkerError::Failed(format!("Invalid scripts response: {e}")))?;
        if !http_status.is_success() || body.get("success").and_then(Value::as_bool) != Some(true) {
            return Err(WorkerError::Failed(format!(
                "Cloudflare scripts query failed (HTTP {http_status})"
            )));
        }

        let found = body
            .get("result")
            .and_then(Value::as_array)
            .and_then(|arr| {
                arr.iter().find(|item| {
                    item.get("id").and_then(Value::as_str) == Some(self.config.script_name.as_str())
                })
            })
            .cloned();

        let domains_url = format!(
            "{}/accounts/{}/workers/domains",
            self.api_base(),
            account_id
        );
        let domains: Vec<String> = self
            .client
            .get(&domains_url)
            .bearer_auth(&token)
            .send()
            .ok()
            .and_then(|r| r.json::<Value>().ok())
            .and_then(|v| v.get("result").and_then(Value::as_array).cloned())
            .unwrap_or_default()
            .into_iter()
            .filter(|d| {
                d.get("service").and_then(Value::as_str) == Some(self.config.script_name.as_str())
            })
            .filter_map(|d| d.get("hostname").and_then(Value::as_str).map(String::from))
            .collect();

        Ok(json!({
            "script_name": self.config.script_name,
            "exists": found.is_some(),
            "modified_on": found.as_ref().and_then(|f| f.get("modified_on")).cloned().unwrap_or(Value::Null),
            "etag": found.as_ref().and_then(|f| f.get("etag")).cloned().unwrap_or(Value::Null),
            "custom_domains": domains,
        }))
    }

    pub fn delete(&self, input: AuthInput) -> Result<Value, WorkerError> {
        let account_id = self.resolve_account_id(input.account_id.as_deref())?;
        let token = self.resolve_api_token(input.api_token.as_deref())?;
        let url = format!(
            "{}/accounts/{}/workers/scripts/{}",
            self.api_base(),
            account_id,
            self.config.script_name
        );
        let resp = self
            .client
            .delete(&url)
            .bearer_auth(&token)
            .send()
            .map_err(|e| WorkerError::Unknown(format!("Network error deleting Worker: {e}")))?;
        let status = resp.status();
        let body: Value = resp.json().unwrap_or(Value::Null);
        if !status.is_success() || body.get("success").and_then(Value::as_bool) != Some(true) {
            return Err(WorkerError::Failed(format!(
                "Cloudflare Worker delete rejected (HTTP {status})"
            )));
        }
        Ok(json!({
            "deleted": true,
            "script_name": self.config.script_name,
        }))
    }
}

pub fn render_rune_worker_module(
    rune_source: &str,
    preload: &BTreeMap<String, String>,
    preload_ttl_seconds: u64,
    root_post_path: Option<&str>,
) -> String {
    let source_json = serde_json::to_string(rune_source).expect("valid string json");
    let preload_json = serde_json::to_string(preload).expect("valid preload json");
    let root_post_json = serde_json::to_string(&root_post_path).expect("valid root_post_path json");

    format!(
        r#"// Generated by vectrune-cloudflare (@CloudflareWorker)
{RUNE_REST_RUNTIME_JS}
const {{ parse, createRestApp }} = __VectruneRest;
const RUNE_SOURCE = {source_json};
const PRELOAD_URLS = {preload_json};
const PRELOAD_TTL_MS = {preload_ttl_seconds} * 1000;
const ROOT_POST_PATH = {root_post_json};

const PARSED_DOC = parse(RUNE_SOURCE);
const PRELOAD_CACHE = new Map();

async function resolvePreloadMemory() {{
  const memory = {{}};
  const entries = Object.entries(PRELOAD_URLS);
  if (!entries.length) return memory;
  const now = Date.now();
  for (const [key, url] of entries) {{
    const cached = PRELOAD_CACHE.get(key);
    if (cached && now - cached.fetchedAt < PRELOAD_TTL_MS) {{
      memory[key] = cached.data;
      continue;
    }}
    const headers = {{ 'User-Agent': 'vectrune-cloudflare-worker/0.1.0' }};
    if (cached && cached.etag) headers['If-None-Match'] = cached.etag;
    const resp = await fetch(url, {{
      headers,
      cf: {{ cacheEverything: true, cacheTtl: Math.floor(PRELOAD_TTL_MS / 1000) }},
    }});
    if (resp.status === 304 && cached) {{
      cached.fetchedAt = now;
      memory[key] = cached.data;
      continue;
    }}
    if (resp.ok) {{
      const data = await resp.json();
      PRELOAD_CACHE.set(key, {{ data, etag: resp.headers.get('etag'), fetchedAt: now }});
      memory[key] = data;
    }} else if (cached) {{
      memory[key] = cached.data;
    }}
  }}
  return memory;
}}

let cachedApp = null;

export default {{
  async fetch(request, env) {{
    if (request.method.toUpperCase() === 'OPTIONS') {{
      return new Response(null, {{
        status: 204,
        headers: {{
          'Access-Control-Allow-Origin': '*',
          'Access-Control-Allow-Methods': 'GET, POST, PUT, PATCH, DELETE, OPTIONS',
          'Access-Control-Allow-Headers': 'Content-Type, Accept, Authorization, Mcp-Session-Id, MCP-Protocol-Version',
          'Access-Control-Max-Age': '86400',
        }},
      }});
    }}
    const url = new URL(request.url);
    const method = request.method.toUpperCase();
    const MAX_BODY_BYTES = 16384;
    const contentLength = Number(request.headers.get('content-length') || 0);
    if (contentLength > MAX_BODY_BYTES) {{
      return new Response(JSON.stringify({{ error: 'Payload too large (max 16 KiB)' }}), {{
        status: 413,
        headers: {{ 'Content-Type': 'application/json; charset=utf-8' }},
      }});
    }}
    const bodyText = (method === 'GET' || method === 'HEAD') ? undefined : await request.text();
    if (bodyText !== undefined && bodyText.length > MAX_BODY_BYTES) {{
      return new Response(JSON.stringify({{ error: 'Payload too large (max 16 KiB)' }}), {{
        status: 413,
        headers: {{ 'Content-Type': 'application/json; charset=utf-8' }},
      }});
    }}

    const preloadMemory = await resolvePreloadMemory();
    if (!cachedApp) {{
      cachedApp = createRestApp(PARSED_DOC, {{ memory: {{ ...preloadMemory }} }});
    }} else {{
      Object.assign(cachedApp.memoryStore, preloadMemory);
    }}

    const headers = {{}};
    for (const [k, v] of request.headers.entries()) {{
      headers[k] = v;
    }}

    const reqPath = (method === 'POST' && url.pathname === '/' && ROOT_POST_PATH)
      ? ROOT_POST_PATH + url.search
      : url.pathname + url.search;

    const resp = cachedApp.request({{
      method,
      path: reqPath,
      headers,
      body: bodyText,
    }});

    const outHeaders = new Headers(resp.headers || {{}});
    if (outHeaders.has('Access-Control-Allow-Origin')) {{
      outHeaders.set('Access-Control-Allow-Headers', 'Content-Type, Accept, Authorization, Mcp-Session-Id, MCP-Protocol-Version');
    }}
    let outBody;
    if (resp.body === undefined || resp.body === null) {{
      outBody = '';
    }} else if (typeof resp.body === 'string') {{
      outBody = resp.body;
    }} else {{
      if (!outHeaders.has('Content-Type')) {{
        outHeaders.set('Content-Type', 'application/json; charset=utf-8');
      }}
      outBody = JSON.stringify(resp.body);
    }}

    return new Response(outBody, {{
      status: resp.status || 200,
      headers: outHeaders,
    }});
  }},
}};
"#
    )
}
