use crate::worker::{deserialize_u32_lossy, AuthInput, WorkerError};
use reqwest::blocking::Client;
use serde::Deserialize;
use serde_json::{json, Value};
use std::env;
use std::time::Duration;

const DEFAULT_API_BASE: &str = "https://api.cloudflare.com/client/v4";
const DEFAULT_API_TOKEN_ENV: &str = "CLOUDFLARE_API_TOKEN";

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WafConfig {
    pub hostname: String,
    #[serde(
        default = "default_requests_per_period",
        deserialize_with = "deserialize_u32_lossy"
    )]
    pub requests_per_period: u32,
    #[serde(default = "default_period", deserialize_with = "deserialize_u32_lossy")]
    pub period: u32,
    #[serde(
        default = "default_mitigation_timeout",
        deserialize_with = "deserialize_u32_lossy"
    )]
    pub mitigation_timeout: u32,
    #[serde(default = "default_action")]
    pub action: String,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub zone_id: Option<String>,
    #[serde(default)]
    pub zone_id_env: Option<String>,
    #[serde(default)]
    pub api_token_env: Option<String>,
    #[serde(default)]
    pub api_base: Option<String>,
}

fn default_requests_per_period() -> u32 {
    20
}
fn default_period() -> u32 {
    10
}
fn default_mitigation_timeout() -> u32 {
    10
}
fn default_action() -> String {
    "block".to_string()
}

pub struct CloudflareWaf {
    config: WafConfig,
    client: Client,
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

impl CloudflareWaf {
    pub fn new(config: WafConfig) -> Result<Self, WorkerError> {
        if !valid_hostname(&config.hostname) {
            return Err(WorkerError::InvalidConfig(
                "hostname must be a valid domain name".to_string(),
            ));
        }
        if config.requests_per_period == 0 || config.period == 0 || config.mitigation_timeout == 0 {
            return Err(WorkerError::InvalidConfig(
                "requests_per_period, period, and mitigation_timeout must be > 0".to_string(),
            ));
        }
        if !matches!(
            config.action.as_str(),
            "block" | "managed_challenge" | "log"
        ) {
            return Err(WorkerError::InvalidConfig(
                "action must be one of: block, managed_challenge, log".to_string(),
            ));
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

    fn api_base(&self) -> &str {
        self.config
            .api_base
            .as_deref()
            .unwrap_or(DEFAULT_API_BASE)
            .trim_end_matches('/')
    }

    fn resolve_token(&self, override_token: Option<&str>) -> Result<String, WorkerError> {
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

    fn resolve_zone_id(&self, token: &str) -> Result<String, WorkerError> {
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
        let labels: Vec<&str> = self.config.hostname.split('.').collect();
        let root_domain = if labels.len() >= 2 {
            format!("{}.{}", labels[labels.len() - 2], labels[labels.len() - 1])
        } else {
            self.config.hostname.clone()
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
                WorkerError::Failed(format!("No Cloudflare zone found for '{root_domain}'"))
            })
    }

    fn rule_ref(&self) -> String {
        let mut slug = String::from("vectrune_ratelimit_");
        for b in self.config.hostname.bytes() {
            if b.is_ascii_alphanumeric() {
                slug.push((b as char).to_ascii_lowercase());
            } else {
                slug.push('_');
            }
        }
        slug.truncate(64);
        slug
    }

    pub fn apply(&self, input: AuthInput) -> Result<Value, WorkerError> {
        let token = self.resolve_token(input.api_token.as_deref())?;
        let zone_id = self.resolve_zone_id(&token)?;
        let entrypoint_url = format!(
            "{}/zones/{}/rulesets/phases/http_ratelimit/entrypoint",
            self.api_base(),
            zone_id
        );
        let expression = format!("(http.host eq \"{}\")", self.config.hostname);
        let description = self
            .config
            .description
            .clone()
            .unwrap_or_else(|| format!("Vectrune rate limit for {}", self.config.hostname));
        let rule_ref = self.rule_ref();

        let rule_payload = json!({
            "ref": rule_ref,
            "action": self.config.action,
            "expression": expression,
            "description": description,
            "enabled": true,
            "ratelimit": {
                "characteristics": ["ip.src", "cf.colo.id"],
                "period": self.config.period,
                "requests_per_period": self.config.requests_per_period,
                "mitigation_timeout": self.config.mitigation_timeout
            }
        });

        // Inspect the existing http_ratelimit entrypoint ruleset first so we never
        // replace or delete unrelated rate-limit rules in the same Cloudflare zone.
        let existing_resp = self
            .client
            .get(&entrypoint_url)
            .bearer_auth(&token)
            .send()
            .map_err(|e| {
                WorkerError::Unknown(format!("Network error querying WAF ruleset: {e}"))
            })?;
        let existing_status = existing_resp.status();

        let (resp, operation) = if existing_status.as_u16() == 404 {
            // No entrypoint ruleset exists in this zone yet; create it with our rule.
            let payload = json!({
                "name": "Vectrune Rate Limiting",
                "kind": "zone",
                "phase": "http_ratelimit",
                "rules": [rule_payload]
            });
            let resp = self
                .client
                .put(&entrypoint_url)
                .bearer_auth(&token)
                .json(&payload)
                .send()
                .map_err(|e| {
                    WorkerError::Unknown(format!("Network error creating WAF ruleset: {e}"))
                })?;
            (resp, "created_ruleset")
        } else {
            let existing_body: Value = existing_resp
                .json()
                .map_err(|e| WorkerError::Unknown(format!("Invalid WAF ruleset JSON: {e}")))?;
            if !existing_status.is_success()
                || existing_body.get("success").and_then(Value::as_bool) != Some(true)
            {
                return Err(WorkerError::Failed(format!(
                    "Cloudflare WAF ruleset lookup failed (HTTP {existing_status})"
                )));
            }
            let ruleset_id = existing_body
                .pointer("/result/id")
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    WorkerError::Failed(
                        "Cloudflare WAF ruleset response missing result.id".to_string(),
                    )
                })?;
            let existing_rule_id = existing_body
                .pointer("/result/rules")
                .and_then(Value::as_array)
                .and_then(|rules| {
                    rules.iter().find_map(|rule| {
                        let ref_matches =
                            rule.get("ref").and_then(Value::as_str) == Some(rule_ref.as_str());
                        let expr_matches = rule.get("expression").and_then(Value::as_str)
                            == Some(expression.as_str());
                        let desc_matches = rule
                            .get("description")
                            .and_then(Value::as_str)
                            .is_some_and(|d| {
                                d == description || d.starts_with("Vectrune rate limit for ")
                            });
                        if ref_matches || (expr_matches && desc_matches) {
                            rule.get("id").and_then(Value::as_str).map(String::from)
                        } else {
                            None
                        }
                    })
                });

            if let Some(rule_id) = existing_rule_id {
                let patch_url = format!(
                    "{}/zones/{}/rulesets/{}/rules/{}",
                    self.api_base(),
                    zone_id,
                    ruleset_id,
                    rule_id
                );
                let resp = self
                    .client
                    .patch(&patch_url)
                    .bearer_auth(&token)
                    .json(&rule_payload)
                    .send()
                    .map_err(|e| {
                        WorkerError::Unknown(format!("Network error updating WAF rule: {e}"))
                    })?;
                (resp, "updated_rule")
            } else {
                let post_url = format!(
                    "{}/zones/{}/rulesets/{}/rules",
                    self.api_base(),
                    zone_id,
                    ruleset_id
                );
                let resp = self
                    .client
                    .post(&post_url)
                    .bearer_auth(&token)
                    .json(&rule_payload)
                    .send()
                    .map_err(|e| {
                        WorkerError::Unknown(format!("Network error adding WAF rule: {e}"))
                    })?;
                (resp, "added_rule")
            }
        };

        let status = resp.status();
        let body: Value = resp
            .json()
            .map_err(|e| WorkerError::Unknown(format!("Invalid WAF response JSON: {e}")))?;
        if !status.is_success() || body.get("success").and_then(Value::as_bool) != Some(true) {
            return Err(WorkerError::Failed(format!(
                "Cloudflare WAF rule update rejected (HTTP {status})"
            )));
        }

        Ok(json!({
            "applied": true,
            "operation": operation,
            "hostname": self.config.hostname,
            "zone_id": zone_id,
            "action": self.config.action,
            "requests_per_period": self.config.requests_per_period,
            "period": self.config.period,
            "mitigation_timeout": self.config.mitigation_timeout,
            "ruleset_id": body.pointer("/result/id").cloned().unwrap_or(Value::Null),
        }))
    }

    pub fn status(&self, input: AuthInput) -> Result<Value, WorkerError> {
        let token = self.resolve_token(input.api_token.as_deref())?;
        let zone_id = self.resolve_zone_id(&token)?;
        let url = format!(
            "{}/zones/{}/rulesets/phases/http_ratelimit/entrypoint",
            self.api_base(),
            zone_id
        );
        let resp = self
            .client
            .get(&url)
            .bearer_auth(&token)
            .send()
            .map_err(|e| WorkerError::Failed(format!("Failed to query WAF ruleset: {e}")))?;
        let status = resp.status();
        if status.as_u16() == 404 {
            return Ok(json!({
                "configured": false,
                "hostname": self.config.hostname,
                "zone_id": zone_id,
                "rules": [],
            }));
        }
        let body: Value = resp
            .json()
            .map_err(|e| WorkerError::Failed(format!("Invalid WAF status response: {e}")))?;
        if !status.is_success() || body.get("success").and_then(Value::as_bool) != Some(true) {
            return Err(WorkerError::Failed(format!(
                "Cloudflare WAF status query failed (HTTP {status})"
            )));
        }
        Ok(json!({
            "configured": true,
            "hostname": self.config.hostname,
            "zone_id": zone_id,
            "ruleset_id": body.pointer("/result/id").cloned().unwrap_or(Value::Null),
            "rules": body.pointer("/result/rules").cloned().unwrap_or_else(|| json!([])),
        }))
    }
}
