use std::collections::HashMap;
use std::time::Instant;

use reqwest::Client;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::config::AppConfig;

pub const SUPPORTED_PROVIDERS: [&str; 5] =
    ["anthropic", "opencode", "openai", "gemini", "heuristic"];

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ProviderEntry {
    pub api_key: String,
    pub base_url: String,
    pub default_model: String,
}

#[derive(Clone, Debug)]
pub struct RuntimeLlmState {
    pub active_provider: String,
    pub active_model: String,
    pub providers: HashMap<String, ProviderEntry>,
}

#[derive(Clone, Debug)]
pub struct LlmMessage {
    pub role: String,
    pub content: String,
}

#[derive(Clone, Debug)]
pub struct LlmCompletion {
    pub text: String,
    pub input_tokens: i32,
    pub output_tokens: i32,
    pub provider: String,
    pub model: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct PublicProviderInfo {
    pub id: String,
    pub label: String,
    pub configured: bool,
    pub key_hint: String,
    pub base_url: String,
    pub default_model: String,
    pub preset_models: Vec<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct PublicLlmStatus {
    pub active_provider: String,
    pub active_model: String,
    pub llm_enabled: bool,
    pub admin_auth_required: bool,
    pub local_endpoints_allowed: bool,
    pub providers: Vec<PublicProviderInfo>,
}

pub fn normalize_provider_id(raw: &str) -> Option<&'static str> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "anthropic" | "claude" => Some("anthropic"),
        "opencode" | "opencode-zen" | "opencode_zen" => Some("opencode"),
        "openai" | "gpt" => Some("openai"),
        "gemini" | "google" => Some("gemini"),
        "heuristic" | "offline" | "none" => Some("heuristic"),
        _ => None,
    }
}

pub fn default_model_for(provider: &str) -> &'static str {
    match provider {
        "anthropic" => "claude-haiku-5-5",
        "opencode" => "opencode/gpt-5-5",
        "openai" => "gpt-4o-mini",
        "gemini" => "gemini-2.5-flash",
        _ => "meko-context-hybrid-v1",
    }
}

pub fn preset_models_for(provider: &str) -> Vec<String> {
    match provider {
        "anthropic" => vec![
            "claude-haiku-5-5".to_string(),
            "claude-sonnet-4-6".to_string(),
            "claude-3-5-haiku-latest".to_string(),
        ],
        "opencode" => vec![
            "opencode/gpt-5-5".to_string(),
            "opencode/claude-sonnet-4-5".to_string(),
            "deepseek-v4-flash-free".to_string(),
        ],
        "openai" => vec![
            "gpt-4o-mini".to_string(),
            "gpt-4.1-mini".to_string(),
            "gpt-4o".to_string(),
        ],
        "gemini" => vec![
            "gemini-2.5-flash".to_string(),
            "gemini-2.5-pro".to_string(),
        ],
        _ => vec!["meko-context-hybrid-v1".to_string()],
    }
}

pub fn provider_display_label(provider: &str) -> &'static str {
    match provider {
        "anthropic" => "Claude (Anthropic)",
        "opencode" => "OpenCode Zen API",
        "openai" => "OpenAI API",
        "gemini" => "Google Gemini",
        _ => "Heuristic Mesh (No LLM)",
    }
}

pub fn provider_short_name(provider: &str) -> &'static str {
    match provider {
        "anthropic" => "Claude",
        "opencode" => "OpenCode",
        "openai" => "OpenAI",
        "gemini" => "Gemini",
        _ => "AI",
    }
}

fn is_disallowed_ipv4(ip: std::net::Ipv4Addr) -> bool {
    let [a, b, _, _] = ip.octets();
    ip.is_private()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_multicast()
        || ip.is_broadcast()
        || (a == 100 && (64..=127).contains(&b))
}

fn is_private_or_metadata_host(host: &str) -> bool {
    let h = host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase();
    if h.is_empty()
        || h.contains("169.254.")
        || h.contains("metadata.google.internal")
        || h.ends_with(".internal")
        || h.ends_with(".local")
        || h == "::"
        || h == "::1"
        || h.starts_with("fe80:")
        || h.starts_with("fc")
        || h.starts_with("fd")
    {
        return true;
    }

    if let Ok(ip4) = h.parse::<std::net::Ipv4Addr>() {
        return is_disallowed_ipv4(ip4);
    }
    if let Ok(ip6) = h.parse::<std::net::Ipv6Addr>() {
        if ip6.is_loopback() || ip6.is_unspecified() || ip6.is_multicast() {
            return true;
        }
        let seg0 = ip6.segments()[0];
        if (seg0 & 0xfe00) == 0xfc00 || (seg0 & 0xffc0) == 0xfe80 {
            return true;
        }
        if let Some(mapped) = ip6.to_ipv4_mapped() {
            return mapped.is_loopback() || is_disallowed_ipv4(mapped);
        }
    }
    false
}

#[derive(Clone, Debug)]
pub struct ResolvedLlmTarget {
    pub provider: String,
    pub model: String,
    pub api_key: String,
    pub base_url: String,
}

impl ResolvedLlmTarget {
    pub fn is_ready(&self) -> bool {
        if self.provider == "heuristic" {
            return false;
        }
        if !self.api_key.trim().is_empty() {
            return true;
        }
        self.provider == "opencode" && is_local_endpoint(&self.base_url)
    }
}

pub fn validate_base_url_with_policy(raw: &str, allow_local: bool) -> Result<String, &'static str> {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return Err("Base URL cannot be empty");
    }
    let lower = trimmed.to_ascii_lowercase();
    let rest = if let Some(r) = lower.strip_prefix("https://") {
        r
    } else if let Some(r) = lower.strip_prefix("http://") {
        if !allow_local {
            return Err("Only https:// endpoints are allowed when local endpoints are disabled");
        }
        r
    } else {
        return Err("Base URL must use https:// (or http://localhost when enabled)");
    };

    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host_only = if authority.starts_with('[') {
        authority
            .split(']')
            .next()
            .unwrap_or("")
            .trim_start_matches('[')
    } else {
        authority.split(':').next().unwrap_or("")
    };

    if is_private_or_metadata_host(host_only) {
        return Err("Private network, link-local, or metadata endpoints are not allowed");
    }

    let is_loopback = host_only == "127.0.0.1" || host_only == "localhost";
    if lower.starts_with("http://") && !is_loopback {
        return Err("Plain HTTP is permitted only for http://localhost or http://127.0.0.1");
    }
    if is_loopback && !allow_local {
        return Err("Localhost endpoints are disabled on this cloud deployment");
    }
    Ok(trimmed.to_string())
}

pub fn is_local_endpoint(base_url: &str) -> bool {
    let lower = base_url.to_ascii_lowercase();
    lower.starts_with("http://127.0.0.1") || lower.starts_with("http://localhost")
}

pub fn mask_api_key(key: &str) -> String {
    let clean = key.trim();
    if clean.is_empty() {
        return String::new();
    }
    if clean.is_ascii() {
        if clean.len() <= 10 {
            return "••••••••".to_string();
        }
        return format!("{}••••{}", &clean[..6], &clean[clean.len() - 4..]);
    }
    let chars: Vec<char> = clean.chars().collect();
    if chars.len() <= 10 {
        return "••••••••".to_string();
    }
    let prefix: String = chars.iter().take(6).collect();
    let suffix: String = chars[chars.len() - 4..].iter().collect();
    format!("{prefix}••••{suffix}")
}

impl RuntimeLlmState {
    pub fn from_config(cfg: &AppConfig) -> Self {
        let mut providers = HashMap::new();
        providers.insert(
            "anthropic".to_string(),
            ProviderEntry {
                api_key: cfg.anthropic_api_key.clone(),
                base_url: cfg.anthropic_base_url.clone(),
                default_model: "claude-haiku-5-5".to_string(),
            },
        );
        providers.insert(
            "opencode".to_string(),
            ProviderEntry {
                api_key: cfg.opencode_api_key.clone(),
                base_url: cfg.opencode_base_url.clone(),
                default_model: "opencode/gpt-5-5".to_string(),
            },
        );
        providers.insert(
            "openai".to_string(),
            ProviderEntry {
                api_key: cfg.openai_api_key.clone(),
                base_url: cfg.openai_base_url.clone(),
                default_model: "gpt-4o-mini".to_string(),
            },
        );
        providers.insert(
            "gemini".to_string(),
            ProviderEntry {
                api_key: cfg.gemini_api_key.clone(),
                base_url: "https://generativelanguage.googleapis.com/v1beta".to_string(),
                default_model: "gemini-2.5-flash".to_string(),
            },
        );
        providers.insert(
            "heuristic".to_string(),
            ProviderEntry {
                api_key: String::new(),
                base_url: String::new(),
                default_model: "meko-context-hybrid-v1".to_string(),
            },
        );

        let active_provider = normalize_provider_id(&cfg.llm_provider)
            .unwrap_or("heuristic")
            .to_string();
        let active_model = if cfg.llm_model.trim().is_empty() {
            default_model_for(&active_provider).to_string()
        } else {
            cfg.llm_model.trim().to_string()
        };

        Self {
            active_provider,
            active_model,
            providers,
        }
    }

    pub fn is_provider_ready(&self, provider: &str) -> bool {
        if provider == "heuristic" {
            return false;
        }
        let Some(entry) = self.providers.get(provider) else {
            return false;
        };
        if !entry.api_key.trim().is_empty() {
            return true;
        }
        provider == "opencode" && is_local_endpoint(&entry.base_url)
    }

    pub fn resolved_target(
        &self,
        override_provider: Option<&str>,
        override_model: Option<&str>,
    ) -> (String, String, String, String) {
        let provider = override_provider
            .and_then(normalize_provider_id)
            .map(str::to_string)
            .unwrap_or_else(|| self.active_provider.clone());

        let entry = self.providers.get(&provider);
        let model = override_model
            .map(str::trim)
            .filter(|m| !m.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| {
                if provider == self.active_provider && !self.active_model.trim().is_empty() {
                    self.active_model.clone()
                } else {
                    entry
                        .map(|e| e.default_model.clone())
                        .unwrap_or_else(|| default_model_for(&provider).to_string())
                }
            });

        let api_key = entry.map(|e| e.api_key.clone()).unwrap_or_default();
        let base_url = entry.map(|e| e.base_url.clone()).unwrap_or_default();
        (provider, model, api_key, base_url)
    }

    pub fn resolve_target(
        &self,
        override_provider: Option<&str>,
        override_model: Option<&str>,
    ) -> ResolvedLlmTarget {
        let (provider, model, api_key, base_url) =
            self.resolved_target(override_provider, override_model);
        ResolvedLlmTarget {
            provider,
            model,
            api_key,
            base_url,
        }
    }

    pub fn to_public_status(
        &self,
        admin_auth_required: bool,
        local_endpoints_allowed: bool,
    ) -> PublicLlmStatus {
        let providers = SUPPORTED_PROVIDERS
            .iter()
            .map(|id| {
                let entry = self.providers.get(*id);
                let key = entry.map(|e| e.api_key.as_str()).unwrap_or("");
                let base_url = entry.map(|e| e.base_url.clone()).unwrap_or_default();
                let configured = self.is_provider_ready(id);
                PublicProviderInfo {
                    id: (*id).to_string(),
                    label: provider_display_label(id).to_string(),
                    configured,
                    key_hint: mask_api_key(key),
                    base_url,
                    default_model: default_model_for(id).to_string(),
                    preset_models: preset_models_for(id),
                }
            })
            .collect();

        PublicLlmStatus {
            active_provider: self.active_provider.clone(),
            active_model: self.active_model.clone(),
            llm_enabled: self.is_provider_ready(&self.active_provider),
            admin_auth_required,
            local_endpoints_allowed,
            providers,
        }
    }
}

pub async fn generate_completion_for_target(
    http: &Client,
    target: &ResolvedLlmTarget,
    system_prompt: Option<&str>,
    messages: &[LlmMessage],
    max_tokens: u32,
    temperature: f32,
) -> Result<LlmCompletion, String> {
    let params = ProviderCallParams {
        provider: &target.provider,
        base_url: &target.base_url,
        api_key: &target.api_key,
        model: &target.model,
        system_prompt,
        messages,
        max_tokens,
        temperature,
    };

    match target.provider.as_str() {
        "heuristic" => Err("Active LLM provider is set to heuristic (offline mode)".to_string()),
        "anthropic" => call_anthropic(http, &params).await,
        "openai" | "opencode" => call_openai_compatible(http, &params).await,
        "gemini" => call_gemini(http, &params).await,
        other => Err(format!("Unsupported provider: {other}")),
    }
}

struct ProviderCallParams<'a> {
    provider: &'a str,
    base_url: &'a str,
    api_key: &'a str,
    model: &'a str,
    system_prompt: Option<&'a str>,
    messages: &'a [LlmMessage],
    max_tokens: u32,
    temperature: f32,
}

async fn call_openai_compatible(
    http: &Client,
    p: &ProviderCallParams<'_>,
) -> Result<LlmCompletion, String> {
    if p.api_key.trim().is_empty() && !(p.provider == "opencode" && is_local_endpoint(p.base_url)) {
        return Err(format!("Missing API key for provider '{}'", p.provider));
    }

    let endpoint = format!("{}/chat/completions", p.base_url.trim_end_matches('/'));
    let mut api_msgs: Vec<Value> = Vec::with_capacity(p.messages.len() + 1);
    if let Some(sys) = p.system_prompt.map(str::trim).filter(|s| !s.is_empty()) {
        api_msgs.push(json!({ "role": "system", "content": sys }));
    }
    for m in p.messages {
        api_msgs.push(json!({ "role": m.role, "content": m.content }));
    }

    let mut req = http.post(&endpoint).json(&json!({
        "model": p.model,
        "messages": api_msgs,
        "max_tokens": p.max_tokens,
        "temperature": p.temperature,
    }));
    if !p.api_key.trim().is_empty() {
        req = req.bearer_auth(p.api_key.trim());
    }

    let resp = req
        .send()
        .await
        .map_err(|e| format!("{} HTTP error: {e}", p.provider))?;
    let status = resp.status();
    let body: Value = resp
        .json()
        .await
        .map_err(|e| format!("{} JSON decode error: {e}", p.provider))?;
    if !status.is_success() {
        return Err(format!("{} API returned {status}: {body}", p.provider));
    }

    let text = body["choices"][0]["message"]["content"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| format!("{} response missing choices[0].message.content", p.provider))?
        .to_string();

    let in_tok = body["usage"]["prompt_tokens"].as_i64().unwrap_or(140) as i32;
    let out_tok = body["usage"]["completion_tokens"].as_i64().unwrap_or(70) as i32;

    Ok(LlmCompletion {
        text,
        input_tokens: in_tok,
        output_tokens: out_tok,
        provider: p.provider.to_string(),
        model: p.model.to_string(),
    })
}

async fn call_anthropic(
    http: &Client,
    p: &ProviderCallParams<'_>,
) -> Result<LlmCompletion, String> {
    if p.api_key.trim().is_empty() {
        return Err("Missing ANTHROPIC_API_KEY for Claude".to_string());
    }
    let endpoint = format!("{}/messages", p.base_url.trim_end_matches('/'));
    let msg_json: Vec<Value> = p
        .messages
        .iter()
        .map(|m| json!({ "role": m.role, "content": m.content }))
        .collect();

    let mut payload = json!({
        "model": p.model,
        "max_tokens": p.max_tokens,
        "thinking": { "type": "disabled" },
        "messages": msg_json,
    });
    if let Some(sys) = p.system_prompt.map(str::trim).filter(|s| !s.is_empty()) {
        payload["system"] = json!(sys);
    }

    let resp = http
        .post(&endpoint)
        .header("x-api-key", p.api_key.trim())
        .header("anthropic-version", "2023-06-01")
        .json(&payload)
        .send()
        .await
        .map_err(|e| format!("Anthropic HTTP error: {e}"))?;

    let status = resp.status();
    let body: Value = resp
        .json()
        .await
        .map_err(|e| format!("Anthropic JSON decode error: {e}"))?;
    if !status.is_success() {
        return Err(format!("Anthropic API returned {status}: {body}"));
    }

    let text = body
        .get("content")
        .and_then(|c| c.as_array())
        .and_then(|arr| {
            arr.iter()
                .find(|b| b.get("type").and_then(|t| t.as_str()) == Some("text"))
                .or_else(|| arr.first())
        })
        .and_then(|b| b.get("text"))
        .and_then(|t| t.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "Anthropic response missing text content".to_string())?
        .to_string();

    let in_tok = body["usage"]["input_tokens"].as_i64().unwrap_or(140) as i32;
    let out_tok = body["usage"]["output_tokens"].as_i64().unwrap_or(70) as i32;

    Ok(LlmCompletion {
        text,
        input_tokens: in_tok,
        output_tokens: out_tok,
        provider: "anthropic".to_string(),
        model: p.model.to_string(),
    })
}

async fn call_gemini(
    http: &Client,
    p: &ProviderCallParams<'_>,
) -> Result<LlmCompletion, String> {
    if p.api_key.trim().is_empty() {
        return Err("Missing GEMINI_API_KEY".to_string());
    }
    let endpoint = format!(
        "{}/models/{}:generateContent?key={}",
        p.base_url.trim_end_matches('/'),
        p.model,
        p.api_key.trim()
    );
    let contents: Vec<Value> = p
        .messages
        .iter()
        .map(|m| {
            json!({
                "role": if m.role == "assistant" { "model" } else { "user" },
                "parts": [{ "text": m.content }],
            })
        })
        .collect();

    let mut payload = json!({
        "contents": contents,
        "generationConfig": {
            "maxOutputTokens": p.max_tokens,
            "temperature": p.temperature,
        }
    });
    if let Some(sys) = p.system_prompt.map(str::trim).filter(|s| !s.is_empty()) {
        payload["systemInstruction"] = json!({ "parts": [{ "text": sys }] });
    }

    let resp = http
        .post(&endpoint)
        .json(&payload)
        .send()
        .await
        .map_err(|e| format!("Gemini HTTP error: {e}"))?;
    let status = resp.status();
    let body: Value = resp
        .json()
        .await
        .map_err(|e| format!("Gemini JSON decode error: {e}"))?;
    if !status.is_success() {
        return Err(format!("Gemini API returned {status}: {body}"));
    }

    let text = body["candidates"][0]["content"]["parts"][0]["text"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "Gemini response missing candidate text".to_string())?
        .to_string();

    let in_tok = body["usageMetadata"]["promptTokenCount"]
        .as_i64()
        .unwrap_or(140) as i32;
    let out_tok = body["usageMetadata"]["candidatesTokenCount"]
        .as_i64()
        .unwrap_or(70) as i32;

    Ok(LlmCompletion {
        text,
        input_tokens: in_tok,
        output_tokens: out_tok,
        provider: "gemini".to_string(),
        model: p.model.to_string(),
    })
}

pub async fn ping_provider(
    http: &Client,
    provider: &str,
    model: &str,
    api_key: &str,
    base_url: &str,
) -> (bool, i32, Option<String>, Option<String>) {
    let t0 = Instant::now();
    let msg = vec![LlmMessage {
        role: "user".to_string(),
        content: "Reply with exactly OK.".to_string(),
    }];
    let params = ProviderCallParams {
        provider,
        base_url,
        api_key,
        model,
        system_prompt: None,
        messages: &msg,
        max_tokens: 16,
        temperature: 0.0,
    };

    let res = match provider {
        "anthropic" => call_anthropic(http, &params).await,
        "openai" | "opencode" => call_openai_compatible(http, &params).await,
        "gemini" => call_gemini(http, &params).await,
        "heuristic" => Ok(LlmCompletion {
            text: "OK (Deterministic Heuristic Mode)".to_string(),
            input_tokens: 0,
            output_tokens: 0,
            provider: "heuristic".to_string(),
            model: "meko-context-hybrid-v1".to_string(),
        }),
        other => Err(format!("Unsupported provider: {other}")),
    };

    let ms = t0.elapsed().as_millis().max(1) as i32;
    match res {
        Ok(c) => (true, ms, Some(c.text), None),
        Err(err) => (false, ms, None, Some(err)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn validate_base_url(raw: &str) -> Result<String, &'static str> {
        validate_base_url_with_policy(raw, true)
    }

    #[test]
    fn normalizes_claude_opencode_openai_aliases() {
        assert_eq!(normalize_provider_id("claude"), Some("anthropic"));
        assert_eq!(normalize_provider_id("OpenCode-Zen"), Some("opencode"));
        assert_eq!(normalize_provider_id("openai"), Some("openai"));
        assert_eq!(normalize_provider_id("unknown"), None);
    }

    #[test]
    fn masks_api_keys_safely() {
        assert_eq!(mask_api_key(""), "");
        assert_eq!(mask_api_key("short"), "••••••••");
        assert_eq!(
            mask_api_key("sk-ant-1234567890abcdef"),
            "sk-ant••••cdef"
        );
    }

    #[test]
    fn validates_base_urls_against_ssrf_and_bad_schemes() {
        assert!(validate_base_url("https://opencode.ai/zen/v1").is_ok());
        assert!(validate_base_url("http://127.0.0.1:4096").is_ok());
        assert!(validate_base_url("http://localhost:4096/v1").is_ok());
        assert!(validate_base_url("http://169.254.169.254/latest").is_err());
        assert!(validate_base_url("https://10.0.0.5/v1").is_err());
        assert!(validate_base_url("https://172.16.0.10/v1").is_err());
        assert!(validate_base_url("https://192.168.1.1/v1").is_err());
        assert!(validate_base_url("https://0.0.0.0/v1").is_err());
        assert!(validate_base_url("https://[::1]:4096/v1").is_err());
        assert!(validate_base_url("http://evil.example.com").is_err());
        assert!(validate_base_url("file:///etc/passwd").is_err());
        assert!(validate_base_url_with_policy("http://127.0.0.1:4096", false).is_err());
    }
}
