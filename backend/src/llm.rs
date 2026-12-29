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
    pub allow_local_endpoints: bool,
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
    (ip.is_loopback() && ip != std::net::Ipv4Addr::new(127, 0, 0, 1))
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_multicast()
        || ip.is_broadcast()
        || ip.is_documentation()
        || a == 0
        || a >= 240
        || (a == 100 && (64..=127).contains(&b))
        || (a == 198 && (18..=19).contains(&b))
}

fn is_disallowed_ipv6(ip6: std::net::Ipv6Addr) -> bool {
    if ip6.is_loopback() || ip6.is_unspecified() || ip6.is_multicast() {
        return true;
    }
    let segs = ip6.segments();
    let seg0 = segs[0];
    if (seg0 & 0xfe00) == 0xfc00
        || (seg0 & 0xffc0) == 0xfe80
        || (seg0 & 0xffc0) == 0xfec0
        || (seg0 == 0x2001 && matches!(segs[1], 0x0000 | 0x0002 | 0x0db8))
    {
        return true;
    }
    if let Some(mapped) = ip6.to_ipv4_mapped() {
        return mapped.is_loopback() || is_disallowed_ipv4(mapped);
    }
    // IPv4-compatible IPv6 (::a.b.c.d)
    if segs[0..6] == [0, 0, 0, 0, 0, 0] {
        let compat = std::net::Ipv4Addr::new(
            (segs[6] >> 8) as u8,
            (segs[6] & 0xff) as u8,
            (segs[7] >> 8) as u8,
            (segs[7] & 0xff) as u8,
        );
        return compat.is_loopback() || is_disallowed_ipv4(compat);
    }
    // NAT64 (64:ff9b::/96 and 64:ff9b:1::/48)
    if seg0 == 0x0064
        && segs[1] == 0xff9b
        && (segs[2..6] == [0, 0, 0, 0] || segs[2] == 0x0001)
    {
        let embedded = std::net::Ipv4Addr::new(
            (segs[6] >> 8) as u8,
            (segs[6] & 0xff) as u8,
            (segs[7] >> 8) as u8,
            (segs[7] & 0xff) as u8,
        );
        return embedded.is_loopback() || is_disallowed_ipv4(embedded);
    }
    // 6to4 (2002::/16)
    if seg0 == 0x2002 {
        let embedded = std::net::Ipv4Addr::new(
            (segs[1] >> 8) as u8,
            (segs[1] & 0xff) as u8,
            (segs[2] >> 8) as u8,
            (segs[2] & 0xff) as u8,
        );
        return embedded.is_loopback() || is_disallowed_ipv4(embedded);
    }
    false
}

fn is_private_or_metadata_host(host: &str) -> bool {
    let raw_trimmed = host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    let h = raw_trimmed
        .split('%')
        .next()
        .unwrap_or(&raw_trimmed);
    if h.is_empty()
        || raw_trimmed.contains('%')
        || h.contains("169.254.")
        || h.contains("metadata.google.internal")
        || h.ends_with(".internal")
        || h.ends_with(".local")
        || h.ends_with(".localhost")
        || (h == "localhost" && host.ends_with('.'))
        || h == "::"
        || h == "::1"
        || h.starts_with("fe80:")
    {
        return true;
    }

    if let Ok(ip4) = h.parse::<std::net::Ipv4Addr>() {
        return is_disallowed_ipv4(ip4);
    }
    if let Ok(ip6) = h.parse::<std::net::Ipv6Addr>() {
        return is_disallowed_ipv6(ip6);
    }
    false
}

pub fn default_base_url_for(provider: &str) -> &'static str {
    match provider {
        "anthropic" => "https://api.anthropic.com/v1",
        "opencode" => "https://opencode.ai/zen/v1",
        "openai" => "https://api.openai.com/v1",
        "gemini" => "https://generativelanguage.googleapis.com/v1beta",
        _ => "",
    }
}

pub fn same_origin_host(url_a: &str, url_b: &str) -> bool {
    let (Ok(a), Ok(b)) = (reqwest::Url::parse(url_a.trim()), reqwest::Url::parse(url_b.trim())) else {
        return false;
    };
    a.scheme() == b.scheme()
        && a.host_str() == b.host_str()
        && a.port_or_known_default() == b.port_or_known_default()
}

pub fn validate_model_id(raw: &str) -> Result<String, &'static str> {
    let clean = raw.trim();
    if clean.is_empty() {
        return Err("Model identifier cannot be empty");
    }
    if clean.len() > 128 {
        return Err("Model identifier exceeds maximum length (128)");
    }
    if clean.contains("..")
        || clean.starts_with('/')
        || clean.ends_with('/')
        || !clean
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ':' | '/'))
    {
        return Err("Model identifier contains invalid or unsafe characters");
    }
    Ok(clean.to_string())
}

fn clamp_token_count(raw: Option<i64>, default_val: i32) -> i32 {
    raw.unwrap_or(default_val as i64).clamp(0, 10_000_000) as i32
}

#[derive(Clone, Debug)]
pub struct ResolvedLlmTarget {
    pub provider: String,
    pub model: String,
    pub api_key: String,
    pub base_url: String,
    pub allow_local: bool,
}

impl ResolvedLlmTarget {
    pub fn is_ready(&self) -> bool {
        if self.provider == "heuristic" {
            return false;
        }
        if !self.api_key.trim().is_empty() {
            return true;
        }
        self.provider == "opencode" && self.allow_local && is_local_endpoint(&self.base_url)
    }
}

pub fn validate_base_url_with_policy(raw: &str, allow_local: bool) -> Result<String, &'static str> {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return Err("Base URL cannot be empty");
    }
    if trimmed.contains('\\') || trimmed.contains('@') {
        return Err("Base URL must not contain userinfo credentials (@) or backslashes");
    }

    let parsed = reqwest::Url::parse(trimmed)
        .map_err(|_| "Malformed Base URL")?;

    let scheme = parsed.scheme();
    if scheme != "https" && scheme != "http" {
        return Err("Base URL must use https:// (or http://localhost when enabled)");
    }
    if scheme == "http" && !allow_local {
        return Err("Only https:// endpoints are allowed when local endpoints are disabled");
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("Base URL must not include userinfo credentials");
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err("Base URL must not include query parameters or fragments");
    }

    if parsed.host().is_none() {
        return Err("Base URL is missing a valid host");
    }
    let host_str = parsed.host_str().unwrap_or("");
    if is_private_or_metadata_host(host_str) {
        return Err("Private network, link-local, or metadata endpoints are not allowed");
    }
    let is_loopback = host_str == "127.0.0.1" || host_str.eq_ignore_ascii_case("localhost");

    if scheme == "http" && !is_loopback {
        return Err("Plain HTTP is permitted only for http://localhost or http://127.0.0.1");
    }
    if is_loopback && !allow_local {
        return Err("Localhost endpoints are disabled on this cloud deployment");
    }
    Ok(trimmed.to_string())
}

fn is_official_provider_host(host: &str) -> bool {
    matches!(
        host.to_ascii_lowercase().as_str(),
        "api.anthropic.com"
            | "api.openai.com"
            | "generativelanguage.googleapis.com"
            | "opencode.ai"
    )
}

async fn resolve_and_pin_endpoint(
    http: &Client,
    endpoint_url: &str,
    allow_local: bool,
) -> Result<Client, String> {
    let parsed = reqwest::Url::parse(endpoint_url)
        .map_err(|_| "Malformed LLM endpoint URL".to_string())?;
    let host = parsed
        .host_str()
        .ok_or_else(|| "LLM endpoint missing host".to_string())?;
    if host == "127.0.0.1" || host.eq_ignore_ascii_case("localhost") {
        if !allow_local {
            return Err("Localhost LLM endpoints are disabled by server policy".to_string());
        }
        return Ok(http.clone());
    }
    if is_private_or_metadata_host(host) {
        return Err("Blocked private, loopback, or metadata LLM host".to_string());
    }
    let bare_host = host.trim_start_matches('[').trim_end_matches(']');
    if bare_host.parse::<std::net::Ipv4Addr>().is_ok()
        || bare_host.parse::<std::net::Ipv6Addr>().is_ok()
    {
        return Ok(http.clone());
    }

    let port = parsed.port_or_known_default().unwrap_or(443);
    let addrs: Vec<std::net::SocketAddr> = tokio::net::lookup_host((host, port))
        .await
        .map_err(|e| format!("DNS resolution failed for LLM host '{host}': {e}"))?
        .collect();
    if addrs.is_empty() {
        return Err(format!("LLM host '{host}' resolved to zero IP addresses"));
    }
    for sock in &addrs {
        match sock.ip() {
            std::net::IpAddr::V4(ip4) if ip4.is_loopback() || is_disallowed_ipv4(ip4) => {
                return Err(
                    "LLM hostname resolved to a disallowed private or loopback IP".to_string(),
                );
            }
            std::net::IpAddr::V6(ip6) if is_disallowed_ipv6(ip6) => {
                return Err(
                    "LLM hostname resolved to a disallowed private or loopback IPv6".to_string(),
                );
            }
            _ => {}
        }
    }

    if is_official_provider_host(host) {
        return Ok(http.clone());
    }

    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(std::time::Duration::from_secs(20))
        .connect_timeout(std::time::Duration::from_secs(8))
        .tcp_nodelay(true)
        .user_agent("aegis-meko-backend/1.0")
        .resolve_to_addrs(host, &addrs)
        .build()
        .map_err(|e| format!("Failed building DNS-pinned HTTP client: {e}"))
}

pub fn is_local_endpoint(base_url: &str) -> bool {
    let Ok(parsed) = reqwest::Url::parse(base_url.trim()) else {
        return false;
    };
    parsed.scheme() == "http"
        && matches!(parsed.host_str(), Some("127.0.0.1") | Some("localhost"))
        && parsed.username().is_empty()
        && parsed.password().is_none()
}

pub fn mask_api_key(key: &str) -> String {
    let clean = key.trim();
    if clean.is_empty() {
        return String::new();
    }
    if clean.is_ascii() {
        if clean.len() < 20 {
            return "••••••••".to_string();
        }
        return format!("{}••••{}", &clean[..6], &clean[clean.len() - 4..]);
    }
    let chars: Vec<char> = clean.chars().collect();
    if chars.len() < 20 {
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
            allow_local_endpoints: cfg.allow_local_llm_endpoints,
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
        provider == "opencode" && self.allow_local_endpoints && is_local_endpoint(&entry.base_url)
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
            allow_local: self.allow_local_endpoints,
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
                    default_model: entry
                        .map(|e| e.default_model.clone())
                        .filter(|m| !m.trim().is_empty())
                        .unwrap_or_else(|| default_model_for(id).to_string()),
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
        allow_local: target.allow_local,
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
    allow_local: bool,
}

async fn call_openai_compatible(
    http: &Client,
    p: &ProviderCallParams<'_>,
) -> Result<LlmCompletion, String> {
    let clean_model = validate_model_id(p.model).map_err(str::to_string)?;
    if p.api_key.trim().is_empty()
        && !(p.provider == "opencode" && p.allow_local && is_local_endpoint(p.base_url))
    {
        return Err(format!("Missing API key for provider '{}'", p.provider));
    }

    let endpoint = format!("{}/chat/completions", p.base_url.trim_end_matches('/'));
    let pinned_http = resolve_and_pin_endpoint(http, &endpoint, p.allow_local).await?;
    let mut api_msgs: Vec<Value> = Vec::with_capacity(p.messages.len() + 1);
    if let Some(sys) = p.system_prompt.map(str::trim).filter(|s| !s.is_empty()) {
        api_msgs.push(json!({ "role": "system", "content": sys }));
    }
    for m in p.messages {
        api_msgs.push(json!({ "role": m.role, "content": m.content }));
    }

    let mut req = pinned_http.post(&endpoint).json(&json!({
        "model": clean_model,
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

    let in_tok = clamp_token_count(body["usage"]["prompt_tokens"].as_i64(), 140);
    let out_tok = clamp_token_count(body["usage"]["completion_tokens"].as_i64(), 70);

    Ok(LlmCompletion {
        text,
        input_tokens: in_tok,
        output_tokens: out_tok,
        provider: p.provider.to_string(),
        model: clean_model,
    })
}

async fn call_anthropic(
    http: &Client,
    p: &ProviderCallParams<'_>,
) -> Result<LlmCompletion, String> {
    let clean_model = validate_model_id(p.model).map_err(str::to_string)?;
    if p.api_key.trim().is_empty() {
        return Err("Missing ANTHROPIC_API_KEY for Claude".to_string());
    }
    let endpoint = format!("{}/messages", p.base_url.trim_end_matches('/'));
    let pinned_http = resolve_and_pin_endpoint(http, &endpoint, p.allow_local).await?;
    let msg_json: Vec<Value> = p
        .messages
        .iter()
        .map(|m| json!({ "role": m.role, "content": m.content }))
        .collect();

    let mut payload = json!({
        "model": clean_model,
        "max_tokens": p.max_tokens,
        "temperature": p.temperature,
        "messages": msg_json,
    });
    if !clean_model.starts_with("claude-3-") {
        payload["thinking"] = json!({ "type": "disabled" });
    }
    if let Some(sys) = p.system_prompt.map(str::trim).filter(|s| !s.is_empty()) {
        payload["system"] = json!(sys);
    }

    let resp = pinned_http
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

    let in_tok = clamp_token_count(body["usage"]["input_tokens"].as_i64(), 140);
    let out_tok = clamp_token_count(body["usage"]["output_tokens"].as_i64(), 70);

    Ok(LlmCompletion {
        text,
        input_tokens: in_tok,
        output_tokens: out_tok,
        provider: "anthropic".to_string(),
        model: clean_model,
    })
}

fn extract_gemini_text(body: &Value) -> Option<String> {
    let parts = body
        .get("candidates")
        .and_then(|c| c.as_array())
        .and_then(|arr| arr.first())
        .and_then(|cand| cand.get("content"))
        .and_then(|content| content.get("parts"))
        .and_then(|p| p.as_array())?;

    let mut segments: Vec<&str> = Vec::new();
    for part in parts {
        if part.get("thought").and_then(|v| v.as_bool()) == Some(true) {
            continue;
        }
        if let Some(txt) = part.get("text").and_then(|v| v.as_str()).map(str::trim) {
            if !txt.is_empty() {
                segments.push(txt);
            }
        }
    }
    if segments.is_empty() {
        None
    } else {
        Some(segments.join("\n"))
    }
}

async fn call_gemini(
    http: &Client,
    p: &ProviderCallParams<'_>,
) -> Result<LlmCompletion, String> {
    let validated_model = validate_model_id(p.model).map_err(str::to_string)?;
    let model_slug = validated_model
        .strip_prefix("models/")
        .unwrap_or(&validated_model);
    if model_slug.is_empty() || model_slug.contains('/') {
        return Err("Invalid Gemini model identifier".to_string());
    }
    if p.api_key.trim().is_empty() {
        return Err("Missing GEMINI_API_KEY".to_string());
    }
    let endpoint = format!(
        "{}/models/{}:generateContent",
        p.base_url.trim_end_matches('/'),
        model_slug,
    );
    let pinned_http = resolve_and_pin_endpoint(http, &endpoint, p.allow_local).await?;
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

    let slug_lower = model_slug.to_ascii_lowercase();
    let is_thinking_capable = slug_lower.contains("2.5")
        || slug_lower.contains("thinking")
        || slug_lower.contains("pro");
    let effective_max_tokens = if is_thinking_capable {
        p.max_tokens.saturating_add(512)
    } else {
        p.max_tokens
    };
    let mut gen_cfg = json!({
        "maxOutputTokens": effective_max_tokens,
        "temperature": p.temperature,
    });
    if slug_lower.contains("2.5-flash") && p.max_tokens <= 256 {
        gen_cfg["thinkingConfig"] = json!({ "thinkingBudget": 0 });
    } else if is_thinking_capable && p.max_tokens <= 256 {
        gen_cfg["thinkingConfig"] = json!({ "thinkingBudget": 128 });
    }

    let mut payload = json!({
        "contents": contents,
        "generationConfig": gen_cfg,
    });
    if let Some(sys) = p.system_prompt.map(str::trim).filter(|s| !s.is_empty()) {
        payload["systemInstruction"] = json!({ "parts": [{ "text": sys }] });
    }

    let resp = pinned_http
        .post(&endpoint)
        .header("x-goog-api-key", p.api_key.trim())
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

    let text = extract_gemini_text(&body)
        .ok_or_else(|| "Gemini response missing candidate text".to_string())?;

    let in_tok = clamp_token_count(body["usageMetadata"]["promptTokenCount"].as_i64(), 140);
    let cand_tok = body["usageMetadata"]["candidatesTokenCount"].as_i64();
    let thought_tok = body["usageMetadata"]["thoughtsTokenCount"].as_i64().unwrap_or(0);
    let out_tok = clamp_token_count(cand_tok.map(|c| c.saturating_add(thought_tok)), 70);

    Ok(LlmCompletion {
        text,
        input_tokens: in_tok,
        output_tokens: out_tok,
        provider: "gemini".to_string(),
        model: model_slug.to_string(),
    })
}

pub async fn ping_provider(
    http: &Client,
    provider: &str,
    model: &str,
    api_key: &str,
    base_url: &str,
    allow_local: bool,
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
        allow_local,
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
        assert!(validate_base_url("https://api.openai.com@169.254.169.254/v1").is_err());
        assert!(validate_base_url("http://localhost@169.254.169.254/v1").is_err());
        assert!(validate_base_url("https://192.168.1.1\\v1").is_err());
        assert!(validate_base_url("http://127.0.0.2:4096/v1").is_err());
        assert!(validate_base_url("https://127.0.0.2:4096/v1").is_err());
        assert!(validate_model_id("gemini-2.5-flash").is_ok());
        assert!(validate_model_id("opencode/gpt-5-5").is_ok());
        assert!(validate_model_id("../v1beta/files?evil=1").is_err());
        assert!(validate_model_id("gemini-2.5-flash?key=leak").is_err());
        assert_eq!(mask_api_key("12345678901"), "••••••••");
        assert!(same_origin_host("https://api.openai.com/v1", "https://api.openai.com/v2"));
        assert!(!same_origin_host("https://api.openai.com/v1", "https://evil.example.com/v1"));

        // Public domains starting with "fc" or "fd" must NOT be falsely blocked as IPv6 ULA
        assert!(validate_base_url("https://fcloud.example.com/v1").is_ok());
        assert!(validate_base_url("https://fd-gateway.example.org/v1").is_ok());

        // IPv6 ULA, IPv4-compatible IPv6, NAT64, and 6to4 private/metadata addresses MUST be blocked
        assert!(validate_base_url("https://[fd12:3456:789a::1]/v1").is_err());
        assert!(validate_base_url("https://[fc00::1]/v1").is_err());
        assert!(validate_base_url("https://[::169.254.169.254]/v1").is_err());
        assert!(validate_base_url("https://[::127.0.0.1]/v1").is_err());
        assert!(validate_base_url("https://[64:ff9b::a9fe:a9fe]/v1").is_err());
        assert!(validate_base_url("https://[2002:0a00:0001::1]/v1").is_err());
        assert!(validate_base_url("https://0.42.42.42/v1").is_err());
        assert!(validate_base_url("https://240.0.0.1/v1").is_err());
        assert!(validate_base_url("https://[fec0::1]/v1").is_err());
        assert!(validate_base_url("https://[2001:0000:4136:e378:8000:63bf:3fff:fdd2]/v1").is_err());
        assert!(validate_base_url("https://[2001:2::1]/v1").is_err());
    }

    #[test]
    fn extracts_gemini_visible_text_skipping_thought_parts() {
        let with_thought = json!({
            "candidates": [{
                "content": {
                    "parts": [
                        { "thought": true, "text": "Internal reasoning step..." },
                        { "text": "OK" }
                    ]
                }
            }]
        });
        assert_eq!(extract_gemini_text(&with_thought).as_deref(), Some("OK"));

        let thought_only = json!({
            "candidates": [{
                "content": {
                    "parts": [
                        { "thought": true, "text": "Ran out of budget while thinking" }
                    ]
                }
            }]
        });
        assert!(extract_gemini_text(&thought_only).is_none());
    }
}
