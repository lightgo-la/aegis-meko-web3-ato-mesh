use std::env;

#[derive(Clone, Debug)]
pub struct AppConfig {
    pub meko_api_key: String,
    pub meko_api_base_url: String,
    pub meko_mcp_url: String,
    pub signal_datapack_id: String,
    pub pattern_datapack_id: String,
    pub database_url: String,
    pub llm_provider: String,
    pub llm_model: String,
    pub anthropic_api_key: String,
    pub anthropic_base_url: String,
    pub openai_api_key: String,
    pub openai_base_url: String,
    pub opencode_api_key: String,
    pub opencode_base_url: String,
    pub gemini_api_key: String,
    pub admin_api_key: String,
    pub allowed_origins: String,
    pub allow_local_llm_endpoints: bool,
    pub host: String,
    pub port: u16,
}

impl AppConfig {
    pub fn from_env() -> anyhow::Result<Self> {
        let _ = dotenvy::dotenv();
        let _ = dotenvy::from_filename("../.env");

        let explicit_key = env::var("LLM_API_KEY")
            .unwrap_or_default()
            .trim()
            .to_string();
        let anthropic_env = env::var("ANTHROPIC_API_KEY")
            .unwrap_or_default()
            .trim()
            .to_string();
        let openai_env = env::var("OPENAI_API_KEY")
            .unwrap_or_default()
            .trim()
            .to_string();
        let opencode_env = env::var("OPENCODE_API_KEY")
            .or_else(|_| env::var("OPENCODE_ZEN_API_KEY"))
            .unwrap_or_default()
            .trim()
            .to_string();
        let gemini_env = env::var("GEMINI_API_KEY")
            .or_else(|_| env::var("GOOGLE_API_KEY"))
            .unwrap_or_default()
            .trim()
            .to_string();

        let raw_llm_provider = env::var("LLM_PROVIDER").unwrap_or_else(|_| {
            if !anthropic_env.is_empty() {
                "anthropic".to_string()
            } else if !opencode_env.is_empty() {
                "opencode".to_string()
            } else if !openai_env.is_empty() {
                "openai".to_string()
            } else if !gemini_env.is_empty() {
                "gemini".to_string()
            } else {
                "heuristic".to_string()
            }
        });
        let llm_provider = crate::llm::normalize_provider_id(&raw_llm_provider)
            .unwrap_or("heuristic")
            .to_string();

        let anthropic_api_key = if !anthropic_env.is_empty() {
            anthropic_env
        } else if llm_provider == "anthropic" {
            explicit_key.clone()
        } else {
            String::new()
        };

        let openai_api_key = if !openai_env.is_empty() {
            openai_env
        } else if llm_provider == "openai" {
            explicit_key.clone()
        } else {
            String::new()
        };

        let opencode_api_key = if !opencode_env.is_empty() {
            opencode_env
        } else if llm_provider == "opencode" {
            explicit_key.clone()
        } else {
            String::new()
        };

        let gemini_api_key = if !gemini_env.is_empty() {
            gemini_env
        } else if llm_provider == "gemini" {
            explicit_key.clone()
        } else {
            String::new()
        };

        let admin_api_key = env::var("ADMIN_API_KEY")
            .unwrap_or_default()
            .trim()
            .to_string();
        let allowed_origins = env::var("ALLOWED_ORIGINS")
            .unwrap_or_default()
            .trim()
            .to_string();
        let allow_local_llm_endpoints = match env::var("ALLOW_LOCAL_LLM_ENDPOINTS") {
            Ok(v) => matches!(
                v.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "yes" | "on"
            ),
            Err(_) => env::var("RENDER").is_err() && admin_api_key.is_empty(),
        };

        Ok(Self {
            meko_api_key: env::var("MEKO_API_KEY")?,
            meko_api_base_url: env::var("MEKO_API_BASE_URL")
                .unwrap_or_else(|_| "https://api.mekodata.ai".to_string()),
            meko_mcp_url: env::var("MEKO_MCP_URL")
                .unwrap_or_else(|_| "https://mcp.mekodata.ai/mcp".to_string()),
            signal_datapack_id: env::var("MEKO_SIGNAL_DATAPACK_ID")?,
            pattern_datapack_id: env::var("MEKO_PATTERN_DATAPACK_ID")?,
            database_url: env::var("DATABASE_URL")?,
            llm_provider,
            llm_model: env::var("LLM_MODEL").unwrap_or_default(),
            anthropic_api_key,
            anthropic_base_url: env::var("ANTHROPIC_BASE_URL")
                .unwrap_or_else(|_| "https://api.anthropic.com/v1".to_string()),
            openai_api_key,
            openai_base_url: env::var("OPENAI_BASE_URL")
                .unwrap_or_else(|_| "https://api.openai.com/v1".to_string()),
            opencode_api_key,
            opencode_base_url: env::var("OPENCODE_BASE_URL")
                .unwrap_or_else(|_| "https://opencode.ai/zen/v1".to_string()),
            gemini_api_key,
            admin_api_key,
            allowed_origins,
            allow_local_llm_endpoints,
            host: env::var("BACKEND_HOST").unwrap_or_else(|_| "0.0.0.0".to_string()),
            port: env::var("PORT")
                .or_else(|_| env::var("BACKEND_PORT"))
                .ok()
                .and_then(|s| s.parse::<u16>().ok())
                .unwrap_or(8080),
        })
    }
}
