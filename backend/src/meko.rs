use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use anyhow::{anyhow, Context, Result};
use reqwest::Client;
use serde_json::{json, Value};

use crate::config::AppConfig;

pub struct MemoryWriteRequest<'a> {
    pub datapack_id: &'a str,
    pub conversation_id: &'a str,
    pub agent_id: &'a str,
    pub run_id: Option<&'a str>,
    pub text: &'a str,
    pub metadata: Value,
    pub promote_shared: bool,
}

struct MekoInner {
    api_key: String,
    api_base_url: String,
    mcp_url: String,
    req_seq: AtomicU64,
}

#[derive(Clone)]
pub struct MekoClient {
    http: Client,
    inner: Arc<MekoInner>,
    pub signal_datapack_id: String,
    pub pattern_datapack_id: String,
}

impl MekoClient {
    pub fn new(cfg: &AppConfig, http: Client) -> Self {
        Self {
            http,
            inner: Arc::new(MekoInner {
                api_key: cfg.meko_api_key.clone(),
                api_base_url: cfg.meko_api_base_url.trim_end_matches('/').to_string(),
                mcp_url: cfg.meko_mcp_url.clone(),
                req_seq: AtomicU64::new(1),
            }),
            signal_datapack_id: cfg.signal_datapack_id.clone(),
            pattern_datapack_id: cfg.pattern_datapack_id.clone(),
        }
    }

    pub async fn call_tool(&self, tool_name: &str, arguments: Value) -> Result<Value> {
        let req_id = self.inner.req_seq.fetch_add(1, Ordering::Relaxed);
        let payload = json!({
            "jsonrpc": "2.0",
            "id": req_id,
            "method": "tools/call",
            "params": {
                "name": tool_name,
                "arguments": arguments
            }
        });

        let resp = self
            .http
            .post(&self.inner.mcp_url)
            .bearer_auth(&self.inner.api_key)
            .header("Accept", "application/json, text/event-stream")
            .json(&payload)
            .send()
            .await
            .with_context(|| format!("Meko MCP HTTP error calling {tool_name}"))?;

        let status = resp.status();
        let is_sse = resp
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map(|ct| ct.to_ascii_lowercase().contains("text/event-stream"))
            .unwrap_or(false);
        let body = resp.text().await?;
        if !status.is_success() {
            return Err(anyhow!("Meko MCP {tool_name} returned {status}: {body}"));
        }

        let mut sse_frames: Vec<String> = Vec::new();
        if is_sse || body.trim_start().starts_with("event:") || body.trim_start().starts_with("data:") {
            let mut current_data: Vec<&str> = Vec::new();
            for line in body.lines() {
                let trimmed_cr = line.trim_end_matches('\r');
                if trimmed_cr.trim().is_empty() {
                    if !current_data.is_empty() {
                        sse_frames.push(current_data.join("\n"));
                        current_data.clear();
                    }
                    continue;
                }
                if let Some(rest) = trimmed_cr.strip_prefix("data:") {
                    let payload_part = rest.strip_prefix(' ').unwrap_or(rest);
                    if !payload_part.is_empty() {
                        current_data.push(payload_part);
                    }
                }
            }
            if !current_data.is_empty() {
                sse_frames.push(current_data.join("\n"));
            }
        }

        let mut parsed: Value = if !sse_frames.is_empty() {
            let chosen = sse_frames
                .iter()
                .rev()
                .find(|f| f.contains("\"result\"") || f.contains("\"error\""))
                .unwrap_or(&sse_frames[sse_frames.len() - 1]);
            serde_json::from_str(chosen)
                .with_context(|| format!("Failed to parse SSE JSON for {tool_name}: {chosen}"))?
        } else {
            serde_json::from_str(&body)
                .with_context(|| format!("Failed to parse JSON for {tool_name}: {body}"))?
        };

        if let Some(err) = parsed.get("error") {
            return Err(anyhow!("Meko MCP RPC error in {tool_name}: {err}"));
        }

        let result = parsed
            .get_mut("result")
            .map(Value::take)
            .unwrap_or(Value::Null);
        if let Some(text) = result
            .get("content")
            .and_then(|c| c.as_array())
            .and_then(|arr| arr.first())
            .and_then(|item| item.get("text"))
            .and_then(|t| t.as_str())
        {
            if let Ok(inner) = serde_json::from_str::<Value>(text) {
                return Ok(inner);
            }
            return Ok(Value::String(text.to_string()));
        }

        Ok(result)
    }

    pub async fn create_conversation(
        &self,
        datapack_id: &str,
        agent_id: &str,
        title: &str,
    ) -> Result<String> {
        let res = self
            .call_tool(
                "conversation_create",
                json!({
                    "datapack_id": datapack_id,
                    "agent_id": agent_id,
                    "title": title,
                }),
            )
            .await?;

        res.get("id")
            .or_else(|| res.get("conversation_id"))
            .and_then(|v| v.as_str())
            .map(|s| s.to_string())
            .ok_or_else(|| anyhow!("Missing conversation id in response: {res}"))
    }

    pub async fn add_message(
        &self,
        datapack_id: &str,
        conversation_id: &str,
        agent_id: &str,
        input: &str,
        output: &str,
        reasoning: &str,
    ) -> Result<Option<String>> {
        let res = self
            .call_tool(
                "conversation_add_message",
                json!({
                    "datapack_id": datapack_id,
                    "conversation_id": conversation_id,
                    "agent_id": agent_id,
                    "input": input,
                    "output": output,
                    "reasoning": reasoning,
                }),
            )
            .await?;

        Ok(res
            .get("message_id")
            .or_else(|| res.get("id"))
            .and_then(|v| v.as_str())
            .map(|s| s.to_string()))
    }

    pub async fn add_and_optionally_promote_memory(
        &self,
        req: MemoryWriteRequest<'_>,
    ) -> Result<Vec<String>> {
        let mut args = json!({
            "datapack_id": req.datapack_id,
            "conversation_id": req.conversation_id,
            "agent_id": req.agent_id,
            "text": req.text,
            "metadata": req.metadata.to_string(),
        });
        if let Some(rid) = req.run_id {
            args["run_id"] = json!(rid);
        }
        let res = self.call_tool("memory_add", args).await?;

        let mut ids = Vec::new();
        if let Some(arr) = res.get("results").and_then(|r| r.as_array()) {
            for item in arr {
                if let Some(id) = item.get("id").and_then(|v| v.as_str()) {
                    ids.push(id.to_string());
                }
            }
        } else if let Some(id) = res.get("id").and_then(|v| v.as_str()) {
            ids.push(id.to_string());
        }

        if req.promote_shared && !ids.is_empty() {
            self.call_tool(
                "memory_promote",
                json!({
                    "datapack_id": req.datapack_id,
                    "conversation_id": req.conversation_id,
                    "agent_id": req.agent_id,
                    "memory_ids": ids,
                }),
            )
            .await
            .context("Meko memory_promote failed")?;
        }

        Ok(ids)
    }

    pub async fn memory_get_all_for_run(
        &self,
        datapack_id: &str,
        conversation_id: &str,
        run_id: &str,
    ) -> Result<Value> {
        const PAGE_SIZE: usize = 100;
        const MAX_PAGES: i32 = 5;

        let first = self
            .call_tool(
                "memory_get_all",
                json!({
                    "datapack_id": datapack_id,
                    "conversation_id": conversation_id,
                    "run_id": run_id,
                    "page": 1,
                    "page_size": PAGE_SIZE,
                }),
            )
            .await?;

        let Some(first_arr) = first.get("memories").and_then(|m| m.as_array()) else {
            return Ok(first);
        };
        if first_arr.len() < PAGE_SIZE {
            return Ok(first);
        }

        let mut combined = first_arr.clone();
        for page in 2..=MAX_PAGES {
            let next = match self
                .call_tool(
                    "memory_get_all",
                    json!({
                        "datapack_id": datapack_id,
                        "conversation_id": conversation_id,
                        "run_id": run_id,
                        "page": page,
                        "page_size": PAGE_SIZE,
                    }),
                )
                .await
            {
                Ok(v) => v,
                Err(_) => break,
            };
            let Some(arr) = next.get("memories").and_then(|m| m.as_array()) else {
                break;
            };
            let count = arr.len();
            combined.extend(arr.iter().cloned());
            if count < PAGE_SIZE {
                break;
            }
        }

        let mut out = first;
        if let Some(obj) = out.as_object_mut() {
            obj.insert("memories".to_string(), Value::Array(combined));
        }
        Ok(out)
    }

    pub async fn context_search(
        &self,
        datapack_id: &str,
        conversation_id: &str,
        agent_id: Option<&str>,
        query: &str,
        limit: usize,
    ) -> Result<Value> {
        let mut args = json!({
            "datapack_id": datapack_id,
            "conversation_id": conversation_id,
            "query": query,
            "limit": limit,
        });
        if let Some(aid) = agent_id {
            args["agent_id"] = json!(aid);
        }
        self.call_tool("context_search", args).await
    }

    pub async fn knowledgebase_search(
        &self,
        datapack_id: &str,
        conversation_id: &str,
        agent_id: &str,
        query: &str,
        limit: usize,
    ) -> Result<Value> {
        self.call_tool(
            "knowledgebase_search",
            json!({
                "datapack_id": datapack_id,
                "conversation_id": conversation_id,
                "agent_id": agent_id,
                "query": query,
                "limit": limit,
            }),
        )
        .await
    }

    pub async fn track_token_usage(
        &self,
        datapack_id: &str,
        conversation_id: &str,
        agent_name: &str,
        input_tokens: i32,
        output_tokens: i32,
        model: &str,
    ) -> Result<Value> {
        self.call_tool(
            "track_token_usage",
            json!({
                "datapack_id": datapack_id,
                "conversation_id": conversation_id,
                "name": agent_name,
                "input_tokens": input_tokens,
                "output_tokens": output_tokens,
                "total_tokens": input_tokens.saturating_add(output_tokens),
                "model": model,
            }),
        )
        .await
    }

    pub async fn put_artifact(
        &self,
        datapack_id: &str,
        conversation_id: &str,
        agent_id: &str,
        filename: &str,
        content_base64: &str,
        content_type: &str,
    ) -> Result<Value> {
        self.call_tool(
            "artifact_put",
            json!({
                "datapack_id": datapack_id,
                "conversation_id": conversation_id,
                "agent_id": agent_id,
                "filename": filename,
                "content_base64": content_base64,
                "content_type": content_type,
            }),
        )
        .await
    }

    pub async fn selflearning_status(
        &self,
        datapack_id: &str,
        conversation_id: &str,
    ) -> Result<Value> {
        self.call_tool(
            "selflearning_status",
            json!({
                "datapack_id": datapack_id,
                "conversation_id": conversation_id,
            }),
        )
        .await
    }

    pub async fn selflearning_query_log(
        &self,
        datapack_id: &str,
        conversation_id: &str,
        page: i32,
    ) -> Result<Value> {
        self.call_tool(
            "selflearning_query_log",
            json!({
                "datapack_id": datapack_id,
                "conversation_id": conversation_id,
                "page": page,
            }),
        )
        .await
    }

    pub async fn selflearning_shortfalls(
        &self,
        datapack_id: &str,
        conversation_id: &str,
        todo_id: &str,
        page: i32,
    ) -> Result<Value> {
        self.call_tool(
            "selflearning_shortfalls",
            json!({
                "datapack_id": datapack_id,
                "conversation_id": conversation_id,
                "todo_id": todo_id,
                "page": page,
            }),
        )
        .await
    }

    pub async fn selflearning_verify(
        &self,
        datapack_id: &str,
        conversation_id: &str,
        log_id: &str,
    ) -> Result<Value> {
        self.call_tool(
            "selflearning_verify",
            json!({
                "datapack_id": datapack_id,
                "conversation_id": conversation_id,
                "log_id": log_id,
            }),
        )
        .await
    }

    pub async fn rest_get(&self, path: &str) -> Result<Value> {
        let url = format!("{}{}", self.inner.api_base_url, path);
        let resp = self
            .http
            .get(&url)
            .bearer_auth(&self.inner.api_key)
            .send()
            .await
            .with_context(|| format!("Meko REST GET failed: {url}"))?;
        let status = resp.status();
        let text = resp.text().await?;
        if !status.is_success() {
            tracing::warn!("Meko REST {url} -> {status}: {text}");
            return Err(anyhow!("Meko REST {url} -> {status}: {text}"));
        }
        Ok(serde_json::from_str(&text).unwrap_or(Value::String(text)))
    }
}
