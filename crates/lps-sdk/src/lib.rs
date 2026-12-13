#![forbid(unsafe_code)]
//! Blocking client for the LPS agent HTTP API. Keep returned credentials private:
//! the spawn response holds the agent's session token and capabilities.
use anyhow::{bail, Context, Result};
use serde_json::{json, Value};
use std::time::Duration;

/// An HTTP error with its status code, so callers can check denials exactly.
#[derive(Debug)]
pub struct ApiError {
    pub status: u16,
    pub body: String,
}
impl std::fmt::Display for ApiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "HTTP {}: {}", self.status, self.body)
    }
}
impl std::error::Error for ApiError {}

/// The status code of a failed call, if it failed at the HTTP level.
pub fn status_of(error: &anyhow::Error) -> Option<u16> {
    error.downcast_ref::<ApiError>().map(|e| e.status)
}

pub struct AgentClient {
    bootstrap_key: String,
    base_url: String,
    http: reqwest::blocking::Client,
}

impl AgentClient {
    /// Only loopback addresses are accepted, so credentials never leave the machine.
    pub fn new(bootstrap_key: &str, base_url: &str) -> Result<Self> {
        let base_url = base_url.trim_end_matches('/').to_owned();
        let host = base_url
            .strip_prefix("http://")
            .context("the agent API is plain HTTP on loopback")?;
        if !(host.starts_with("127.0.0.1:")
            || host.starts_with("[::1]:")
            || host.starts_with("localhost:"))
        {
            bail!(
                "refusing to send credentials to {base_url}: only loopback addresses are allowed"
            );
        }
        let http = reqwest::blocking::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(65))
            .build()?;
        Ok(AgentClient {
            bootstrap_key: bootstrap_key.trim().to_owned(),
            base_url,
            http,
        })
    }

    pub fn health(&self) -> Result<Value> {
        let response = self.http.get(format!("{}/healthz", self.base_url)).send()?;
        Ok(response.error_for_status()?.json()?)
    }

    fn post(&self, path: &str, body: Value, token: &str) -> Result<Value> {
        let response = self
            .http
            .post(format!("{}{path}", self.base_url))
            .bearer_auth(token)
            .json(&body)
            .send()?;
        let status = response.status();
        if !status.is_success() {
            return Err(ApiError {
                status: status.as_u16(),
                body: response.text().unwrap_or_default(),
            }
            .into());
        }
        Ok(response.json()?)
    }

    pub fn spawn(&self, capability: &str, spec: Value, budget: Value) -> Result<Value> {
        self.post(
            "/v1/agents",
            json!({"spec": spec, "budget": budget, "capability": capability}),
            &self.bootstrap_key.clone(),
        )
    }

    pub fn exit(&self, credentials: &Value, status: i32) -> Result<Value> {
        self.post(
            &format!("/v1/agents/{}/exit", agent_id(credentials)),
            json!({"status": status, "capability": credentials["exit_capability"]}),
            session(credentials),
        )
    }

    /// Calls a tool. The result's `result_json` is parsed into `result`.
    pub fn invoke(
        &self,
        credentials: &Value,
        tool: &str,
        args: Value,
        capability: &str,
        approval_id: &str,
    ) -> Result<Value> {
        self.invoke_as(
            agent_id(credentials),
            session(credentials),
            tool,
            args,
            capability,
            approval_id,
        )
    }

    /// Like `invoke`, with the agent id and session given separately, for tests
    /// that mix one agent's session with another's id.
    pub fn invoke_as(
        &self,
        agent: &str,
        session: &str,
        tool: &str,
        args: Value,
        capability: &str,
        approval_id: &str,
    ) -> Result<Value> {
        let mut response = self.post(
            "/v1/invoke",
            json!({"agent_id": agent, "tool": tool, "args_json": args.to_string(),
                   "capability": capability, "approval_id": approval_id}),
            session,
        )?;
        let result = response["result_json"].as_str().unwrap_or("{}").to_owned();
        response["result"] = serde_json::from_str(&result)?;
        Ok(response)
    }

    pub fn memory(
        &self,
        credentials: &Value,
        operation: &str,
        content: &str,
        label: &str,
        max_tokens: u64,
        snapshot_id: &str,
    ) -> Result<Value> {
        let response = self.post(
            "/v1/memory",
            json!({"agent_id": agent_id(credentials), "capability": credentials["local_capability"],
                   "operation": operation, "content": content, "label": label,
                   "max_tokens": max_tokens, "snapshot_id": snapshot_id}),
            session(credentials),
        )?;
        Ok(serde_json::from_str(
            response["result_json"].as_str().unwrap_or("null"),
        )?)
    }

    pub fn message(
        &self,
        credentials: &Value,
        operation: &str,
        target_id: &str,
        kind: &str,
        content: &str,
    ) -> Result<Value> {
        let response = self.post(
            "/v1/message",
            json!({"agent_id": agent_id(credentials), "capability": credentials["local_capability"],
                   "operation": operation, "target_id": target_id, "kind": kind, "content": content}),
            session(credentials),
        )?;
        Ok(serde_json::from_str(
            response["result_json"].as_str().unwrap_or("null"),
        )?)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn spawn_child(
        &self,
        credentials: &Value,
        spec: Value,
        budget: Value,
        tool: &str,
        resource: &str,
        delegated_capability: &str,
        approval_id: &str,
    ) -> Result<Value> {
        self.post(
            "/v1/children",
            json!({"agent_id": agent_id(credentials), "capability": credentials["local_capability"],
                   "spec": spec, "budget": budget, "tool": tool, "resource": resource,
                   "delegated_capability": delegated_capability, "approval_id": approval_id}),
            session(credentials),
        )
    }
}

pub fn agent_id(credentials: &Value) -> &str {
    credentials["agent"]["agent_id"]
        .as_str()
        .unwrap_or_default()
}
pub fn session(credentials: &Value) -> &str {
    credentials["session_token"].as_str().unwrap_or_default()
}

/// A spec with the mock provider and the given level (0 means the default, 7).
pub fn spec(name: &str, prompt: &str, context_window: u32, level: u32) -> Value {
    json!({"name": name, "provider": "mock", "model": "mock-v1", "prompt": prompt,
           "context_window": context_window, "level": level})
}
pub fn budget(tokens: u64, wall_time_ms: u64, tool_calls: u64) -> Value {
    json!({"tokens": tokens, "wall_time_ms": wall_time_ms, "tool_calls": tool_calls, "cost_microusd": 0})
}
