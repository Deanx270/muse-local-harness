pub mod pricing;
pub mod tools;

use chrono::Utc;
use reqwest::Client;
use serde_json::{json, Value};

use crate::config::ReasoningEffort;
use crate::escalation::{generate_escalation_brief, should_escalate_3_strike};
use crate::graphify::maybe_update_graphify;
use crate::runner::{capture_git_diff, run_command_in_dir};
use crate::state::AppState;
use crate::tasks::TaskStatus;
use crate::worker::pricing::{compute_cost_usd, pricing_for_model, TokenUsageBreakdown};
use crate::worker::tools::{build_tool_schemas, execute_worker_tool, ToolOutcome, WORKER_SYSTEM_PROMPT};

/// Spawn the automated OpenAI-compatible worker loop in the background for `task_id`.
pub fn spawn_api_worker(state: AppState, task_id: String) {
    tokio::spawn(async move {
        run_api_worker(state, task_id).await;
    });
}

pub async fn run_api_worker(state: AppState, task_id: String) {
    let Some(task) = state.tasks.get(&task_id) else {
        return;
    };
    if task.status == TaskStatus::Escalated3Strike {
        return;
    }

    let cfg = state.config_snapshot();
    let api_key = state
        .secrets
        .read()
        .expect("secrets rwlock poisoned")
        .effective_worker_api_key();

    if api_key.is_none() && !cfg.worker.allow_no_key_local {
        let _ = state.tasks.update(&task_id, |rec| {
            rec.status = TaskStatus::Failed;
            rec.summary = Some(
                "No worker API key configured and allow_no_key_local is false.".to_string(),
            );
        });
        return;
    }

    let jail = state.fs_jail();
    let Ok(repo_dir) = jail.canonical_root(&task.root) else {
        let _ = state.tasks.update(&task_id, |rec| {
            rec.status = TaskStatus::Failed;
            rec.summary = Some(format!("Unknown or missing root '{}'", task.root));
        });
        return;
    };

    // Keep system prompt + tool definitions strictly static at the prefix for DeepSeek prefix caching.
    let include_graphify = cfg.graphify.enabled && is_graphify_on_path();
    let tool_schemas = build_tool_schemas(include_graphify);

    let mut initial_user = if let Some(ref orch_brief) = task.orchestrator_brief_md {
        format!(
            "ROLE: You are the Tier 2 Escalation Orchestrator.\n\
             Tier 1 (Muse AI) hit a hurdle and escalated this task to you.\n\
             Diagnose the blocker, inspect the existing git diff and failure logs, \
             and either update WORKER_NOTES.md / HANDOFF.md with a recovery plan for Muse \
             or apply a targeted unblock fix and run verification.\n\n\
             {orch_brief}"
        )
    } else {
        format!("Repository Root: {}\nTask Prompt:\n{}", task.root, task.prompt)
    };
    if task.orchestrator_brief_md.is_none() {
        if let Some(ref vc) = task.verify_command {
            if !vc.trim().is_empty() {
                initial_user.push_str(&format!("\nVerification Command: {vc}"));
            }
        }
    }

    let mut messages = vec![
        json!({ "role": "system", "content": WORKER_SYSTEM_PROMPT }),
        json!({ "role": "user", "content": initial_user }),
    ];

    let client = Client::new();
    let endpoint = format!("{}/chat/completions", cfg.worker.base_url.trim_end_matches('/'));

    let mut final_summary = None;
    let mut clarification = None;
    let mut aborted_error = None;

    for turn in 1..=task.max_turns {
        // Check kill switch before each turn
        if let Some(curr) = state.tasks.get(&task_id) {
            if curr.status == TaskStatus::Killed {
                return;
            }
            if curr.cost_usd >= task.max_cost_usd {
                aborted_error = Some(format!(
                    "Stopped: cost ${:.4} reached max_cost_usd (${:.4})",
                    curr.cost_usd, task.max_cost_usd
                ));
                break;
            }
        }

        let mut payload = json!({
            "model": cfg.worker.model,
            "messages": messages,
            "tools": tool_schemas,
            "tool_choice": "auto"
        });

        // DeepSeek Thinking Mode: explicitly send `disabled` + `"none"` when disabled
        // (omitting both defaults to thinking enabled at `high`), and never send `"off"` or
        // unsupported sampling parameters like `top_p` / `temperature`.
        match task.reasoning_effort {
            ReasoningEffort::None => {
                payload["thinking"] = json!({ "type": "disabled" });
                payload["reasoning_effort"] = json!("none");
            }
            ReasoningEffort::Low => {
                payload["thinking"] = json!({ "type": "enabled" });
                payload["reasoning_effort"] = json!("low");
            }
            ReasoningEffort::High => {
                payload["thinking"] = json!({ "type": "enabled" });
                payload["reasoning_effort"] = json!("high");
            }
            ReasoningEffort::Max => {
                payload["thinking"] = json!({ "type": "enabled" });
                payload["reasoning_effort"] = json!("max");
            }
        }

        let mut req_builder = client.post(&endpoint).json(&payload);
        if let Some(ref key) = api_key {
            req_builder = req_builder.bearer_auth(key);
        }

        let resp = match req_builder.send().await {
            Ok(r) => r,
            Err(e) => {
                aborted_error = Some(format!("Worker HTTP request failed: {e}"));
                break;
            }
        };

        let status = resp.status();
        let body_text = resp.text().await.unwrap_or_default();
        if !status.is_success() {
            aborted_error = Some(format!("Worker API error HTTP {status}: {body_text}"));
            break;
        }

        let resp_json: Value = match serde_json::from_str(&body_text) {
            Ok(v) => v,
            Err(e) => {
                aborted_error = Some(format!("Failed to parse worker API JSON: {e}"));
                break;
            }
        };

        let usage = resp_json
            .get("usage")
            .map(TokenUsageBreakdown::from_api_usage)
            .unwrap_or_default();
        let active_pricing = pricing_for_model(&cfg.worker.model, &cfg.worker.pricing);
        let turn_cost = compute_cost_usd(&active_pricing, &usage, Utc::now());

        let updated_task = state.tasks.update(&task_id, |rec| {
            rec.turns_used = turn;
            rec.prompt_tokens += usage.prompt_tokens;
            rec.cache_hit_tokens += usage.prompt_cache_hit_tokens;
            rec.cache_miss_tokens += usage.prompt_cache_miss_tokens;
            rec.completion_tokens += usage.completion_tokens;
            rec.cost_usd += turn_cost;
        });

        state.audit.log(
            "worker_api_call",
            "worker",
            "api-worker",
            "ok",
            json!({
                "task_id": task_id,
                "turn": turn,
                "model": cfg.worker.model,
                "prompt_tokens": usage.prompt_tokens,
                "cache_hit_tokens": usage.prompt_cache_hit_tokens,
                "cache_miss_tokens": usage.prompt_cache_miss_tokens,
                "completion_tokens": usage.completion_tokens,
                "turn_cost_usd": turn_cost,
            }),
        );

        let current_cost = updated_task.map(|t| t.cost_usd).unwrap_or(0.0);
        if current_cost >= task.max_cost_usd {
            aborted_error = Some(format!(
                "Hard stop: cumulative cost ${current_cost:.4} reached max_cost_usd (${:.4})",
                task.max_cost_usd
            ));
            break;
        }

        let Some(choice_msg) = resp_json
            .get("choices")
            .and_then(|c| c.as_array())
            .and_then(|arr| arr.first())
            .and_then(|c| c.get("message"))
            .cloned()
        else {
            aborted_error = Some("Worker API response missing choices[0].message".to_string());
            break;
        };

        let tool_calls = choice_msg
            .get("tool_calls")
            .and_then(|tc| tc.as_array())
            .cloned()
            .unwrap_or_default();

        messages.push(build_assistant_history_message(&choice_msg));

        if tool_calls.is_empty() {
            final_summary = choice_msg
                .get("content")
                .and_then(|c| c.as_str())
                .map(|s| s.to_string())
                .or_else(|| Some("Worker finished without extra summary.".to_string()));
            break;
        }

        for tc in tool_calls {
            if state
                .tasks
                .get(&task_id)
                .is_some_and(|t| t.status == TaskStatus::Killed)
            {
                return;
            }
            let tc_id = tc
                .get("id")
                .and_then(|v| v.as_str())
                .unwrap_or("call_0")
                .to_string();
            let func_name = tc
                .pointer("/function/name")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let args_raw = tc
                .pointer("/function/arguments")
                .and_then(|v| v.as_str())
                .unwrap_or("{}");
            let args_val: Value = serde_json::from_str(args_raw).unwrap_or_else(|_| json!({}));

            match execute_worker_tool(
                &state,
                &task_id,
                &task.root,
                current_cost,
                func_name,
                &args_val,
            )
            .await
            {
                Ok(ToolOutcome::Output(out)) => {
                    messages.push(json!({
                        "role": "tool",
                        "tool_call_id": tc_id,
                        "content": out,
                    }));
                }
                Ok(ToolOutcome::ClarificationRequested(q)) => {
                    clarification = Some(q);
                    break;
                }
                Err(e) => {
                    messages.push(json!({
                        "role": "tool",
                        "tool_call_id": tc_id,
                        "content": format!("Tool error: {e}"),
                    }));
                }
            }
        }

        if clarification.is_some() {
            break;
        }

        if turn == task.max_turns && final_summary.is_none() {
            aborted_error = Some(format!(
                "Hard stop: reached max_turns ({})",
                task.max_turns
            ));
        }
    }

    if let Some(question) = clarification {
        let _ = state.tasks.update(&task_id, |rec| {
            rec.status = TaskStatus::NeedsClarification;
            rec.clarification_question = Some(question.clone());
            rec.summary = Some(format!("Worker needs clarification: {question}"));
        });
        return;
    }

    // Run optional post-edit verification command and capture git diff
    let mut verify_ok = true;
    let mut verify_output = None;
    if aborted_error.is_none() {
        if let Some(ref vc) = task.verify_command {
            if !vc.trim().is_empty() {
                if let Ok(out) = run_command_in_dir(
                    &repo_dir,
                    vc,
                    cfg.command_timeout_secs,
                    cfg.limits.max_output_tail_lines,
                    Some(&state.active_job),
                )
                .await
                {
                    verify_ok = out.succeeded();
                    verify_output = Some(format!(
                        "command: {}\nexit_code: {:?}\ntimed_out: {}\n{}",
                        out.command,
                        out.exit_code,
                        out.timed_out,
                        out.combined_tail()
                    ));
                }
            }
        }
    }

    // Auto-run `graphify update .` ONLY if graphify.enabled && graphify on PATH && graphify-out/ exists
    if aborted_error.is_none() && verify_ok {
        let _ = maybe_update_graphify(&cfg, &repo_dir, Some(&state.active_job)).await;
    }

    let diff = capture_git_diff(
        &repo_dir,
        &cfg.blackboard_dir,
        cfg.limits.max_output_tail_lines,
    )
    .await;

    let updated = state.tasks.update(&task_id, |rec| {
        if rec.status == TaskStatus::Killed {
            return;
        }
        rec.git_diff = Some(diff.clone());
        rec.verify_output = verify_output.clone();
        if let Some(err) = aborted_error {
            rec.status = TaskStatus::Failed;
            rec.recent_failures.push(err.clone());
            rec.summary = Some(err);
        } else if !verify_ok {
            rec.status = TaskStatus::Failed;
            let cmd_label = rec.verify_command.clone().unwrap_or_default();
            if rec.last_failed_command.as_deref() == Some(cmd_label.as_str()) {
                rec.consecutive_failures += 1;
            } else {
                rec.last_failed_command = Some(cmd_label);
                rec.consecutive_failures = 1;
            }
            if let Some(ref vo) = verify_output {
                rec.recent_failures.push(vo.clone());
            }
            rec.summary = Some(
                final_summary
                    .unwrap_or_else(|| "Worker completed edits, but verification failed.".to_string()),
            );
        } else {
            rec.status = TaskStatus::Completed;
            rec.consecutive_failures = 0;
            rec.summary = Some(
                final_summary.unwrap_or_else(|| "API worker completed task.".to_string()),
            );
        }
    });

    if let Ok(curr) = updated {
        let escalation_trigger = should_escalate_3_strike(&curr).or_else(|| {
            // If this task was escalated from Tier 1 to Tier 2 Orchestrator (DeepSeek) and Tier 2
            // ALSO failed to resolve/verify it, immediately escalate to Tier 3 Frontier.
            if curr.orchestrator_brief_md.is_some()
                && curr.tier == 2
                && curr.status == TaskStatus::Failed
                && !curr.recent_failures.is_empty()
            {
                Some(
                    "Tier 2 Escalation Orchestrator (DeepSeek) failed to resolve the escalated Tier 1 blocker."
                        .to_string(),
                )
            } else {
                None
            }
        });
        if let Some(trigger_reason) = escalation_trigger {
            if let Ok((esc_path, esc_md)) =
                generate_escalation_brief(&jail, &cfg, &curr, &repo_dir, &trigger_reason, &diff)
            {
                let _ = state.tasks.update(&task_id, |rec| {
                    rec.tier = 3;
                    rec.status = TaskStatus::Escalated3Strike;
                    rec.escalation_path = Some(esc_path.clone());
                    rec.escalation_content = Some(esc_md.clone());
                    rec.summary = Some(format!("ESCALATED (Tier 3): {trigger_reason}"));
                });
                state.audit.log(
                    "three_strike_escalation",
                    "worker",
                    "system",
                    "escalated",
                    json!({ "task_id": task_id, "tier": 3, "reason": trigger_reason, "escalation_path": esc_path }),
                );
            }
        }
    }
}

/// Construct the assistant history entry for multi-turn tool calls, explicitly preserving
/// `reasoning_content` alongside `content` and `tool_calls` as required by DeepSeek Thinking Mode.
pub fn build_assistant_history_message(choice_msg: &Value) -> Value {
    let mut msg = json!({
        "role": choice_msg.get("role").and_then(|v| v.as_str()).unwrap_or("assistant"),
        "content": choice_msg.get("content").cloned().unwrap_or(Value::Null),
    });
    if let Some(rc) = choice_msg.get("reasoning_content") {
        if !rc.is_null() {
            msg["reasoning_content"] = rc.clone();
        }
    }
    if let Some(tc) = choice_msg.get("tool_calls") {
        if !tc.is_null() {
            msg["tool_calls"] = tc.clone();
        }
    }
    msg
}

pub fn is_graphify_on_path() -> bool {
    let Ok(path_var) = std::env::var("PATH") else {
        return false;
    };
    let exts: &[&str] = if cfg!(windows) {
        &["", ".exe", ".cmd", ".bat"]
    } else {
        &[""]
    };
    for dir in std::env::split_paths(&path_var) {
        for ext in exts {
            if dir.join(format!("graphify{ext}")).is_file() {
                return true;
            }
        }
    }
    false
}
