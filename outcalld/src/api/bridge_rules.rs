use axum::extract::{Path, State};
use axum::Json;
use outcall_api::{
    ApiResponse, BridgeStatus, EvaluateRequest, EvaluateResult, ReloadResult, RuleDetail,
    RuleSummary, TestExpressionRequest, TestExpressionResult,
};

use std::future::Future;

use anyhow::Context;
use tokio::sync::RwLock;

use super::AppState;
use crate::bridge::BridgeError;
use crate::dynamic::DynamicRuleManager;
use crate::rules::RuleEngine;

pub(super) async fn bridge_status(
    State(state): State<AppState>,
) -> Json<ApiResponse<BridgeStatus>> {
    super::result_json(state.bridge.lock().await.status().await)
}

pub(super) async fn bridge_up(State(state): State<AppState>) -> Json<ApiResponse<()>> {
    let _lifecycle = state.lifecycle.lock().await;
    super::result_json(
        replace_base_table(&state.dynamic, &state.policy_barrier, || async {
            state.bridge.lock().await.init().await
        })
        .await,
    )
}

pub(super) async fn bridge_down(State(state): State<AppState>) -> Json<ApiResponse<()>> {
    let _lifecycle = state.lifecycle.lock().await;
    let containers = match state.docker.list_containers().await {
        Ok(containers) => containers,
        Err(error) => {
            return Json(ApiResponse::err(format!(
                "cannot verify bridge teardown safety: {error}"
            )));
        }
    };
    if !containers.is_empty() {
        let names = containers
            .iter()
            .map(|container| container.name.as_str())
            .collect::<Vec<_>>()
            .join(", ");
        return Json(ApiResponse::err(format!(
            "cannot tear down bridge while managed containers exist: {names}"
        )));
    }
    let networks = match state.network.list_networks().await {
        Ok(networks) => networks,
        Err(error) => {
            return Json(ApiResponse::err(format!(
                "cannot verify bridge teardown safety: {error}"
            )));
        }
    };
    if !networks.is_empty() {
        let names = networks
            .iter()
            .map(|network| network.name.as_str())
            .collect::<Vec<_>>()
            .join(", ");
        return Json(ApiResponse::err(format!(
            "cannot tear down bridge while managed networks exist: {names}"
        )));
    }
    super::result_json(
        replace_base_table(&state.dynamic, &state.policy_barrier, || async {
            state.bridge.lock().await.teardown().await
        })
        .await,
    )
}

/// Rebuilding or deleting `table inet outcall` drops every dynamic grant from
/// the kernel and restarts nftables rule handles. Revoke the tracked grants
/// first, under the policy barrier so no new grant lands in between; otherwise
/// a later expiry would delete whichever rule reuses a stale handle, and a
/// renewed grant would be treated as already installed.
async fn replace_base_table<F, Fut>(
    dynamic: &DynamicRuleManager,
    policy_barrier: &RwLock<()>,
    change: F,
) -> anyhow::Result<()>
where
    F: FnOnce() -> Fut,
    Fut: Future<Output = Result<(), BridgeError>>,
{
    let _policy = policy_barrier.write().await;
    dynamic
        .flush_all()
        .await
        .context("failed to revoke dynamic grants before replacing the base nftables table")?;
    change().await?;
    Ok(())
}

pub(super) async fn rule_evaluate(
    State(state): State<AppState>,
    Json(request): Json<EvaluateRequest>,
) -> Json<ApiResponse<EvaluateResult>> {
    let bridge_up = match state.bridge.lock().await.status().await {
        Ok(status) => status.up,
        Err(error) => return Json(ApiResponse::err(error.to_string())),
    };
    if !bridge_up {
        return Json(ApiResponse::err(
            "rule evaluation unavailable: bridge is not up",
        ));
    }
    Json(ApiResponse::ok(
        state.rules.evaluate(&request.context).await,
    ))
}

pub(super) async fn rules_list(
    State(state): State<AppState>,
) -> Json<ApiResponse<Vec<RuleSummary>>> {
    Json(ApiResponse::ok(state.rules.list_rules().await))
}

pub(super) async fn rule_show(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Json<ApiResponse<RuleDetail>> {
    match state.rules.get_rule(&id).await {
        Some(detail) => Json(ApiResponse::ok(detail)),
        None => Json(ApiResponse::err(format!("rule not found: \"{id}\""))),
    }
}

pub(super) async fn rules_reload(State(state): State<AppState>) -> Json<ApiResponse<ReloadResult>> {
    match super::policy_reload::reload(&state).await {
        Ok((files_loaded, rules_loaded, warnings)) => Json(ApiResponse::ok(ReloadResult {
            files_loaded,
            rules_loaded,
            warnings,
        })),
        Err(error) => Json(ApiResponse::err(reload_failure_message(&error))),
    }
}

pub(super) async fn rule_test(
    Json(request): Json<TestExpressionRequest>,
) -> Json<ApiResponse<TestExpressionResult>> {
    let (result, error) = RuleEngine::test_expression(&request.expression, &request.context);
    Json(ApiResponse::ok(TestExpressionResult { result, error }))
}

fn reload_failure_message(error: &anyhow::Error) -> String {
    format!("reload failed: {error:#}. Previous rules remain active.")
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::docker::DockerManager;

    #[test]
    fn reload_failure_reports_the_validation_details() {
        let error = anyhow::anyhow!("undefined definition reference \"$is_mirror\"")
            .context("CEL parse error in rule \"allow-apt\" (rules.yaml)");
        let message = reload_failure_message(&error);
        assert!(message.contains("allow-apt"), "{message}");
        assert!(message.contains("$is_mirror"), "{message}");
        assert!(
            message.ends_with("Previous rules remain active."),
            "{message}"
        );
    }

    #[tokio::test]
    async fn base_table_replacement_revokes_tracked_grants_first() {
        let dynamic = DynamicRuleManager::new_with_noop_nft_for_tests(Arc::new(
            DockerManager::new_unavailable(),
        ));
        dynamic.seed_rule_for_tests("agent", 7).await;
        let barrier = Arc::new(RwLock::new(()));
        let lease = barrier.read().await;

        let task = tokio::spawn({
            let dynamic = dynamic.clone();
            let barrier = barrier.clone();
            async move {
                let observed = dynamic.clone();
                let mut tracked_during_rebuild = None;
                replace_base_table(&dynamic, &barrier, || async {
                    tracked_during_rebuild = Some(observed.list_rules().await.len());
                    Ok(())
                })
                .await
                .unwrap();
                tracked_during_rebuild
            }
        });

        tokio::task::yield_now().await;
        assert!(!task.is_finished(), "an in-flight grant must finish first");
        assert_eq!(dynamic.list_rules().await.len(), 1);

        drop(lease);
        assert_eq!(task.await.unwrap(), Some(0));
        assert!(dynamic.list_rules().await.is_empty());
    }

    #[tokio::test]
    async fn base_table_replacement_reports_bridge_errors() {
        let dynamic = DynamicRuleManager::new_with_noop_nft_for_tests(Arc::new(
            DockerManager::new_unavailable(),
        ));
        let barrier = RwLock::new(());
        let error = replace_base_table(&dynamic, &barrier, || async {
            Err(BridgeError::Nftables("boom".to_string()))
        })
        .await
        .unwrap_err();
        assert!(error.to_string().contains("boom"));
    }
}
