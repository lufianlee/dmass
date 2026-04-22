import type { ScanState, ContextHealth, CompressedState } from '../../agents/shared/types/scan-state';
import type { TaskTree } from './task-tree';
import { create_logger } from '../../agents/shared/logger';

const logger = create_logger('context-manager');

export interface ContextManagerOptions {
  /** 에이전트 응답이 이 시간(초)을 넘어가면 컨텍스트가 과포화된 것으로 보고 압축 트리거 */
  degradation_threshold_seconds?: number;
  /** 컨텍스트 예산 사용률 임계 */
  context_budget_threshold?: number;
  /** 최대 컨텍스트 토큰 수 (추정) */
  max_context_tokens?: number;
}

/**
 * 컨텍스트 윈도우 건강도 관리 + 압축 + 서브에이전트 스폰.
 */
export class ContextManager {
  private readonly execution_start: number;
  private readonly degradation_threshold: number;
  private readonly context_budget_threshold: number;
  private readonly max_context_tokens: number;
  private consecutive_same_type_failures = 0;
  private last_failure_type: string | null = null;

  constructor(options: ContextManagerOptions = {}) {
    this.execution_start = Date.now();
    this.degradation_threshold = options.degradation_threshold_seconds ?? 400;
    this.context_budget_threshold = options.context_budget_threshold ?? 0.7;
    this.max_context_tokens = options.max_context_tokens ?? 200_000;
  }

  check_health(state: ScanState): ContextHealth {
    const elapsed_sec = (Date.now() - this.execution_start) / 1000;
    const context_ratio = state.context_budget_used / this.max_context_tokens;

    const needs_checkpoint =
      elapsed_sec >= this.degradation_threshold || context_ratio >= this.context_budget_threshold;
    const needs_compression = context_ratio >= 0.85;
    const needs_strategy_pivot = this.consecutive_same_type_failures >= 3;

    let reason = 'OK';
    if (needs_strategy_pivot) reason = 'STRATEGY_STAGNATION';
    else if (needs_compression) reason = 'CONTEXT_NEAR_LIMIT';
    else if (needs_checkpoint) reason = 'DEGRADATION_THRESHOLD';

    return {
      needs_checkpoint,
      needs_compression,
      needs_strategy_pivot,
      reason,
      execution_time_seconds: elapsed_sec,
      context_usage_ratio: context_ratio,
    };
  }

  record_failure(failure_type: string): void {
    if (failure_type === this.last_failure_type) {
      this.consecutive_same_type_failures++;
    } else {
      this.consecutive_same_type_failures = 1;
      this.last_failure_type = failure_type;
    }
    if (this.consecutive_same_type_failures >= 3) {
      logger.warn({
        message: '동일 실패 유형 연속 3회 — 전략 전환 권장',
        failure_type,
      });
    }
  }

  record_success(): void {
    this.consecutive_same_type_failures = 0;
    this.last_failure_type = null;
  }

  /**
   * 현재 상태를 짧은 요약으로 압축 (서브에이전트 컨텍스트 리셋용).
   */
  compress_state(state: ScanState, task_tree: TaskTree): CompressedState {
    const summary_lines = [
      `mode=${state.mode}`,
      `phase=${state.phase}`,
      `findings=${state.confirmed_findings.length}`,
      `chains=${state.chain_candidates.length}`,
      `cost=$${state.cost_tracking.total_usd.toFixed(4)}`,
    ];
    const finding_summary = state.confirmed_findings
      .slice(0, 10)
      .map((f) => `- [${f.severity}/${f.confidence.toFixed(2)}] ${f.category}: ${f.title}`)
      .join('\n');

    const task_summary = task_tree.summarize();

    const current = task_tree.next_priority_task();
    const current_objective = current?.description ?? `${state.phase} 단계 진행`;

    const combined = [...summary_lines, 'Findings:', finding_summary, 'Tasks:', task_summary].join('\n');

    return {
      scan_id: state.scan_id,
      phase: state.phase,
      task_tree_summary: task_summary,
      finding_summary,
      current_objective,
      tokens_estimate: Math.ceil(combined.length / 4),
    };
  }
}
