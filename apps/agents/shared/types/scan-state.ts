import type {
  ScanMode,
  ScanPhase,
  TaskNode,
  TargetConfig,
  CookieJar,
  Finding,
  ChainCandidate,
} from './common';
import type { LLMProviderConfig, AgentProviderRouting, CostTracking } from './llm';

// ── 스캔 전체 상태 ──────────────────────────────────────────
export interface ScanState {
  scan_id: string;
  mode: ScanMode;
  target: TargetConfig;
  phase: ScanPhase;
  task_tree: TaskNode;
  context_budget_used: number;
  execution_time_seconds: number;
  checkpoint_count: number;
  session_cookies: CookieJar;
  confirmed_findings: Finding[];
  chain_candidates: ChainCandidate[];
  llm_provider: LLMProviderConfig;
  agent_routing: AgentProviderRouting;
  cost_tracking: CostTracking;
  started_at: string;
  last_checkpoint: string;
}

// ── 압축된 상태 (체크포인트/서브에이전트 스폰용) ───────────
export interface CompressedState {
  scan_id: string;
  phase: ScanPhase;
  task_tree_summary: string;
  finding_summary: string;
  current_objective: string;
  tokens_estimate: number;
}

// ── 컨텍스트 건강도 ────────────────────────────────────────
export interface ContextHealth {
  needs_checkpoint: boolean;
  needs_compression: boolean;
  needs_strategy_pivot: boolean;
  reason: string;
  execution_time_seconds: number;
  context_usage_ratio: number;
}

// ── 스캔 중단 이벤트 ──────────────────────────────────────
export type ScanInterruptionType =
  | 'RATE_LIMITED'
  | 'IP_BLOCKED'
  | 'BUDGET_NEAR_LIMIT'
  | 'BUDGET_EXCEEDED'
  | 'SCOPE_DRIFT'
  | 'AUTH_EXPIRED'
  | 'WAF_HARD_BLOCK';

export interface ScanInterruption {
  type: ScanInterruptionType;
  message: string;
  retry_after_ms?: number;
  current_usd?: number;
  limit_usd?: number;
  attempted_url?: string;
  timestamp: string;
}
