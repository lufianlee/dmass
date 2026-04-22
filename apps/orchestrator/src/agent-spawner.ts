import type { LLMClient } from '../../agents/shared/llm-client';
import type { RequestCoordinator } from '../../agents/shared/request-coordinator';
import type { ScopeGuard } from '../../cli/src/scope-guard';
import type { SessionStore } from '../../agents/shared/session-store';
import type { PromptManager } from '../../agents/shared/prompt-manager';
import type { InjectionProbe } from '../../agents/shared/injection-probe';
import type { OOBServer } from '../../../tools/oob-server';
import type { AgentOutput, ScanPhase } from '../../agents/shared/types/common';
import type { CompressedState } from '../../agents/shared/types/scan-state';
import { create_logger } from '../../agents/shared/logger';

const logger = create_logger('agent-spawner');

export interface AgentDependencies {
  llm: LLMClient;
  coordinator: RequestCoordinator;
  scope_guard: ScopeGuard;
  session_store: SessionStore;
  prompt_manager: PromptManager;
  injection_probe: InjectionProbe;
  oob_server: OOBServer | null;
  workspace_path: string;
}

export interface BaseAgent {
  readonly agent_id: string;
  readonly phase: ScanPhase;
  run(context: CompressedState, deps: AgentDependencies): Promise<AgentOutput>;
}

/**
 * 에이전트 생명주기 관리 + 타임아웃 처리.
 */
export class AgentSpawner {
  constructor(private deps: AgentDependencies) {}

  async spawn(agent: BaseAgent, context: CompressedState, timeout_ms = 300_000): Promise<AgentOutput> {
    logger.info({ message: '에이전트 시작', agent_id: agent.agent_id, phase: agent.phase });

    const start = Date.now();
    try {
      const timeout_promise = new Promise<never>((_, reject) => {
        const t = setTimeout(() => reject(new Error('에이전트 타임아웃')), timeout_ms);
        t.unref();
      });

      const output = await Promise.race([agent.run(context, this.deps), timeout_promise]);

      logger.info({
        message: '에이전트 완료',
        agent_id: agent.agent_id,
        phase: agent.phase,
        findings: output.findings.length,
        duration_ms: Date.now() - start,
      });

      return output;
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      logger.error({
        message: '에이전트 실패',
        agent_id: agent.agent_id,
        phase: agent.phase,
        error: msg,
        duration_ms: Date.now() - start,
      });
      // 에이전트 실패를 빈 output으로 격하 (전체 스캔은 계속 진행)
      return {
        agent_id: agent.agent_id,
        phase: agent.phase,
        reasoning: `에이전트 실패: ${msg}`,
        findings: [],
        coverage_assessment: { tested_categories: [], untested_categories: [] },
        next_actions: [],
        confidence_distribution: {},
        execution_time_ms: Date.now() - start,
      };
    }
  }

  async spawn_parallel(
    agents: BaseAgent[],
    context: CompressedState,
    timeout_ms = 300_000,
    concurrency = 3,
  ): Promise<AgentOutput[]> {
    const results: AgentOutput[] = [];
    for (let i = 0; i < agents.length; i += concurrency) {
      const batch = agents.slice(i, i + concurrency);
      const outputs = await Promise.all(batch.map((a) => this.spawn(a, context, timeout_ms)));
      results.push(...outputs);
    }
    return results;
  }
}
