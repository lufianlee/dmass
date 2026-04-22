import { BaseVulnAgent } from './base-vuln-agent';
import { AgentToolkit, type ToolExecContext } from './agent-toolkit';
import type { AgentDependencies } from '../../orchestrator/src/agent-spawner';
import type { AgentOutput, Finding, VulnCategory, ScanPhase } from './types/common';
import type { CompressedState } from './types/scan-state';
import type { LLMMessage, ToolResult } from './types/llm';

/**
 * LLM이 진단을 주도하는 에이전트 베이스.
 *
 * 루프:
 *   1. 시스템 프롬프트 + 초기 컨텍스트로 LLM 호출 (tools 스키마 포함)
 *   2. LLM이 tool_use 블록으로 응답 → 각 툴 실행
 *   3. tool_result를 user 메시지로 전달 → 다음 턴
 *   4. LLM이 conclude_diagnosis 호출 또는 tool_use 없이 종료 → 루프 탈출
 *   5. 기록된 findings 반환
 */
export abstract class LLMDrivenVulnAgent extends BaseVulnAgent {
  abstract readonly agent_id: string;
  abstract override readonly phase: ScanPhase;

  /**
   * 이 에이전트의 시스템 프롬프트 (정체성 + 탐지 대상 + 원칙).
   * deps.prompt_manager를 통해 prompts/ 디렉토리의 템플릿을 로드하는 것을 권장.
   */
  protected abstract build_system_prompt(deps: AgentDependencies): string;

  /**
   * 초기 user 메시지 (타겟/엔드포인트/컨텍스트 요약).
   */
  protected abstract build_initial_user_prompt(
    context: CompressedState,
    deps: AgentDependencies,
  ): string;

  /**
   * 이 에이전트가 커버하는 카테고리 (coverage_assessment 용).
   */
  protected abstract get_tested_categories(): VulnCategory[];

  /**
   * 최대 에이전트 루프 반복 횟수 (각 iteration = LLM 호출 1회).
   */
  protected get_max_iterations(): number {
    return 12;
  }

  /**
   * 에이전트별 시스템 프롬프트 파일의 prompts/ 기준 상대 경로.
   * 기본 구현(render_system_prompt)은 이 파일을 로드하고 @include를 해석해
   * 공통 partial(agent-identity, scope-enforcement, confidence-rubric)을 합성한다.
   * 구현 클래스에서 이 경로를 지정하면 build_system_prompt를 직접 override하지 않아도 된다.
   */
  protected get_prompt_path(): string | null {
    return null;
  }

  /**
   * 에이전트별 추가 치환자. 기본값 외에 필요한 {{VAR}}가 있으면 여기서 반환.
   */
  protected build_prompt_vars(_deps: AgentDependencies): Record<string, unknown> {
    return {};
  }

  /**
   * 파일 기반 시스템 프롬프트 로드 헬퍼.
   * get_prompt_path()가 null이면 사용 불가 → 구현 클래스가 build_system_prompt를 직접 override 해야 함.
   * prompt_manager 호출은 실패 가능성이 있으므로 호출자가 try/catch로 감싸 안전 처리한다.
   */
  protected render_system_prompt(deps: AgentDependencies): string {
    const rel = this.get_prompt_path();
    if (!rel) {
      throw new Error(
        `${this.agent_id}: get_prompt_path()가 null인데 render_system_prompt가 호출됨`,
      );
    }
    const scope_cfg = deps.scope_guard.get_scope_config();
    const default_vars: Record<string, unknown> = {
      AGENT_ID: this.agent_id,
      PHASE: this.phase,
      IN_SCOPE: scope_cfg.scope.in_scope.join(', ') || '(none)',
      OUT_OF_SCOPE: scope_cfg.scope.out_of_scope.join(', ') || '(none)',
      ALLOW_MUTATIONS: String(scope_cfg.constraints.allow_mutations),
      ALLOW_AUTH_BYPASS: String(scope_cfg.constraints.allow_auth_bypass_attempts),
      SIMULATE_ONLY: String(scope_cfg.constraints.simulate_only ?? false),
      RATE_LIMIT_RPS: String(scope_cfg.constraints.max_requests_per_second),
    };
    const vars = { ...default_vars, ...this.build_prompt_vars(deps) };
    return deps.prompt_manager.render(rel, vars);
  }

  async run(context: CompressedState, deps: AgentDependencies): Promise<AgentOutput> {
    const started = Date.now();
    const findings: Finding[] = [];
    const toolkit = new AgentToolkit(deps);
    const ctx: ToolExecContext = { agent_id: this.agent_id, findings_buffer: findings };

    const system_prompt = this.build_system_prompt(deps);
    const initial_user = this.build_initial_user_prompt(context, deps);

    const messages: LLMMessage[] = [{ role: 'user', content: initial_user }];

    const max_iter = this.get_max_iterations();
    let concluded = false;
    let reasoning_trace = '';

    for (let i = 0; i < max_iter; i++) {
      let response;
      try {
        response = await deps.llm.complete(
          {
            messages,
            system: system_prompt,
            tools: toolkit.get_tool_schemas(),
            max_tokens: 4096,
            temperature: 0.3,
          },
          this.agent_id,
        );
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        this.logger.warn({
          message: 'LLM 호출 실패, agentic 루프 종료',
          agent: this.agent_id,
          iteration: i,
          error: msg,
        });
        reasoning_trace += `\n[ITER ${i}] LLM 실패: ${msg}`;
        break;
      }

      reasoning_trace += `\n[ITER ${i}] ${response.content.slice(0, 300)}`;

      // LLM 응답을 assistant 메시지로 push
      messages.push({
        role: 'assistant',
        content: response.content,
        ...(response.tool_uses.length > 0 ? { tool_uses: response.tool_uses } : {}),
      });

      if (response.tool_uses.length === 0) {
        this.logger.info({
          message: '에이전트 자발적 종료 (tool_use 없음)',
          agent: this.agent_id,
          iteration: i,
        });
        break;
      }

      // 각 tool_use 실행
      const tool_results: ToolResult[] = [];
      for (const tu of response.tool_uses) {
        const result = await toolkit.execute(tu.name, tu.input, ctx);
        tool_results.push({
          tool_use_id: tu.id,
          content: result.content,
          is_error: result.is_error,
        });
        if (result.conclude) concluded = true;
      }

      // tool_result 블록을 user 메시지로 push
      messages.push({
        role: 'user',
        content: '',
        tool_results,
      });

      if (concluded) {
        this.logger.info({
          message: '에이전트가 conclude_diagnosis 호출',
          agent: this.agent_id,
          iteration: i,
          findings: findings.length,
        });
        break;
      }

      // 예산 가드: 공급자 누적 비용이 한도 근접하면 중단
      const cost = deps.llm.get_cost_summary();
      if (cost.total_usd >= deps.llm.get_budget_limit() * 0.95) {
        this.logger.warn({
          message: '예산 95% 도달, agentic 루프 중단',
          agent: this.agent_id,
          cost_usd: cost.total_usd.toFixed(4),
        });
        break;
      }
    }

    return this.build_output(
      `${this.agent_id}: ${findings.length}개 finding (LLM-주도 ${max_iter}회 루프, 추론: ${reasoning_trace.slice(-500)})`,
      findings,
      this.get_tested_categories(),
      started,
    );
  }
}
