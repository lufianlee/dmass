import { LLMDrivenVulnAgent } from '../shared/llm-driven-agent';
import type { AgentDependencies } from '../../orchestrator/src/agent-spawner';
import type { CompressedState } from '../shared/types/scan-state';
import type { HttpRequest, VulnCategory, ScanPhase } from '../shared/types/common';

export interface InjectionTarget {
  request: HttpRequest;
  params: Array<{ name: string; value: string; location: 'query' | 'body' | 'path' }>;
  is_graphql?: boolean;
}

export class LLMDrivenInjectionAgent extends LLMDrivenVulnAgent {
  readonly agent_id = 'vuln-injection';
  override readonly phase: ScanPhase = 'ANALYSIS';

  constructor(private targets: InjectionTarget[], private waf_vendor = 'unknown') {
    super();
  }

  protected get_tested_categories(): VulnCategory[] {
    return [
      'SQL_INJECTION',
      'NOSQL_INJECTION',
      'SSTI',
      'COMMAND_INJECTION',
      'XXE',
      'GRAPHQL_INJECTION',
      'HTTP_SMUGGLING',
    ];
  }

  protected override get_prompt_path(): string {
    return 'vuln/vuln-injection.txt';
  }

  protected override build_prompt_vars(): Record<string, unknown> {
    const first = this.targets[0];
    const entry_points = this.targets
      .slice(0, 10)
      .map((t) => `${t.request.method} ${t.request.url} [${t.params.map((p) => p.name).join(',') || '-'}]`)
      .join('\n');
    return {
      TARGET_URL: first?.request.url ?? '(unknown)',
      ENTRY_POINTS: entry_points || '(none)',
      WAF_VENDOR: this.waf_vendor,
      WAF_CONFIDENCE: '0.0',
    };
  }

  protected build_system_prompt(deps: AgentDependencies): string {
    try {
      return this.render_system_prompt(deps);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      this.logger.warn({
        message: '시스템 프롬프트 파일 로드 실패, 인라인 fallback 사용',
        agent: this.agent_id,
        error: msg,
      });
      return this.build_system_prompt_fallback();
    }
  }

  /**
   * 파일 로드가 불가능한 환경을 위한 최소 fallback.
   * 파일 기반 프롬프트의 요약본이며, 실제 운영에서는 prompts/vuln/vuln-injection.txt가 사용된다.
   */
  private build_system_prompt_fallback(): string {
    return [
      '당신은 자율 침투 테스트 에이전트입니다. 인젝션 계열 취약점 탐지를 담당합니다.',
      '임무: SQL/NoSQL/SSTI/Command/XXE/HTTP Smuggling/GraphQL 취약점 탐지.',
      'slot-type 라벨링 후에만 verdict를 내리고, post-sanitization concat을 확인하세요.',
      'noise 낮은 probe부터 시도: Error → Boolean → Time → UNION → OOB.',
      '증거 없는 finding 금지. 같은 벡터 3회 실패 시 capability class 전환.',
      '종료 시 conclude_diagnosis 호출.',
    ].join('\n');
  }

  protected build_initial_user_prompt(_context: CompressedState, _deps: AgentDependencies): string {
    const lines: string[] = [];
    lines.push(`탐지 대상: ${this.targets.length}개 엔드포인트`);
    lines.push(`WAF: ${this.waf_vendor}`);
    lines.push('');
    lines.push('타겟 목록:');
    for (let i = 0; i < Math.min(this.targets.length, 10); i++) {
      const t = this.targets[i];
      lines.push(
        `${i + 1}. ${t.request.method} ${t.request.url}` +
          ` (params: ${t.params.map((p) => p.name).join(', ') || '(none)'})` +
          (t.is_graphql ? ' [GraphQL]' : ''),
      );
    }
    if (this.targets.length > 10) {
      lines.push(`...그 외 ${this.targets.length - 10}개 생략`);
    }
    lines.push('');
    lines.push('인젝션 계열 취약점을 탐지하세요. 각 타겟을 분석하고 적절한 툴을 사용해 probe하세요.');
    return lines.join('\n');
  }
}
