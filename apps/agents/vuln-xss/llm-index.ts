import { LLMDrivenVulnAgent } from '../shared/llm-driven-agent';
import type { AgentDependencies } from '../../orchestrator/src/agent-spawner';
import type { CompressedState } from '../shared/types/scan-state';
import type { HttpRequest, VulnCategory, ScanPhase } from '../shared/types/common';

export interface XSSTarget {
  request: HttpRequest;
  param_name: string;
  is_stored?: boolean;
  read_back_request?: HttpRequest;
}

export class LLMDrivenXSSAgent extends LLMDrivenVulnAgent {
  readonly agent_id = 'vuln-xss';
  override readonly phase: ScanPhase = 'ANALYSIS';

  constructor(private targets: XSSTarget[], private waf_vendor = 'unknown') {
    super();
  }

  protected get_tested_categories(): VulnCategory[] {
    return ['XSS_REFLECTED', 'XSS_STORED', 'XSS_DOM'];
  }

  protected override get_prompt_path(): string {
    return 'vuln/vuln-xss.txt';
  }

  protected override build_prompt_vars(): Record<string, unknown> {
    const first = this.targets[0];
    const endpoints = this.targets
      .slice(0, 10)
      .map(
        (t) =>
          `${t.request.method} ${t.request.url} param=${t.param_name}` +
          (t.is_stored ? ' [stored]' : ''),
      )
      .join('\n');
    return {
      TARGET_URL: first?.request.url ?? '(unknown)',
      ENDPOINTS: endpoints || '(none)',
      WAF_VENDOR: this.waf_vendor,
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

  private build_system_prompt_fallback(): string {
    return [
      '당신은 XSS 탐지 에이전트입니다. Reflected/Stored/DOM XSS를 컨텍스트별로 검증합니다.',
      '슬롯 타입(HTML-body/attr/JS-string/URL-path/CSS-value)을 먼저 라벨링한 뒤 페이로드 선택.',
      '마커가 응답에 raw로 출현해야 취약. 엔티티 인코딩되면 취약 아님.',
      'Stored XSS는 read-back까지 확인. CSP/WAF 상호작용 고려.',
      '종료 시 conclude_diagnosis 호출.',
    ].join('\n');
  }

  protected build_initial_user_prompt(_context: CompressedState, _deps: AgentDependencies): string {
    const lines: string[] = [];
    lines.push(`XSS 탐지 대상: ${this.targets.length}개`);
    lines.push(`WAF: ${this.waf_vendor}`);
    lines.push('');
    for (let i = 0; i < Math.min(this.targets.length, 10); i++) {
      const t = this.targets[i];
      lines.push(
        `${i + 1}. ${t.request.method} ${t.request.url} (param=${t.param_name})` +
          (t.is_stored ? ` [stored, read_back=${t.read_back_request?.url}]` : ''),
      );
    }
    lines.push('');
    lines.push('각 타겟의 반사 컨텍스트를 분석하고 적절한 XSS 페이로드를 시도하세요.');
    return lines.join('\n');
  }
}
