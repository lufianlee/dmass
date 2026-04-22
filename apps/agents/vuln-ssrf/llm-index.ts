import { LLMDrivenVulnAgent } from '../shared/llm-driven-agent';
import type { AgentDependencies } from '../../orchestrator/src/agent-spawner';
import type { CompressedState } from '../shared/types/scan-state';
import type { HttpRequest, VulnCategory, ScanPhase } from '../shared/types/common';

export interface SSRFTarget {
  request: HttpRequest;
  url_param: string;
  baseline_value: string;
}

export class LLMDrivenSSRFAgent extends LLMDrivenVulnAgent {
  readonly agent_id = 'vuln-ssrf';
  override readonly phase: ScanPhase = 'ANALYSIS';

  constructor(private targets: SSRFTarget[]) {
    super();
  }

  protected get_tested_categories(): VulnCategory[] {
    return ['SSRF', 'BLIND_SSRF', 'CLOUD_METADATA_EXPOSURE'];
  }

  protected override get_prompt_path(): string {
    return 'vuln/vuln-ssrf.txt';
  }

  protected override build_prompt_vars(): Record<string, unknown> {
    const first = this.targets[0];
    const endpoints = this.targets
      .slice(0, 10)
      .map((t) => `${t.request.method} ${t.request.url} param=${t.url_param}`)
      .join('\n');
    return {
      TARGET_URL: first?.request.url ?? '(unknown)',
      ENDPOINTS: endpoints || '(none)',
      WAF_VENDOR: 'unknown',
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
      '당신은 SSRF 탐지 에이전트입니다. Reflected/Blind/Semi-blind SSRF + Cloud Metadata 체인을 담당합니다.',
      '반사형: 127.0.0.1/localhost/file:// 응답 반사 확인.',
      'Blind: OOB 토큰 발급 → 페이로드 삽입 → check_oob_callback.',
      '체인: AWS IMDSv1/v2, GCP metadata, Azure, ECS, K8s SA 파일.',
      'IP 우회 변형: decimal/octal/hex, suffix(.nip.io), unicode, DNS rebind.',
      '종료 시 conclude_diagnosis 호출.',
    ].join('\n');
  }

  protected build_initial_user_prompt(_context: CompressedState, _deps: AgentDependencies): string {
    const lines: string[] = [];
    lines.push(`SSRF 탐지 대상: ${this.targets.length}개 (url 관련 파라미터)`);
    for (let i = 0; i < Math.min(this.targets.length, 10); i++) {
      const t = this.targets[i];
      lines.push(
        `${i + 1}. ${t.request.method} ${t.request.url} (param=${t.url_param}, baseline=${t.baseline_value.slice(0, 50)})`,
      );
    }
    lines.push('');
    lines.push('각 타겟을 SSRF 관점에서 probe하세요.');
    return lines.join('\n');
  }
}
