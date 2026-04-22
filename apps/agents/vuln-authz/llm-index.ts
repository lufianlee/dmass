import { LLMDrivenVulnAgent } from '../shared/llm-driven-agent';
import type { AgentDependencies } from '../../orchestrator/src/agent-spawner';
import type { CompressedState } from '../shared/types/scan-state';
import type { HttpRequest, VulnCategory, ScanPhase } from '../shared/types/common';

export interface AuthzTarget {
  request: HttpRequest;
  id_param_name?: string;
  resource_id?: string;
  file_param?: string;
  admin_endpoint?: boolean;
  mass_assignment_target?: boolean;
}

export class LLMDrivenAuthzAgent extends LLMDrivenVulnAgent {
  readonly agent_id = 'vuln-authz';
  override readonly phase: ScanPhase = 'ANALYSIS';

  constructor(private targets: AuthzTarget[]) {
    super();
  }

  protected get_tested_categories(): VulnCategory[] {
    return ['IDOR', 'BOLA', 'BFLA', 'MASS_ASSIGNMENT', 'PATH_TRAVERSAL'];
  }

  protected override get_prompt_path(): string {
    return 'vuln/vuln-authz.txt';
  }

  protected override build_prompt_vars(): Record<string, unknown> {
    const first = this.targets[0];
    const endpoints = this.targets
      .slice(0, 10)
      .map((t) => {
        const flags: string[] = [];
        if (t.admin_endpoint) flags.push('admin_ep');
        if (t.mass_assignment_target) flags.push('mass_assign');
        if (t.id_param_name) flags.push(`id=${t.id_param_name}`);
        if (t.file_param) flags.push(`file=${t.file_param}`);
        return `${t.request.method} ${t.request.url} ${flags.length ? `[${flags.join(',')}]` : ''}`;
      })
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
      '당신은 인가 취약점 탐지 에이전트입니다. IDOR/BOLA/BFLA/Mass Assignment/Path Traversal을 담당합니다.',
      'IDOR: primary/secondary 세션 매트릭스로 cross-account 접근 검증.',
      'Mass Assignment: 권한 필드(role/isAdmin/credits/verified)를 body에 주입 후 read-back.',
      'Path Traversal: URL 인코딩 단계별 변형 (../, ..%2f, ..%252f, overlong, %00).',
      '모든 엔드포인트가 200 OK인 SPA에서는 body 내용을 검증 필수.',
      '종료 시 conclude_diagnosis 호출.',
    ].join('\n');
  }

  protected build_initial_user_prompt(_context: CompressedState, _deps: AgentDependencies): string {
    const lines: string[] = [];
    lines.push(`인가 탐지 대상: ${this.targets.length}개`);
    for (let i = 0; i < Math.min(this.targets.length, 10); i++) {
      const t = this.targets[i];
      const flags: string[] = [];
      if (t.admin_endpoint) flags.push('admin_ep');
      if (t.mass_assignment_target) flags.push('mass_assign');
      if (t.id_param_name) flags.push(`id=${t.id_param_name}:${t.resource_id}`);
      if (t.file_param) flags.push(`file_param=${t.file_param}`);
      lines.push(`${i + 1}. ${t.request.method} ${t.request.url}  ${flags.length ? `[${flags.join(', ')}]` : ''}`);
    }
    lines.push('');
    lines.push('각 타겟을 적절한 인가 공격 벡터로 probe하고 finding을 기록하세요.');
    return lines.join('\n');
  }
}
