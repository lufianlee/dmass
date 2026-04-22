import { LLMDrivenVulnAgent } from '../shared/llm-driven-agent';
import type { AgentDependencies } from '../../orchestrator/src/agent-spawner';
import type { CompressedState } from '../shared/types/scan-state';
import type { HttpRequest, VulnCategory, ScanPhase } from '../shared/types/common';

export interface AuthTarget {
  kind: 'jwt' | 'oauth' | 'saml' | 'password_reset' | 'session_cookie';
  request?: HttpRequest;
  jwt_token?: string;
  jwt_header_name?: string;
  oauth_authorize_url?: string;
  oauth_params?: { client_id: string; redirect_uri: string };
  reset_endpoint?: string;
  known_username?: string;
  description?: string;
}

export class LLMDrivenAuthAgent extends LLMDrivenVulnAgent {
  readonly agent_id = 'vuln-auth';
  override readonly phase: ScanPhase = 'ANALYSIS';

  constructor(private targets: AuthTarget[]) {
    super();
  }

  protected get_tested_categories(): VulnCategory[] {
    return [
      'JWT_VULNERABILITY',
      'OAUTH_ABUSE',
      'SAML_ATTACK',
      'PASSWORD_RESET_FLAW',
      'SESSION_MANAGEMENT',
      'BROKEN_AUTH',
    ];
  }

  protected override get_prompt_path(): string {
    return 'vuln/vuln-auth.txt';
  }

  protected override build_prompt_vars(): Record<string, unknown> {
    const first = this.targets[0];
    return {
      TARGET_URL: first?.request?.url ?? first?.oauth_authorize_url ?? '(unknown)',
      ENTRY_POINTS: this.targets.map((t) => t.kind).join(', '),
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
      '당신은 자율 침투 테스트 에이전트입니다. 인증/자격증명 취약점을 탐지합니다.',
      'JWT: alg:none, RS256→HS256 key confusion, kid injection, 약한 HS256 secret, exp 미검증.',
      'OAuth: state 누락, redirect_uri 우회, PKCE 미적용, code 재사용.',
      'SAML: XSW, XXE, comment truncation.',
      'Password Reset: Host Header Injection, 사용자 열거.',
      'Session: 쿠키 플래그, 세션 고정, logout 시 무효화.',
      '기본 자격증명: Jenkins/Grafana/MinIO 등 서비스별 목록.',
      '종료 시 conclude_diagnosis 호출.',
    ].join('\n');
  }

  protected build_initial_user_prompt(_context: CompressedState, _deps: AgentDependencies): string {
    const lines: string[] = [];
    lines.push(`인증 탐지 대상: ${this.targets.length}개`);
    for (let i = 0; i < this.targets.length; i++) {
      const t = this.targets[i];
      lines.push(`\n${i + 1}. kind=${t.kind}`);
      if (t.request) lines.push(`   ${t.request.method} ${t.request.url}`);
      if (t.jwt_token) {
        const [h, p] = t.jwt_token.split('.');
        try {
          const header = JSON.parse(Buffer.from(h, 'base64').toString());
          const payload = JSON.parse(Buffer.from(p, 'base64').toString());
          lines.push(`   JWT header: ${JSON.stringify(header)}`);
          lines.push(`   JWT payload: ${JSON.stringify(payload).slice(0, 200)}`);
        } catch (decode_err) {
          const msg = decode_err instanceof Error ? decode_err.message : String(decode_err);
          lines.push(`   JWT: ${t.jwt_token.slice(0, 50)}... (decode failed: ${msg})`);
        }
      }
      if (t.reset_endpoint) lines.push(`   reset: ${t.reset_endpoint}, user: ${t.known_username}`);
      if (t.oauth_authorize_url) lines.push(`   oauth: ${t.oauth_authorize_url}`);
      if (t.description) lines.push(`   note: ${t.description}`);
    }
    lines.push('\n각 대상을 분석하고 적절한 공격 벡터를 probe하세요.');
    return lines.join('\n');
  }
}
