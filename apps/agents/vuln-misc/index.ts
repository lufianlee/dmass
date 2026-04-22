import { BaseVulnAgent } from '../shared/base-vuln-agent';
import type { AgentDependencies } from '../../orchestrator/src/agent-spawner';
import type { AgentOutput, Finding, HttpRequest } from '../shared/types/common';
import type { CompressedState } from '../shared/types/scan-state';

export interface MiscTarget {
  request: HttpRequest;
  check_verb_tampering?: boolean;
  check_clickjacking?: boolean;
  check_cors?: boolean;
  check_backup_files?: boolean;
  check_host_header?: boolean;
}

export class VulnMiscAgent extends BaseVulnAgent {
  readonly agent_id = 'vuln-misc';

  constructor(private targets: MiscTarget[]) {
    super();
  }

  async run(_context: CompressedState, deps: AgentDependencies): Promise<AgentOutput> {
    const started = Date.now();
    const findings: Finding[] = [];

    for (const target of this.targets) {
      if (target.check_verb_tampering) await this.check_verb(deps, target, findings);
      if (target.check_clickjacking) await this.check_clickjacking(deps, target, findings);
      if (target.check_cors) await this.check_cors(deps, target, findings);
      if (target.check_backup_files) await this.check_backup_files(deps, target, findings);
      if (target.check_host_header) await this.check_host_header(deps, target, findings);
    }

    return this.build_output(
      `VULN-MISC: ${findings.length}개 발견`,
      findings,
      ['VERB_TAMPERING', 'CLICKJACKING', 'CORS_MISCONFIGURATION', 'BACKUP_FILE_EXPOSURE', 'HOST_HEADER_INJECTION'],
      started,
    );
  }

  private async check_verb(
    deps: AgentDependencies,
    target: MiscTarget,
    findings: Finding[],
  ): Promise<void> {
    try {
      const get_resp = await deps.coordinator.execute(this.agent_id, {
        ...target.request,
        method: 'GET',
      });
      const head_resp = await deps.coordinator.execute(this.agent_id, {
        ...target.request,
        method: 'HEAD',
      });
      // GET=403이지만 HEAD=200인 경우 verb tampering 가능
      if (get_resp.status === 403 && head_resp.status === 200) {
        findings.push(
          this.make_finding({
            category: 'VERB_TAMPERING',
            confidence: 0.9,
            severity: 'HIGH',
            title: 'HTTP Verb Tampering',
            description: `GET=403이지만 HEAD=200 - 인가 검사 우회 가능`,
            cwe: 'CWE-650',
            payload: 'HEAD ' + target.request.url,
            evidence: {
              blackbox: {
                request: { ...target.request, method: 'HEAD' },
                response: head_resp,
                timing_ms: head_resp.timing_ms,
              },
            },
            remediation: '모든 HTTP 메소드에 대해 동일한 인가 검사 수행',
            owasp_category: 'A01:2021 - Broken Access Control',
          }),
        );
      }
    } catch (err) {
      this.logger.debug({
        message: 'verb tampering check 실패',
        error: err instanceof Error ? err.message : String(err),
      });
    }
  }

  private async check_clickjacking(
    deps: AgentDependencies,
    target: MiscTarget,
    findings: Finding[],
  ): Promise<void> {
    try {
      const resp = await deps.coordinator.execute(this.agent_id, target.request);
      const xfo = resp.headers['x-frame-options'];
      const csp = resp.headers['content-security-policy'] ?? '';
      const has_frame_ancestors = /frame-ancestors/i.test(csp);
      if (!xfo && !has_frame_ancestors) {
        findings.push(
          this.make_finding({
            category: 'CLICKJACKING',
            confidence: 0.95,
            severity: 'MEDIUM',
            title: 'Clickjacking vulnerability',
            description: 'X-Frame-Options 없고 CSP frame-ancestors도 없음',
            cwe: 'CWE-1021',
            payload: '',
            evidence: {
              blackbox: {
                request: target.request,
                response: resp,
                timing_ms: resp.timing_ms,
              },
            },
            remediation: 'X-Frame-Options: DENY 또는 CSP frame-ancestors \'none\'',
            owasp_category: 'A05:2021 - Security Misconfiguration',
          }),
        );
      }
    } catch {
      // ignore
    }
  }

  private async check_cors(
    deps: AgentDependencies,
    target: MiscTarget,
    findings: Finding[],
  ): Promise<void> {
    try {
      const resp = await deps.coordinator.execute(this.agent_id, {
        ...target.request,
        headers: { ...target.request.headers, Origin: 'https://evil.attacker.com' },
      });
      const aco = resp.headers['access-control-allow-origin'];
      const acc = resp.headers['access-control-allow-credentials'];
      if (aco === 'https://evil.attacker.com' && acc === 'true') {
        findings.push(
          this.make_finding({
            category: 'CORS_MISCONFIGURATION',
            confidence: 0.97,
            severity: 'HIGH',
            title: 'CORS Misconfiguration (reflected Origin + credentials)',
            description: 'Access-Control-Allow-Origin이 임의 Origin을 반영하고 credentials=true - 크로스오리진 세션 탈취 가능',
            cwe: 'CWE-346',
            payload: 'Origin: https://evil.attacker.com',
            evidence: {
              blackbox: {
                request: target.request,
                response: resp,
                timing_ms: resp.timing_ms,
              },
            },
            remediation: 'Origin allowlist 사용, credentials=true 시 wildcard 금지',
            owasp_category: 'A05:2021 - Security Misconfiguration',
          }),
        );
      } else if (aco === '*') {
        findings.push(
          this.make_finding({
            category: 'CORS_MISCONFIGURATION',
            confidence: 0.6,
            severity: 'LOW',
            title: 'CORS wildcard',
            description: 'Access-Control-Allow-Origin: *',
            cwe: 'CWE-346',
            payload: '',
            evidence: {
              blackbox: {
                request: target.request,
                response: resp,
                timing_ms: resp.timing_ms,
              },
            },
            remediation: 'API가 인증 필요하면 wildcard 대신 allowlist',
          }),
        );
      }
    } catch {
      // ignore
    }
  }

  private async check_backup_files(
    deps: AgentDependencies,
    target: MiscTarget,
    findings: Finding[],
  ): Promise<void> {
    try {
      const url = new URL(target.request.url);
      const suffixes = ['.bak', '.old', '~', '.swp', '.orig', '.backup'];
      for (const suffix of suffixes) {
        const test_url = `${url.origin}${url.pathname}${suffix}`;
        const resp = await deps.coordinator.execute(this.agent_id, {
          method: 'GET',
          url: test_url,
          headers: {},
        });
        if (resp.status === 200 && resp.body.length > 0) {
          findings.push(
            this.make_finding({
              category: 'BACKUP_FILE_EXPOSURE',
              confidence: 0.9,
              severity: 'HIGH',
              title: `Backup file exposure: ${suffix}`,
              description: `${test_url} 가 200 OK 반환`,
              cwe: 'CWE-530',
              payload: test_url,
              evidence: {
                blackbox: {
                  request: { method: 'GET', url: test_url, headers: {} },
                  response: resp,
                  timing_ms: resp.timing_ms,
                },
              },
              remediation: '백업 파일을 웹 루트 외부로 이동, 접근 차단 규칙',
            }),
          );
        }
      }
    } catch {
      // ignore
    }
  }

  private async check_host_header(
    deps: AgentDependencies,
    target: MiscTarget,
    findings: Finding[],
  ): Promise<void> {
    try {
      const resp = await deps.coordinator.execute(this.agent_id, {
        ...target.request,
        headers: {
          ...target.request.headers,
          Host: 'attacker.com',
          'X-Forwarded-Host': 'attacker.com',
        },
      });
      if (resp.body.includes('attacker.com') || resp.headers['location']?.includes('attacker.com')) {
        findings.push(
          this.make_finding({
            category: 'HOST_HEADER_INJECTION',
            confidence: 0.9,
            severity: 'HIGH',
            title: 'Host Header Injection',
            description: '응답에 attacker.com이 반영됨 - 비밀번호 재설정 링크 탈취/캐시 포이즈닝 가능',
            cwe: 'CWE-644',
            payload: 'Host: attacker.com',
            evidence: {
              blackbox: {
                request: target.request,
                response: resp,
                timing_ms: resp.timing_ms,
              },
            },
            remediation: 'Host 헤더 allowlist 검증, 절대 URL 생성 시 환경변수 사용',
            owasp_category: 'A03:2021 - Injection',
          }),
        );
      }
    } catch {
      // ignore
    }
  }
}
