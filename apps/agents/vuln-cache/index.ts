import { BaseVulnAgent } from '../shared/base-vuln-agent';
import { CacheDetector, type CacheFinding } from './cache-detector';
import type { AgentDependencies } from '../../orchestrator/src/agent-spawner';
import type { AgentOutput, Finding, HttpRequest, Severity } from '../shared/types/common';
import type { CompressedState } from '../shared/types/scan-state';

export interface CacheTarget {
  request: HttpRequest;
}

/**
 * 웹 캐시 공격 진단(결정론): Web Cache Deception, unkeyed 헤더 캐시 포이즈닝,
 * Next.js 캐시 포이즈닝(CVE-2025-49826). 모든 프로빙은 GET 기반 비파괴.
 */
export class VulnCacheAgent extends BaseVulnAgent {
  readonly agent_id = 'vuln-cache';

  constructor(private targets: CacheTarget[]) {
    super();
  }

  async run(_context: CompressedState, deps: AgentDependencies): Promise<AgentOutput> {
    const started = Date.now();
    const findings: Finding[] = [];
    const detector = new CacheDetector(deps.coordinator, this.agent_id);

    for (const target of this.targets) {
      try {
        const results = await detector.detect(target.request);
        for (const r of results) {
          findings.push(this.to_finding(r));
        }
      } catch (err) {
        this.logger.warn({
          message: '캐시 공격 탐지 실패',
          url: target.request.url,
          error: err instanceof Error ? err.message : String(err),
        });
      }
    }

    return this.build_output(
      `VULN-CACHE: ${findings.length}개 발견`,
      findings,
      ['CACHE_POISONING'],
      started,
    );
  }

  private to_finding(r: CacheFinding): Finding {
    const meta = this.metadata(r);
    return this.make_finding({
      category: 'CACHE_POISONING',
      confidence: r.verdict.confidence,
      severity: meta.severity,
      status: 'probable',
      title: meta.title,
      description: `${meta.description} — ${r.verdict.reason}`,
      cwe: meta.cwe,
      payload: r.payload,
      evidence: {
        blackbox: {
          request: r.request,
          response: r.response,
          timing_ms: r.response.timing_ms,
        },
      },
      remediation: meta.remediation,
      owasp_category: 'A02:2025 - Security Misconfiguration',
      chain_potential: r.kind === 'WCD' ? 'high' : 'medium',
    });
  }

  private metadata(r: CacheFinding): {
    severity: Severity;
    title: string;
    description: string;
    cwe: string;
    remediation: string;
  } {
    switch (r.kind) {
      case 'WCD':
        return {
          severity: 'HIGH',
          title: 'Web Cache Deception (민감 응답 공용 캐시 저장)',
          description: 'static 확장자/경로 구분자로 위장한 URL이 동적·민감 응답을 캐시에 저장',
          cwe: 'CWE-525',
          remediation:
            'Origin이 실제 콘텐츠 타입 기반으로 캐시 결정, CDN에서 확장자 기반 캐시 규칙과 정적/동적 경로 분리, cache key에 전체 경로/쿠키 반영',
        };
      case 'HEADER_POISONING':
        return {
          severity: 'HIGH',
          title: 'Web Cache Poisoning (unkeyed 헤더 반영)',
          description: 'X-Forwarded-* 등 unkeyed 헤더가 캐시 가능한 응답에 반영되어 공용 캐시 오염 가능',
          cwe: 'CWE-444',
          remediation:
            '응답에 영향을 주는 모든 헤더를 캐시 키에 포함하거나 제거, 신뢰하지 않는 X-Forwarded-* 헤더 무시',
        };
      case 'NEXTJS_CACHE':
        return {
          severity: 'MEDIUM',
          title: 'Next.js 캐시 포이즈닝 (CVE-2025-49826 계열)',
          description: 'ISR/SSR 경로가 캐시 가능한 204 응답을 저장해 빈 페이지가 서빙되는 DoS',
          cwe: 'CWE-444',
          remediation: 'Next.js 15.1.8+ 업그레이드, CDN에서 204 응답 캐시 비활성화',
        };
    }
  }
}
