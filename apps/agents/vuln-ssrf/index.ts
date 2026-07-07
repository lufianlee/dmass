import { BaseVulnAgent } from '../shared/base-vuln-agent';
import { SSRFDetector } from './ssrf-detector';
import { CloudMetadataProber } from './cloud-metadata-prober';
import type { AgentDependencies } from '../../orchestrator/src/agent-spawner';
import type { AgentOutput, Finding, HttpRequest } from '../shared/types/common';
import type { CompressedState } from '../shared/types/scan-state';

export interface SSRFTarget {
  request: HttpRequest;
  url_param: string;
  baseline_value: string;
}

export class VulnSSRFAgent extends BaseVulnAgent {
  readonly agent_id = 'vuln-ssrf';

  constructor(private targets: SSRFTarget[]) {
    super();
  }

  async run(_context: CompressedState, deps: AgentDependencies): Promise<AgentOutput> {
    const started = Date.now();
    const findings: Finding[] = [];

    const ssrf = new SSRFDetector(deps.coordinator, this.agent_id, deps.oob_server);
    const metadata = new CloudMetadataProber(deps.coordinator, this.agent_id);

    for (const target of this.targets) {
      try {
        const r = await ssrf.detect(target.request, target.url_param, target.baseline_value);
        if (r.detected) {
          findings.push(
            this.make_finding({
              category: r.technique === 'oob' ? 'BLIND_SSRF' : 'SSRF',
              confidence: r.confidence,
              severity: r.cloud_indicators.length > 0 ? 'CRITICAL' : 'HIGH',
              title:
                r.cloud_indicators.length > 0
                  ? `SSRF → Cloud Metadata (${r.cloud_indicators.join(', ')})`
                  : `Server-Side Request Forgery (${r.technique})`,
              description: r.cloud_indicators.length > 0
                ? `SSRF로 ${r.cloud_indicators.join(', ')} 메타데이터 서비스 접근 성공`
                : 'SSRF 취약점 탐지',
              cwe: 'CWE-918',
              payload: r.payload ?? '',
              evidence: r.evidence_response
                ? {
                    blackbox: {
                      request: target.request,
                      response: r.evidence_response,
                      timing_ms: r.evidence_response.timing_ms,
                    },
                  }
                : {},
              remediation:
                '내부 IP 대역 차단, URL 스킴 화이트리스트(https만), 메타데이터 엔드포인트 차단',
              owasp_category: 'A10:2021 - Server-Side Request Forgery',
              chain_potential: 'high',
            }),
          );

          // 클라우드 메타데이터 프로빙 (직접/우회 기법에서 응답 반사가 확인된 경우)
          if (r.detected && (r.technique === 'direct' || r.technique === 'bypass')) {
            try {
              const meta_results = await metadata.probe_all(target.request, target.url_param);
              for (const m of meta_results) {
                if (m.accessible) {
                  findings.push(
                    this.make_finding({
                      category: 'CLOUD_METADATA_EXPOSURE',
                      confidence: 0.98,
                      severity: 'CRITICAL',
                      title: `Cloud Metadata 노출 (${m.provider.toUpperCase()})`,
                      description: m.leaked_data ?? '',
                      cwe: 'CWE-918',
                      payload: `SSRF → ${m.provider} metadata`,
                      evidence: m.evidence
                        ? {
                            blackbox: {
                              request: target.request,
                              response: m.evidence,
                              timing_ms: m.evidence.timing_ms,
                            },
                          }
                        : {},
                      remediation: '메타데이터 IP 대역 방화벽 차단, IMDSv2 강제',
                      owasp_category: 'A10:2021 - Server-Side Request Forgery',
                      chain_potential: 'high',
                    }),
                  );
                }
              }
            } catch (err) {
              this.logger.warn({
                message: 'Cloud metadata 프로빙 실패',
                error: err instanceof Error ? err.message : String(err),
              });
            }
          }
        }
      } catch (err) {
        this.logger.warn({
          message: 'SSRF 탐지 실패',
          error: err instanceof Error ? err.message : String(err),
        });
      }
    }

    return this.build_output(
      `VULN-SSRF: ${findings.length}개 발견`,
      findings,
      ['SSRF', 'BLIND_SSRF', 'CLOUD_METADATA_EXPOSURE'],
      started,
    );
  }
}
