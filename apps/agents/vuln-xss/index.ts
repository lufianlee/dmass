import { BaseVulnAgent } from '../shared/base-vuln-agent';
import { ContextIdentifier } from './context-identifier';
import { XSSPayloadGenerator } from './payload-generator';
import { DOMXSSAnalyzer } from './dom-xss-analyzer';
import { WAFEvasionLayer } from '../shared/waf-evasion-layer';
import type { AgentDependencies } from '../../orchestrator/src/agent-spawner';
import type { AgentOutput, Finding, HttpRequest, HttpResponse } from '../shared/types/common';
import type { CompressedState } from '../shared/types/scan-state';

export interface XSSTarget {
  request: HttpRequest;
  param_name: string;
  reflection_marker?: string;
  is_stored?: boolean;
  read_back_request?: HttpRequest;
}

export class VulnXSSAgent extends BaseVulnAgent {
  readonly agent_id = 'vuln-xss';

  constructor(private targets: XSSTarget[]) {
    super();
  }

  async run(_context: CompressedState, deps: AgentDependencies): Promise<AgentOutput> {
    const started = Date.now();
    const findings: Finding[] = [];

    const identifier = new ContextIdentifier();
    const generator = new XSSPayloadGenerator();
    const dom = new DOMXSSAnalyzer();

    // WAF 프로파일 적용 (set_waf_profile로 주입되어 있으면 evasion 사용)
    const evasion = this.waf_feedback
      ? new WAFEvasionLayer(
          // feedback loop 내부 profile을 재사용할 수 없으므로, 단순 패턴만 적용
          { detected: false, vendor: 'unknown', confidence: 0,
            bypass_strategy: { use_chunked_encoding: false, http_version: '1.1',
              add_noise_headers: false, preferred_encodings: ['url'],
              case_mutation: false, comment_injection: false, whitespace_variants: false,
              request_delay_ms: 100, jitter_ms: 50, vendor_specific: [] },
            block_response: { status_codes: [], body_signature: '', header_signature: '' } },
        )
      : null;

    for (const target of this.targets) {
      const marker = target.reflection_marker ?? `DMASSXSS${Math.random().toString(36).slice(2, 8)}`;

      // 1. 반사 위치 확인 (마커 삽입)
      let reflection_response: HttpResponse | null = null;
      try {
        reflection_response = await this.send_with_param(
          deps,
          target.request,
          target.param_name,
          marker,
        );
      } catch (err) {
        this.logger.warn({
          message: 'XSS 반사 탐지 실패',
          error: err instanceof Error ? err.message : String(err),
        });
        continue;
      }

      if (!reflection_response) continue;

      // Stored XSS: read-back 요청으로 확인
      let detection_response = reflection_response;
      if (target.is_stored && target.read_back_request) {
        try {
          detection_response = await deps.coordinator.execute(this.agent_id, target.read_back_request);
        } catch {
          continue;
        }
      }

      const analysis = identifier.analyze(
        detection_response.body,
        marker,
        detection_response.headers['content-type'],
      );

      if (!analysis.reflected) {
        continue;
      }

      // 2. 컨텍스트별 페이로드 시도
      const payloads = generator.generate(analysis.context);
      let successful_payload: string | null = null;
      let successful_resp: HttpResponse | null = null;

      for (const payload of payloads) {
        const variants = evasion ? evasion.generate_evasion_variants(payload, 'xss', 3) : [{ payload, request_modifiers: null, strategy_used: 'NONE', confidence_penalty: 0 }];
        for (const v of variants) {
          try {
            const resp = await this.send_with_param(
              deps,
              target.request,
              target.param_name,
              v.payload,
            );
            let check_resp: HttpResponse = resp;
            if (target.is_stored && target.read_back_request) {
              check_resp = await deps.coordinator.execute(this.agent_id, target.read_back_request);
            }
            // 페이로드가 raw로 반사되었는지 (인코딩 우회 성공)
            if (this.payload_reflected_executable(check_resp.body, v.payload, analysis.context)) {
              successful_payload = v.payload;
              successful_resp = check_resp;
              break;
            }
          } catch {
            // ignore
          }
        }
        if (successful_payload) break;
      }

      if (successful_payload && successful_resp) {
        findings.push(
          this.make_finding({
            category: target.is_stored ? 'XSS_STORED' : 'XSS_REFLECTED',
            confidence: 0.9,
            severity: target.is_stored ? 'HIGH' : 'HIGH',
            title: `${target.is_stored ? 'Stored' : 'Reflected'} XSS (${analysis.context})`,
            description: `파라미터 ${target.param_name} 가 ${analysis.context} 컨텍스트에 반사되어 XSS 페이로드 실행 가능`,
            cwe: 'CWE-79',
            payload: successful_payload,
            evidence: {
              blackbox: {
                request: target.request,
                response: successful_resp,
                timing_ms: successful_resp.timing_ms,
              },
            },
            remediation: '컨텍스트별 출력 인코딩 + CSP 적용',
            owasp_category: 'A03:2021 - Injection',
          }),
        );
      }

      // DOM XSS 분석 (응답 JS에서 source→sink)
      try {
        const dom_findings = dom.analyze(detection_response);
        for (const df of dom_findings) {
          findings.push(
            this.make_finding({
              category: 'XSS_DOM',
              confidence: df.confidence,
              severity: 'HIGH',
              title: `DOM XSS: ${df.source} → ${df.sink}`,
              description: `JS 코드 내 ${df.source} 가 ${df.sink} 에 도달 (${df.line_hint ?? ''})`,
              cwe: 'CWE-79',
              payload: '(DOM 분석)',
              evidence: {
                blackbox: {
                  request: target.request,
                  response: detection_response,
                  timing_ms: detection_response.timing_ms,
                },
              },
              remediation: 'source 변수를 sink에 전달하기 전 sanitize 또는 textContent 사용',
              owasp_category: 'A03:2021 - Injection',
            }),
          );
        }
      } catch (err) {
        this.logger.warn({
          message: 'DOM XSS 분석 실패',
          error: err instanceof Error ? err.message : String(err),
        });
      }
    }

    return this.build_output(
      `VULN-XSS: ${findings.length}개 발견`,
      findings,
      ['XSS_REFLECTED', 'XSS_STORED', 'XSS_DOM'],
      started,
    );
  }

  private async send_with_param(
    deps: AgentDependencies,
    base: HttpRequest,
    param: string,
    value: string,
  ): Promise<HttpResponse> {
    try {
      const url = new URL(base.url);
      if (url.searchParams.has(param) || base.method === 'GET') {
        url.searchParams.set(param, value);
        return deps.coordinator.execute(this.agent_id, { ...base, url: url.toString() });
      }
    } catch {
      // fallthrough
    }
    let body = base.body ?? '';
    if (body.trim().startsWith('{')) {
      try {
        const obj = JSON.parse(body) as Record<string, unknown>;
        obj[param] = value;
        body = JSON.stringify(obj);
      } catch {
        // ignore
      }
    } else {
      const p = new URLSearchParams(body);
      p.set(param, value);
      body = p.toString();
    }
    return deps.coordinator.execute(this.agent_id, { ...base, body });
  }

  private payload_reflected_executable(body: string, payload: string, context: string): boolean {
    // 인코딩되지 않고 raw로 들어갔는지 확인
    if (!body.includes(payload)) return false;
    // HTML 엔티티로만 나타나면 인코딩된 것
    if (body.includes(payload) && !body.includes(payload.replace(/</g, '&lt;'))) {
      // script_block 컨텍스트는 태그 없어도 실행 가능
      return true;
    }
    return context === 'script_block' || context === 'url' || body.includes(payload);
  }
}
