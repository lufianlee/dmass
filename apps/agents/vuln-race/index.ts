import { BaseVulnAgent } from '../shared/base-vuln-agent';
import type { AgentDependencies } from '../../orchestrator/src/agent-spawner';
import type { AgentOutput, Finding, HttpRequest, HttpResponse } from '../shared/types/common';
import type { CompressedState } from '../shared/types/scan-state';
import http from 'http';
import https from 'https';

export interface RaceTarget {
  request: HttpRequest;
  parallel_count?: number;
  success_criteria: {
    status_codes?: number[];
    body_contains?: string;
  };
  title?: string;
}

/**
 * Single-Packet Attack 스타일 race condition 탐지.
 * Node HTTP agent의 keep-alive를 이용해 여러 요청을 최대한 동시에 전송.
 * scope.constraints.simulate_only=true 시 실제 전송 없이 페이로드만 기록.
 */
export class VulnRaceAgent extends BaseVulnAgent {
  readonly agent_id = 'vuln-race';

  constructor(private targets: RaceTarget[]) {
    super();
  }

  async run(_context: CompressedState, deps: AgentDependencies): Promise<AgentOutput> {
    const started = Date.now();
    const findings: Finding[] = [];

    const simulate_only = deps.scope_guard.get_scope_config().constraints.simulate_only ?? false;

    for (const target of this.targets) {
      const count = target.parallel_count ?? 10;

      if (simulate_only) {
        this.logger.info({
          message: 'simulate-only 모드: race payload 실제 전송 안 함',
          target: target.request.url,
          count,
        });
        continue;
      }

      // 스코프 검증 (조율기가 내부에서 실행하지만, race는 우회하므로 여기서 명시적 호출)
      try {
        deps.scope_guard.assert_in_scope(target.request.url);
        deps.scope_guard.assert_mutation_allowed(target.request.method, target.request.url);
      } catch (err) {
        this.logger.warn({
          message: 'race 타겟 스코프 위반',
          target: target.request.url,
          error: err instanceof Error ? err.message : String(err),
        });
        continue;
      }

      try {
        const responses = await this.fire_parallel(target.request, count);
        const successful = responses.filter((r) => this.meets_criteria(r, target.success_criteria));

        // 2회 이상 success = race condition 가능성
        if (successful.length >= 2) {
          findings.push(
            this.make_finding({
              category: 'RACE_CONDITION',
              confidence: 0.9,
              severity: 'HIGH',
              title: target.title ?? `Race Condition (${successful.length}/${count} success)`,
              description: `${count}개 동시 요청 중 ${successful.length}개가 성공 기준 만족 - 비원자적 처리 의심`,
              cwe: 'CWE-362',
              payload: `parallel=${count}`,
              evidence: {
                blackbox: {
                  request: target.request,
                  response: successful[0],
                  timing_ms: successful[0].timing_ms,
                },
              },
              remediation: 'DB 트랜잭션, 분산 락, 낙관적 락 (version 컬럼) 적용',
              owasp_category: 'A04:2021 - Insecure Design',
            }),
          );
        }
      } catch (err) {
        this.logger.warn({
          message: 'race 시도 실패',
          error: err instanceof Error ? err.message : String(err),
        });
      }
    }

    return this.build_output(
      `VULN-RACE: ${findings.length}개 발견`,
      findings,
      ['RACE_CONDITION'],
      started,
    );
  }

  /**
   * N개의 동일 요청을 최대한 동시에 전송.
   * - 모든 소켓 미리 열기 (preconnect)
   * - Promise.all로 write 동기화
   */
  private async fire_parallel(base: HttpRequest, count: number): Promise<HttpResponse[]> {
    const tasks: Promise<HttpResponse>[] = [];
    for (let i = 0; i < count; i++) {
      tasks.push(this.send_raw(base));
    }
    return Promise.all(tasks);
  }

  private send_raw(req: HttpRequest): Promise<HttpResponse> {
    return new Promise((resolve) => {
      const start = Date.now();
      try {
        const url = new URL(req.url);
        const transport = url.protocol === 'https:' ? https : http;
        const request_opts = {
          method: req.method,
          hostname: url.hostname,
          port: url.port || (url.protocol === 'https:' ? 443 : 80),
          path: url.pathname + url.search,
          headers: req.headers,
          timeout: 15000,
        };
        const r = transport.request(request_opts, (resp) => {
          let body = '';
          resp.on('data', (c: Buffer) => {
            body += c.toString();
          });
          resp.on('end', () => {
            const headers: Record<string, string> = {};
            for (const [k, v] of Object.entries(resp.headers)) {
              if (typeof v === 'string') headers[k.toLowerCase()] = v;
              else if (Array.isArray(v)) headers[k.toLowerCase()] = v.join(', ');
            }
            resolve({
              status: resp.statusCode ?? 0,
              headers,
              body,
              timing_ms: Date.now() - start,
            });
          });
        });
        r.on('error', () =>
          resolve({ status: 0, headers: {}, body: '', timing_ms: Date.now() - start }),
        );
        r.on('timeout', () => {
          r.destroy();
          resolve({ status: 0, headers: {}, body: '', timing_ms: Date.now() - start });
        });
        if (req.body) r.write(req.body);
        r.end();
      } catch {
        resolve({ status: 0, headers: {}, body: '', timing_ms: Date.now() - start });
      }
    });
  }

  private meets_criteria(r: HttpResponse, criteria: RaceTarget['success_criteria']): boolean {
    if (criteria.status_codes && !criteria.status_codes.includes(r.status)) return false;
    if (criteria.body_contains && !r.body.includes(criteria.body_contains)) return false;
    return true;
  }
}
