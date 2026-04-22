import { v4 as uuid } from 'uuid';
import type { AgentDependencies } from '../../orchestrator/src/agent-spawner';
import type {
  HttpRequest,
  HttpResponse,
  Finding,
  Severity,
  VulnCategory,
} from './types/common';
import type { ToolSchema } from './types/llm';
import { stats } from './utils';
import { create_logger } from './logger';

const logger = create_logger('agent-toolkit');

export interface ToolExecContext {
  agent_id: string;
  findings_buffer: Finding[];
}

/**
 * LLM이 진단을 주도할 수 있도록 노출하는 공통 툴 세트.
 *
 * 각 VULN 에이전트는 AgentToolkit.get_tool_schemas()로 툴 목록을 받아
 * LLM에 전달하고, LLM의 tool_use 출력을 AgentToolkit.execute()로 실행.
 *
 * 모든 HTTP 호출은 RequestCoordinator를 거치므로 스코프/rate-limit 자동 적용.
 */
export class AgentToolkit {
  constructor(private deps: AgentDependencies) {}

  // ── 툴 스키마 목록 ────────────────────────────────────────
  get_tool_schemas(): ToolSchema[] {
    return [
      {
        name: 'http_request',
        description:
          '타겟에 HTTP 요청을 보낸다. 스코프 밖이거나 mutations 금지면 에러. 응답 상태, 헤더, 바디 반환.',
        input_schema: {
          type: 'object',
          properties: {
            method: { type: 'string', enum: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS'] },
            url: { type: 'string' },
            headers: { type: 'object', additionalProperties: { type: 'string' } },
            body: { type: 'string' },
            timeout_ms: { type: 'number' },
          },
          required: ['method', 'url'],
        },
      },
      {
        name: 'timing_baseline',
        description:
          '동일 요청을 N회 반복 전송해 평균 응답 시간과 표준편차를 측정한다. time-based SQLi/CMDi 기준선 확보용.',
        input_schema: {
          type: 'object',
          properties: {
            method: { type: 'string' },
            url: { type: 'string' },
            headers: { type: 'object', additionalProperties: { type: 'string' } },
            body: { type: 'string' },
            samples: { type: 'number', description: '측정 횟수 (기본 3)' },
          },
          required: ['method', 'url'],
        },
      },
      {
        name: 'compare_responses',
        description:
          '두 HTTP 응답의 유사도를 계산한다. Boolean-based SQLi 탐지 등에 사용. 길이 차이와 상태 코드 반환.',
        input_schema: {
          type: 'object',
          properties: {
            request_a: {
              type: 'object',
              properties: {
                method: { type: 'string' },
                url: { type: 'string' },
                headers: { type: 'object', additionalProperties: { type: 'string' } },
                body: { type: 'string' },
              },
              required: ['method', 'url'],
            },
            request_b: {
              type: 'object',
              properties: {
                method: { type: 'string' },
                url: { type: 'string' },
                headers: { type: 'object', additionalProperties: { type: 'string' } },
                body: { type: 'string' },
              },
              required: ['method', 'url'],
            },
            samples: { type: 'number' },
          },
          required: ['request_a', 'request_b'],
        },
      },
      {
        name: 'issue_oob_token',
        description:
          'OOB(out-of-band) 콜백용 고유 토큰을 발급한다. 반환값의 dns_domain / http_url 을 페이로드에 삽입해 blind 취약점 탐지.',
        input_schema: {
          type: 'object',
          properties: {},
        },
      },
      {
        name: 'check_oob_callback',
        description:
          'OOB 토큰에 콜백이 도착했는지 확인. blind SQLi/SSRF/CMDi 확정용.',
        input_schema: {
          type: 'object',
          properties: {
            token: { type: 'string' },
            wait_ms: { type: 'number', description: '대기 시간 (기본 8000ms)' },
          },
          required: ['token'],
        },
      },
      {
        name: 'get_session_info',
        description: '저장된 인증 세션 정보를 조회한다. 쿠키 및 Authorization 헤더를 요청에 수동 삽입할 때 사용.',
        input_schema: {
          type: 'object',
          properties: {
            label: { type: 'string', description: 'primary | user_b | admin 등' },
          },
        },
      },
      {
        name: 'record_finding',
        description:
          '확인된 취약점을 공식 finding으로 기록한다. 증거가 충분할 때만 호출. confidence 0.7 이상 권장.',
        input_schema: {
          type: 'object',
          properties: {
            category: {
              type: 'string',
              description: 'SQL_INJECTION, XSS_REFLECTED, IDOR, SSRF, JWT_VULNERABILITY 등',
            },
            severity: {
              type: 'string',
              enum: ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'],
            },
            status: {
              type: 'string',
              enum: ['hypothesis', 'probable', 'confirmed', 'validated'],
            },
            confidence: { type: 'number', description: '0.0 ~ 1.0' },
            title: { type: 'string' },
            description: { type: 'string' },
            cwe: { type: 'string', description: 'CWE-XX 형식' },
            payload: { type: 'string' },
            reproduction_steps: { type: 'array', items: { type: 'string' } },
            remediation: { type: 'string' },
            evidence_request: {
              type: 'object',
              description: '증거가 되는 HTTP 요청',
              properties: {
                method: { type: 'string' },
                url: { type: 'string' },
                headers: { type: 'object', additionalProperties: { type: 'string' } },
                body: { type: 'string' },
              },
            },
            evidence_response_status: { type: 'number' },
            evidence_response_snippet: {
              type: 'string',
              description: '응답 바디 중 핵심 증거 (예: DB 에러 메시지)',
            },
          },
          required: ['category', 'severity', 'confidence', 'title', 'description', 'cwe'],
        },
      },
      {
        name: 'conclude_diagnosis',
        description: '진단을 종료한다. 더 이상 테스트할 것이 없을 때 호출.',
        input_schema: {
          type: 'object',
          properties: {
            summary: { type: 'string' },
            tested_categories: { type: 'array', items: { type: 'string' } },
          },
          required: ['summary'],
        },
      },
    ];
  }

  // ── 툴 실행 디스패치 ──────────────────────────────────────
  async execute(
    tool_name: string,
    input: Record<string, unknown>,
    ctx: ToolExecContext,
  ): Promise<{ content: string; is_error: boolean; conclude?: boolean }> {
    try {
      switch (tool_name) {
        case 'http_request':
          return { content: await this.tool_http_request(input, ctx), is_error: false };
        case 'timing_baseline':
          return { content: await this.tool_timing_baseline(input, ctx), is_error: false };
        case 'compare_responses':
          return { content: await this.tool_compare_responses(input, ctx), is_error: false };
        case 'issue_oob_token':
          return { content: await this.tool_issue_oob(), is_error: false };
        case 'check_oob_callback':
          return { content: await this.tool_check_oob(input), is_error: false };
        case 'get_session_info':
          return { content: this.tool_get_session(input), is_error: false };
        case 'record_finding':
          return { content: this.tool_record_finding(input, ctx), is_error: false };
        case 'conclude_diagnosis':
          return { content: this.tool_conclude(input), is_error: false, conclude: true };
        default:
          return { content: `알 수 없는 툴: ${tool_name}`, is_error: true };
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      logger.warn({ message: 'tool 실행 실패', tool_name, error: msg });
      return { content: `툴 실행 오류: ${msg}`, is_error: true };
    }
  }

  // ── 개별 툴 구현 ──────────────────────────────────────────

  private async tool_http_request(
    input: Record<string, unknown>,
    ctx: ToolExecContext,
  ): Promise<string> {
    const req: HttpRequest = {
      method: String(input.method ?? 'GET'),
      url: String(input.url ?? ''),
      headers: (input.headers as Record<string, string>) ?? {},
      body: typeof input.body === 'string' ? input.body : undefined,
    };
    const timeout_ms = typeof input.timeout_ms === 'number' ? input.timeout_ms : undefined;
    const resp = await this.deps.coordinator.execute(ctx.agent_id, { ...req, timeout_ms });
    return this.serialize_response(resp);
  }

  private async tool_timing_baseline(
    input: Record<string, unknown>,
    ctx: ToolExecContext,
  ): Promise<string> {
    const samples = typeof input.samples === 'number' ? input.samples : 3;
    const req: HttpRequest = {
      method: String(input.method ?? 'GET'),
      url: String(input.url ?? ''),
      headers: (input.headers as Record<string, string>) ?? {},
      body: typeof input.body === 'string' ? input.body : undefined,
    };
    const times: number[] = [];
    const statuses: number[] = [];
    for (let i = 0; i < samples; i++) {
      try {
        const r = await this.deps.coordinator.execute(ctx.agent_id, req);
        times.push(r.timing_ms);
        statuses.push(r.status);
      } catch {
        times.push(0);
      }
    }
    const { avg, stddev } = stats(times);
    return JSON.stringify({
      samples: times,
      avg_ms: Math.round(avg),
      stddev_ms: Math.round(stddev),
      threshold_ms: Math.round(avg + 3 * Math.max(stddev, 100)),
      statuses,
    });
  }

  private async tool_compare_responses(
    input: Record<string, unknown>,
    ctx: ToolExecContext,
  ): Promise<string> {
    const req_a = input.request_a as Record<string, unknown>;
    const req_b = input.request_b as Record<string, unknown>;
    const samples = typeof input.samples === 'number' ? input.samples : 3;

    const build = (r: Record<string, unknown>): HttpRequest => ({
      method: String(r.method ?? 'GET'),
      url: String(r.url ?? ''),
      headers: (r.headers as Record<string, string>) ?? {},
      body: typeof r.body === 'string' ? r.body : undefined,
    });

    const a_responses: HttpResponse[] = [];
    const b_responses: HttpResponse[] = [];
    for (let i = 0; i < samples; i++) {
      try {
        a_responses.push(await this.deps.coordinator.execute(ctx.agent_id, build(req_a)));
      } catch {
        /* ignore */
      }
      try {
        b_responses.push(await this.deps.coordinator.execute(ctx.agent_id, build(req_b)));
      } catch {
        /* ignore */
      }
    }

    const a_lens = a_responses.map((r) => r.body.length);
    const b_lens = b_responses.map((r) => r.body.length);
    const a_stats = stats(a_lens);
    const b_stats = stats(b_lens);
    const len_diff = Math.abs(a_stats.avg - b_stats.avg);
    const pooled = Math.max(a_stats.stddev, b_stats.stddev, 10);

    return JSON.stringify({
      a_avg_len: Math.round(a_stats.avg),
      b_avg_len: Math.round(b_stats.avg),
      length_diff: Math.round(len_diff),
      pooled_stddev: Math.round(pooled),
      significant: len_diff > 2 * pooled && len_diff > 20,
      a_statuses: a_responses.map((r) => r.status),
      b_statuses: b_responses.map((r) => r.status),
      a_sample_snippet: a_responses[0]?.body.slice(0, 500) ?? '',
      b_sample_snippet: b_responses[0]?.body.slice(0, 500) ?? '',
    });
  }

  private async tool_issue_oob(): Promise<string> {
    if (!this.deps.oob_server) {
      return JSON.stringify({ error: 'OOB 서버가 비활성화되어 있습니다. --oob 플래그로 실행하세요.' });
    }
    const token = this.deps.oob_server.issue_token();
    return JSON.stringify({
      token: token.token,
      dns_domain: token.dns_domain,
      http_url: token.http_url,
    });
  }

  private async tool_check_oob(input: Record<string, unknown>): Promise<string> {
    if (!this.deps.oob_server) {
      return JSON.stringify({ error: 'OOB 서버 비활성화' });
    }
    const token = String(input.token ?? '');
    const wait_ms = typeof input.wait_ms === 'number' ? input.wait_ms : 8000;
    const cb = await this.deps.oob_server.wait_for_callback(token, wait_ms);
    if (cb) {
      return JSON.stringify({
        received: true,
        protocol: cb.protocol,
        source_ip: cb.source_ip,
        timestamp: cb.timestamp,
        dns_query: cb.dns_query,
        http_path: cb.http_path,
      });
    }
    return JSON.stringify({ received: false });
  }

  private tool_get_session(input: Record<string, unknown>): string {
    const label = String(input.label ?? 'primary');
    const session = this.deps.session_store.get(label);
    if (!session) {
      return JSON.stringify({ error: `세션 없음: ${label}`, available_labels: this.deps.session_store.labels() });
    }
    return JSON.stringify({
      label,
      auth_type: session.auth_type,
      cookies: session.cookies.cookies.map((c) => `${c.name}=${c.value}`).join('; '),
      headers: session.headers,
      expires_at: session.expires_at,
    });
  }

  private tool_record_finding(
    input: Record<string, unknown>,
    ctx: ToolExecContext,
  ): string {
    const evidence_req = input.evidence_request as
      | { method?: string; url?: string; headers?: Record<string, string>; body?: string }
      | undefined;

    const finding: Finding = {
      id: uuid(),
      category: (input.category as VulnCategory) ?? 'BUSINESS_LOGIC',
      status: (input.status as Finding['status']) ?? 'probable',
      confidence: typeof input.confidence === 'number' ? input.confidence : 0.7,
      severity: (input.severity as Severity) ?? 'MEDIUM',
      title: String(input.title ?? 'Untitled'),
      description: String(input.description ?? ''),
      evidence: evidence_req
        ? {
            blackbox: {
              request: {
                method: evidence_req.method ?? 'GET',
                url: evidence_req.url ?? '',
                headers: evidence_req.headers ?? {},
                body: evidence_req.body,
              },
              response: {
                status: typeof input.evidence_response_status === 'number'
                  ? input.evidence_response_status
                  : 0,
                headers: {},
                body: String(input.evidence_response_snippet ?? ''),
                timing_ms: 0,
              },
              timing_ms: 0,
            },
          }
        : {},
      cwe: String(input.cwe ?? ''),
      cvss_vector: '',
      cvss_score: 0,
      payload: String(input.payload ?? ''),
      reproduction_steps: Array.isArray(input.reproduction_steps)
        ? (input.reproduction_steps as string[])
        : [],
      chain_potential: 'medium',
      remediation: String(input.remediation ?? ''),
      owasp_category: '',
      created_at: new Date().toISOString(),
    };
    ctx.findings_buffer.push(finding);
    logger.info({
      message: 'LLM이 finding 기록',
      agent: ctx.agent_id,
      category: finding.category,
      severity: finding.severity,
      confidence: finding.confidence,
    });
    return JSON.stringify({ recorded: true, finding_id: finding.id });
  }

  private tool_conclude(input: Record<string, unknown>): string {
    return JSON.stringify({
      concluded: true,
      summary: String(input.summary ?? ''),
      tested: input.tested_categories ?? [],
    });
  }

  private serialize_response(resp: HttpResponse): string {
    const max_body = 4000;
    return JSON.stringify({
      status: resp.status,
      headers: resp.headers,
      body: resp.body.length > max_body
        ? resp.body.slice(0, max_body) + `...(+${resp.body.length - max_body} bytes)`
        : resp.body,
      body_length: resp.body.length,
      timing_ms: resp.timing_ms,
    });
  }
}
