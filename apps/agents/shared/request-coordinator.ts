import type { AxiosInstance, AxiosRequestConfig, AxiosResponse } from 'axios';
import { TokenBucket } from './token-bucket';
import { ScopeGuard } from '../../cli/src/scope-guard';
import { create_http_client } from './http-client';
import { sleep, jitter } from './utils';
import { create_logger } from './logger';
import type { ScopeConfig } from './types/scope';
import type { ScanInterruption } from './types/scan-state';
import type { HttpRequest, HttpResponse } from './types/common';

const logger = create_logger('request-coordinator');

export interface CoordinatedRequest extends HttpRequest {
  /** 재시도 여부 */
  allow_retry?: boolean;
  /** 타임아웃 */
  timeout_ms?: number;
}

export interface CoordinatorCallbacks {
  /** 스캔 중단 이벤트 콜백 (IP 차단, 예산 초과 등) */
  on_interruption?: (event: ScanInterruption) => Promise<'CONTINUE' | 'PAUSE' | 'ABORT'>;
}

/**
 * 모든 에이전트가 공유하는 전역 요청 조율기.
 *
 * 보장 사항:
 * - ScopeGuard 위반 시 ScopeViolationError throw
 * - Token Bucket 기반 전역 rate limit
 * - 동일 엔드포인트 최소 간격 200ms + jitter
 * - 429/503 연속 3회 탐지 시 Retry-After 기반 일시 중단
 */
export class RequestCoordinator {
  private token_bucket: TokenBucket;
  private per_endpoint_last_hit: Map<string, number> = new Map();
  private http: AxiosInstance;
  private global_request_count = 0;
  private consecutive_429_count = 0;
  private paused = false;
  private readonly PAUSE_THRESHOLD = 3;
  private readonly MIN_ENDPOINT_INTERVAL_MS = 200;
  private readonly ENDPOINT_JITTER_MS = 50;

  constructor(
    private scope_guard: ScopeGuard,
    private callbacks: CoordinatorCallbacks = {},
    options: { use_burp_proxy?: boolean } = {},
  ) {
    const scope = scope_guard.get_scope_config();
    const max_rps = scope.constraints.max_requests_per_second;

    if (max_rps <= 0) {
      throw new Error(
        'max_requests_per_second 는 0보다 커야 합니다 (scope.yaml 확인)',
      );
    }

    this.token_bucket = new TokenBucket({
      rate: max_rps,
      burst: max_rps * 3,
    });

    this.http = create_http_client({
      timeout: scope.constraints.request_timeout_ms,
      use_burp_proxy: options.use_burp_proxy,
    });
  }

  /**
   * 조율된 HTTP 요청 실행.
   * 모든 에이전트는 직접 axios 호출 대신 이 메서드를 사용해야 한다.
   */
  async execute(agent_id: string, request: CoordinatedRequest): Promise<HttpResponse> {
    // 1. 스코프 강제
    this.scope_guard.assert_in_scope(request.url);
    this.scope_guard.assert_mutation_allowed(request.method, request.url);

    // 2. 일시 중단 상태면 대기
    while (this.paused) {
      await sleep(1000);
    }

    // 3. 전역 rate limit (토큰 버킷)
    await this.token_bucket.consume();

    // 4. 동일 엔드포인트 최소 간격 강제
    const endpoint_key = this.endpoint_key(request);
    const last = this.per_endpoint_last_hit.get(endpoint_key) ?? 0;
    const elapsed = Date.now() - last;
    if (elapsed < this.MIN_ENDPOINT_INTERVAL_MS) {
      const wait = this.MIN_ENDPOINT_INTERVAL_MS - elapsed + jitter(this.ENDPOINT_JITTER_MS);
      await sleep(wait);
    }
    this.per_endpoint_last_hit.set(endpoint_key, Date.now());

    // 5. 실제 요청 전송
    const axios_config: AxiosRequestConfig = {
      method: request.method,
      url: request.url,
      headers: request.headers,
      data: request.body,
      timeout: request.timeout_ms ?? undefined,
    };

    const start = Date.now();
    let resp: AxiosResponse;
    try {
      resp = await this.http.request(axios_config);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      logger.warn({
        message: 'HTTP 요청 에러',
        agent: agent_id,
        url: request.url,
        method: request.method,
        error: msg,
      });
      throw new Error(`HTTP 요청 실패: ${msg}`);
    }
    const timing_ms = Date.now() - start;
    this.global_request_count++;

    // 6. Rate limit/차단 탐지
    await this.handle_rate_limit(resp.status, resp.headers);

    return {
      status: resp.status,
      headers: this.normalize_headers(resp.headers),
      body: typeof resp.data === 'string' ? resp.data : JSON.stringify(resp.data),
      timing_ms,
    };
  }

  private async handle_rate_limit(
    status: number,
    headers: unknown,
  ): Promise<void> {
    if (status === 429 || status === 503) {
      this.consecutive_429_count++;
      const retry_after = this.parse_retry_after(headers);

      if (this.consecutive_429_count >= this.PAUSE_THRESHOLD) {
        const pause_ms = (retry_after ?? 60) * 1000 * 2;

        logger.warn({
          message: `Rate limit 임계값 도달 (${this.consecutive_429_count}회 연속). ${pause_ms / 1000}초 중단.`,
        });

        this.paused = true;

        // 콜백에게 어떻게 처리할지 결정권 넘김
        const decision = await this.invoke_interruption({
          type: status === 503 ? 'IP_BLOCKED' : 'RATE_LIMITED',
          message: `${status} 응답 ${this.consecutive_429_count}회 연속`,
          retry_after_ms: pause_ms,
          timestamp: new Date().toISOString(),
        });

        if (decision === 'ABORT') {
          this.paused = false;
          throw new Error('스캔 중단: 콜백이 ABORT 요청');
        }

        await sleep(pause_ms);
        this.consecutive_429_count = 0;
        this.paused = false;
      }
    } else {
      this.consecutive_429_count = 0;
    }
  }

  private async invoke_interruption(
    event: ScanInterruption,
  ): Promise<'CONTINUE' | 'PAUSE' | 'ABORT'> {
    if (this.callbacks.on_interruption) {
      try {
        return await this.callbacks.on_interruption(event);
      } catch (err) {
        logger.warn({
          message: 'on_interruption 콜백 실패',
          error: err instanceof Error ? err.message : String(err),
        });
      }
    }
    return 'CONTINUE';
  }

  private endpoint_key(request: HttpRequest): string {
    try {
      const url = new URL(request.url);
      return `${request.method.toUpperCase()}:${url.origin}${url.pathname}`;
    } catch {
      return `${request.method.toUpperCase()}:${request.url}`;
    }
  }

  private parse_retry_after(headers: unknown): number | null {
    if (!headers || typeof headers !== 'object') return null;
    const h = headers as Record<string, unknown>;
    const value = h['retry-after'] ?? h['Retry-After'];
    if (!value) return null;
    const parsed = parseInt(String(value), 10);
    return isNaN(parsed) ? null : parsed;
  }

  private normalize_headers(raw: unknown): Record<string, string> {
    const out: Record<string, string> = {};
    if (!raw || typeof raw !== 'object') return out;
    for (const [k, v] of Object.entries(raw as Record<string, unknown>)) {
      if (typeof v === 'string') out[k.toLowerCase()] = v;
      else if (Array.isArray(v)) out[k.toLowerCase()] = v.join(', ');
      else if (v !== undefined && v !== null) out[k.toLowerCase()] = String(v);
    }
    return out;
  }

  get_stats() {
    return {
      total_requests: this.global_request_count,
      consecutive_429: this.consecutive_429_count,
      paused: this.paused,
      current_tokens: this.token_bucket.current_tokens,
    };
  }
}
