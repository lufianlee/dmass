import type { RequestCoordinator } from '../shared/request-coordinator';
import type { HttpRequest, HttpResponse } from '../shared/types/common';

export interface NoSQLiResult {
  detected: boolean;
  confidence: number;
  payload: string | null;
  evidence_response: HttpResponse | null;
  notes: string[];
}

/**
 * MongoDB NoSQL operator injection 탐지기.
 * scalar 파라미터를 $gt/$ne/$regex/$where/$exists 오퍼레이터로 치환해
 * 쿼리 로직 우회 여부를 검증.
 */
export class NoSQLInjectionDetector {
  constructor(private coordinator: RequestCoordinator, private agent_id: string) {}

  async detect(base_request: HttpRequest, field: string, baseline_value: string): Promise<NoSQLiResult> {
    const notes: string[] = [];
    const variants: Array<{ payload: unknown; label: string }> = [
      { payload: { $gt: '' }, label: '$gt' },
      { payload: { $ne: null }, label: '$ne' },
      { payload: { $regex: '.*' }, label: '$regex' },
      { payload: { $where: '1==1' }, label: '$where' },
      { payload: { $exists: true }, label: '$exists' },
    ];

    // baseline 요청으로 정상 응답 확보
    let baseline_resp: HttpResponse;
    try {
      baseline_resp = await this.send_with_field(base_request, field, baseline_value);
    } catch (err) {
      return {
        detected: false,
        confidence: 0,
        payload: null,
        evidence_response: null,
        notes: [`baseline 실패: ${err instanceof Error ? err.message : String(err)}`],
      };
    }

    for (const v of variants) {
      try {
        const resp = await this.send_with_field(base_request, field, v.payload);

        // 다른 결과 구조 또는 더 많은 데이터 반환 시 NoSQLi 의심
        const baseline_len = baseline_resp.body.length;
        const variant_len = resp.body.length;
        const ratio = variant_len > 0 ? variant_len / Math.max(baseline_len, 1) : 0;

        if (resp.status === 200 && ratio > 2) {
          return {
            detected: true,
            confidence: 0.85,
            payload: `${field}=${JSON.stringify(v.payload)}`,
            evidence_response: resp,
            notes: [
              ...notes,
              `operator=${v.label}`,
              `baseline len=${baseline_len}, variant len=${variant_len}, ratio=${ratio.toFixed(2)}`,
            ],
          };
        }

        // 다른 상태 코드지만 baseline=404일 때 variant=200이면 발견
        if (baseline_resp.status >= 400 && resp.status === 200) {
          return {
            detected: true,
            confidence: 0.8,
            payload: `${field}=${JSON.stringify(v.payload)}`,
            evidence_response: resp,
            notes: [...notes, `status change: baseline=${baseline_resp.status}, variant=${resp.status}`],
          };
        }
      } catch (err) {
        notes.push(`operator ${v.label} 실패: ${err instanceof Error ? err.message : String(err)}`);
      }
    }

    return {
      detected: false,
      confidence: 0,
      payload: null,
      evidence_response: null,
      notes,
    };
  }

  private async send_with_field(
    base: HttpRequest,
    field: string,
    value: unknown,
  ): Promise<HttpResponse> {
    const method = base.method.toUpperCase();
    const headers = { ...base.headers };

    if (method === 'GET') {
      // GET의 경우 scalar 값으로 변환
      try {
        const url = new URL(base.url);
        url.searchParams.set(field, typeof value === 'string' ? value : JSON.stringify(value));
        return this.coordinator.execute(this.agent_id, { ...base, url: url.toString() });
      } catch {
        // fallthrough
      }
    }

    // POST/PUT/PATCH - JSON 바디
    if (!headers['Content-Type'] && !headers['content-type']) {
      headers['Content-Type'] = 'application/json';
    }
    let body_obj: Record<string, unknown> = {};
    if (base.body) {
      try {
        body_obj = JSON.parse(base.body) as Record<string, unknown>;
      } catch {
        body_obj = {};
      }
    }
    body_obj[field] = value;
    return this.coordinator.execute(this.agent_id, {
      ...base,
      headers,
      body: JSON.stringify(body_obj),
    });
  }
}
