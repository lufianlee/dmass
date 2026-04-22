import type { RequestCoordinator } from '../shared/request-coordinator';
import type { HttpRequest } from '../shared/types/common';
import { stats } from '../shared/utils';

export interface SmugglingResult {
  detected: boolean;
  variant: 'CL.TE' | 'TE.CL' | 'TE.TE' | 'none';
  confidence: number;
  notes: string[];
}

export class HTTPSmugglingDetector {
  constructor(private coordinator: RequestCoordinator, private agent_id: string) {}

  /**
   * 타이밍 기반 CL.TE/TE.CL 탐지.
   * 페이로드가 완성되지 않은 청크를 보내면 백엔드가 대기 → 지연.
   */
  async probe(target_url: string): Promise<SmugglingResult> {
    const notes: string[] = [];
    const baseline_times: number[] = [];

    const baseline: HttpRequest = {
      method: 'POST',
      url: target_url,
      headers: { 'Content-Length': '6' },
      body: 'normal',
    };

    for (let i = 0; i < 3; i++) {
      try {
        const r = await this.coordinator.execute(this.agent_id, baseline);
        baseline_times.push(r.timing_ms);
      } catch {
        baseline_times.push(0);
      }
    }

    const { avg, stddev } = stats(baseline_times);
    const threshold = avg + 3 * Math.max(stddev, 200);

    // CL.TE probe: 프론트엔드는 CL, 백엔드는 TE 우선
    const cl_te_body = '0\r\n\r\nG';
    try {
      const resp = await this.coordinator.execute(this.agent_id, {
        method: 'POST',
        url: target_url,
        headers: {
          'Content-Length': '6',
          'Transfer-Encoding': 'chunked',
        },
        body: cl_te_body,
        timeout_ms: 15_000,
      });
      if (resp.timing_ms > threshold && resp.timing_ms > 5000) {
        return {
          detected: true,
          variant: 'CL.TE',
          confidence: 0.75,
          notes: [`baseline avg=${avg.toFixed(0)}ms`, `CL.TE actual=${resp.timing_ms}ms`],
        };
      }
    } catch (err) {
      notes.push(`CL.TE 실패: ${err instanceof Error ? err.message : String(err)}`);
    }

    // TE.CL probe
    const te_cl_body = '3\r\nfoo\r\n0\r\n\r\nX';
    try {
      const resp = await this.coordinator.execute(this.agent_id, {
        method: 'POST',
        url: target_url,
        headers: {
          'Content-Length': String(te_cl_body.length - 1),
          'Transfer-Encoding': 'chunked',
        },
        body: te_cl_body,
        timeout_ms: 15_000,
      });
      if (resp.timing_ms > threshold && resp.timing_ms > 5000) {
        return {
          detected: true,
          variant: 'TE.CL',
          confidence: 0.7,
          notes: [...notes, `TE.CL actual=${resp.timing_ms}ms`],
        };
      }
    } catch (err) {
      notes.push(`TE.CL 실패: ${err instanceof Error ? err.message : String(err)}`);
    }

    // TE.TE (모호한 헤더)
    try {
      const resp = await this.coordinator.execute(this.agent_id, {
        method: 'POST',
        url: target_url,
        headers: {
          'Content-Length': '4',
          'Transfer-Encoding': 'chunked',
          'Transfer-Encoding ': 'xchunked',
        },
        body: '0\r\n\r\n',
        timeout_ms: 15_000,
      });
      if (resp.status >= 500) {
        return {
          detected: true,
          variant: 'TE.TE',
          confidence: 0.6,
          notes: [...notes, `TE.TE 5xx: ${resp.status}`],
        };
      }
    } catch (err) {
      notes.push(`TE.TE 실패: ${err instanceof Error ? err.message : String(err)}`);
    }

    return { detected: false, variant: 'none', confidence: 0, notes };
  }
}
