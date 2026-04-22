import type { RequestCoordinator } from '../shared/request-coordinator';
import type { HttpRequest, HttpResponse } from '../shared/types/common';
import type { SessionStore } from '../shared/session-store';

export interface BFLAResult {
  detected: boolean;
  confidence: number;
  privileged_endpoint: string;
  low_priv_response: HttpResponse | null;
  notes: string[];
}

/**
 * Broken Function Level Authorization.
 * 낮은 권한 계정이 관리자 엔드포인트에 접근 가능한지 확인.
 */
export class BFLADetector {
  constructor(
    private coordinator: RequestCoordinator,
    private agent_id: string,
    private session_store: SessionStore,
  ) {}

  async detect(admin_endpoint: HttpRequest): Promise<BFLAResult> {
    const low_priv_session =
      this.session_store.get('user_b') ??
      this.session_store.get('secondary') ??
      this.session_store.get('primary');

    if (!low_priv_session) {
      return {
        detected: false,
        confidence: 0,
        privileged_endpoint: admin_endpoint.url,
        low_priv_response: null,
        notes: ['저권한 계정 세션 없음'],
      };
    }

    const cookie_str = low_priv_session.cookies.cookies
      .map((c) => `${c.name}=${c.value}`)
      .join('; ');
    const headers = {
      ...admin_endpoint.headers,
      ...low_priv_session.headers,
      ...(cookie_str ? { Cookie: cookie_str } : {}),
    };

    try {
      const resp = await this.coordinator.execute(this.agent_id, { ...admin_endpoint, headers });
      if (resp.status === 200 && !/unauthorized|forbidden|not allowed/i.test(resp.body)) {
        return {
          detected: true,
          confidence: 0.9,
          privileged_endpoint: admin_endpoint.url,
          low_priv_response: resp,
          notes: ['저권한 계정이 관리자 엔드포인트 200 OK 수신'],
        };
      }
      return {
        detected: false,
        confidence: 0,
        privileged_endpoint: admin_endpoint.url,
        low_priv_response: resp,
        notes: [`저권한 계정 응답 상태: ${resp.status}`],
      };
    } catch (err) {
      return {
        detected: false,
        confidence: 0,
        privileged_endpoint: admin_endpoint.url,
        low_priv_response: null,
        notes: [`요청 실패: ${err instanceof Error ? err.message : String(err)}`],
      };
    }
  }
}
