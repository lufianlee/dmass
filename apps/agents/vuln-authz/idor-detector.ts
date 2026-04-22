import type { RequestCoordinator } from '../shared/request-coordinator';
import type { HttpRequest, HttpResponse } from '../shared/types/common';
import type { SessionStore } from '../shared/session-store';

export interface IDORResult {
  detected: boolean;
  confidence: number;
  cross_account_response: HttpResponse | null;
  notes: string[];
}

/**
 * IDOR(Insecure Direct Object Reference) 탐지기.
 * 두 계정(primary, secondary)을 사용해 cross-account/cross-tenant 접근 차이를 관찰.
 */
export class IDORDetector {
  constructor(
    private coordinator: RequestCoordinator,
    private agent_id: string,
    private session_store: SessionStore,
  ) {}

  async detect(
    primary_account_request: HttpRequest,
    id_param_name: string,
    primary_resource_id: string,
  ): Promise<IDORResult> {
    const notes: string[] = [];

    // 1. primary 계정으로 baseline 요청 (정상)
    const primary_session = this.session_store.get('primary');
    const secondary_session = this.session_store.get('user_b') ?? this.session_store.get('secondary');

    if (!secondary_session) {
      return {
        detected: false,
        confidence: 0,
        cross_account_response: null,
        notes: ['secondary 계정 세션 없음 (scope.yaml additional_accounts 필요)'],
      };
    }

    const primary_resp = await this.send_with_session(primary_account_request, primary_session);
    notes.push(`primary 응답 상태: ${primary_resp?.status ?? 'err'}, 길이: ${primary_resp?.body.length ?? 0}`);

    if (!primary_resp || primary_resp.status >= 400) {
      return {
        detected: false,
        confidence: 0,
        cross_account_response: null,
        notes: [...notes, 'primary 요청 실패'],
      };
    }

    // 2. secondary 계정 세션으로 동일 리소스 접근 시도
    const cross_resp = await this.send_with_session(primary_account_request, secondary_session);
    notes.push(`cross-account 응답 상태: ${cross_resp?.status ?? 'err'}`);

    if (!cross_resp) {
      return { detected: false, confidence: 0, cross_account_response: null, notes };
    }

    // 응답 비교
    const same_status = cross_resp.status === primary_resp.status;
    const similar_length = Math.abs(cross_resp.body.length - primary_resp.body.length) < 50;
    const contains_primary_data = this.response_contains_resource_id(cross_resp, primary_resource_id);

    if (same_status && similar_length && cross_resp.status === 200) {
      return {
        detected: true,
        confidence: contains_primary_data ? 0.95 : 0.85,
        cross_account_response: cross_resp,
        notes: [...notes, `이상: 다른 계정이 primary 리소스(${primary_resource_id})에 동일 응답 수신`],
      };
    }

    // ID 변형 테스트 (primary 계정 내에서)
    const variations = this.id_variations(primary_resource_id);
    for (const var_id of variations) {
      const variant_req: HttpRequest = {
        ...primary_account_request,
        url: primary_account_request.url.replace(
          new RegExp(`${id_param_name}=${primary_resource_id}|/${primary_resource_id}(?=/|$)`),
          `${id_param_name}=${var_id}`,
        ),
      };
      const variant_resp = await this.send_with_session(variant_req, primary_session);
      if (variant_resp && variant_resp.status === 200 && variant_resp.body.length > 100) {
        return {
          detected: true,
          confidence: 0.8,
          cross_account_response: variant_resp,
          notes: [...notes, `ID 변형 ${var_id} 도 접근 성공 (인가 검증 약함)`],
        };
      }
    }

    return { detected: false, confidence: 0, cross_account_response: null, notes };
  }

  private async send_with_session(
    base: HttpRequest,
    session: ReturnType<SessionStore['get']>,
  ): Promise<HttpResponse | null> {
    if (!session) return null;
    const cookie_str = session.cookies.cookies
      .map((c) => `${c.name}=${c.value}`)
      .join('; ');
    const headers = {
      ...base.headers,
      ...session.headers,
      ...(cookie_str ? { Cookie: cookie_str } : {}),
    };
    try {
      return await this.coordinator.execute(this.agent_id, { ...base, headers });
    } catch {
      return null;
    }
  }

  private id_variations(id: string): string[] {
    const out: string[] = [];
    const n = parseInt(id, 10);
    if (!isNaN(n)) {
      out.push(String(n + 1), String(n - 1), String(n + 10), '1', '0');
    }
    // UUID의 경우 마지막 숫자 증감
    if (/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(id)) {
      const last_char = id.slice(-1);
      const next = String.fromCharCode(last_char.charCodeAt(0) + 1);
      out.push(id.slice(0, -1) + next);
    }
    return out;
  }

  private response_contains_resource_id(resp: HttpResponse, id: string): boolean {
    return resp.body.includes(id);
  }
}
