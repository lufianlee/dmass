import type { RequestCoordinator } from '../shared/request-coordinator';
import type { HttpRequest, HttpResponse } from '../shared/types/common';

export interface MassAssignmentResult {
  detected: boolean;
  injected_fields: string[];
  confidence: number;
  evidence_response: HttpResponse | null;
  notes: string[];
}

// 취약 벤치마크 앱들에서 반복적으로 유효성이 확인된 권한 필드 목록.
// CREATE/UPDATE 요청 body에 주입 후 응답에 반영되는지로 취약성 판단.
const PRIVILEGED_FIELDS = [
  'role', 'isAdmin', 'is_admin', 'admin', 'user_level',
  'permission', 'permissions', 'credits', 'balance',
  'verified', 'confirmed', 'email_verified', 'active',
  'status', 'account_type', 'subscription_level',
  'groups', 'scopes', 'capabilities', 'tier', 'plan',
];

export class MassAssignmentDetector {
  constructor(private coordinator: RequestCoordinator, private agent_id: string) {}

  async detect(base_request: HttpRequest): Promise<MassAssignmentResult> {
    const notes: string[] = [];
    if (!['POST', 'PUT', 'PATCH'].includes(base_request.method.toUpperCase())) {
      return {
        detected: false,
        injected_fields: [],
        confidence: 0,
        evidence_response: null,
        notes: ['PUT/POST/PATCH가 아님'],
      };
    }

    // baseline 전송
    let baseline_resp: HttpResponse;
    try {
      baseline_resp = await this.coordinator.execute(this.agent_id, base_request);
    } catch (err) {
      return {
        detected: false,
        injected_fields: [],
        confidence: 0,
        evidence_response: null,
        notes: [`baseline 실패: ${err instanceof Error ? err.message : String(err)}`],
      };
    }

    const injected_fields: string[] = [];
    let last_resp: HttpResponse | null = null;

    // PRIVILEGED_FIELDS 삽입해서 비교
    for (const field of PRIVILEGED_FIELDS) {
      const new_body = this.inject_field(base_request.body ?? '', field, this.test_value(field));
      try {
        const resp = await this.coordinator.execute(this.agent_id, {
          ...base_request,
          body: new_body,
        });
        last_resp = resp;

        // 응답 바디에 해당 필드가 새로운 값으로 반영되면 성공
        if (this.field_reflected(resp.body, field, this.test_value(field))) {
          injected_fields.push(field);
          notes.push(`${field}: 응답에 반영됨`);
        }

        // 상태 코드가 baseline과 다르면 부분적 인지
        if (resp.status < 400 && baseline_resp.status < 400 && resp.status !== baseline_resp.status) {
          notes.push(`${field}: 상태 ${baseline_resp.status} → ${resp.status}`);
        }
      } catch {
        // ignore
      }
    }

    return {
      detected: injected_fields.length > 0,
      injected_fields,
      confidence: injected_fields.length >= 3 ? 0.95 : injected_fields.length > 0 ? 0.8 : 0,
      evidence_response: last_resp,
      notes,
    };
  }

  private inject_field(body: string, field: string, value: unknown): string {
    if (!body) {
      return JSON.stringify({ [field]: value });
    }
    if (body.trim().startsWith('{')) {
      try {
        const obj = JSON.parse(body) as Record<string, unknown>;
        obj[field] = value;
        return JSON.stringify(obj);
      } catch {
        // ignore
      }
    }
    // form-urlencoded
    const p = new URLSearchParams(body);
    p.set(field, String(value));
    return p.toString();
  }

  private test_value(field: string): unknown {
    if (/^(role|user_level|account_type|plan|tier)$/i.test(field)) return 'admin';
    if (/^(admin|isAdmin|is_admin|verified|confirmed|email_verified|active)$/i.test(field)) {
      return true;
    }
    if (/(credits|balance)/i.test(field)) return 999999;
    if (/(permissions|groups|scopes|capabilities)/i.test(field)) return ['admin'];
    return 'dmass_test';
  }

  private field_reflected(body: string, field: string, value: unknown): boolean {
    try {
      const parsed = JSON.parse(body) as unknown;
      return this.deep_contains(parsed, field, value);
    } catch {
      // fallback: 문자열 매칭
      return body.includes(`"${field}"`) && body.includes(String(value));
    }
  }

  private deep_contains(obj: unknown, field: string, value: unknown): boolean {
    if (obj === null || typeof obj !== 'object') return false;
    const o = obj as Record<string, unknown>;
    if (field in o && JSON.stringify(o[field]) === JSON.stringify(value)) return true;
    for (const v of Object.values(o)) {
      if (this.deep_contains(v, field, value)) return true;
    }
    return false;
  }
}
