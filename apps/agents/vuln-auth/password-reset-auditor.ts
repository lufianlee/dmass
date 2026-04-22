import type { RequestCoordinator } from '../shared/request-coordinator';
import type { HttpResponse } from '../shared/types/common';

export type ResetIssue =
  | 'HOST_HEADER_INJECTION'
  | 'TOKEN_PREDICTABLE'
  | 'TOKEN_NO_EXPIRY'
  | 'USER_ENUMERATION'
  | 'TOKEN_REUSE';

export interface ResetFinding {
  kind: ResetIssue;
  confidence: number;
  notes: string[];
  evidence: HttpResponse | null;
}

export class PasswordResetAuditor {
  constructor(private coordinator: RequestCoordinator, private agent_id: string) {}

  async audit(reset_endpoint: string, known_username: string): Promise<ResetFinding[]> {
    const issues: ResetFinding[] = [];

    // 1. Host Header Injection
    try {
      const resp = await this.coordinator.execute(this.agent_id, {
        method: 'POST',
        url: reset_endpoint,
        headers: {
          Host: 'attacker.com',
          'X-Forwarded-Host': 'attacker.com',
        },
        body: JSON.stringify({ email: known_username }),
      });
      if (resp.body.includes('attacker.com')) {
        issues.push({
          kind: 'HOST_HEADER_INJECTION',
          confidence: 0.9,
          notes: ['응답에 attacker.com이 반영됨 → 비밀번호 재설정 링크 탈취 가능'],
          evidence: resp,
        });
      }
    } catch {
      // ignore
    }

    // 2. User enumeration (존재하는 사용자 vs 없는 사용자 응답 차이)
    try {
      const exists_resp = await this.coordinator.execute(this.agent_id, {
        method: 'POST',
        url: reset_endpoint,
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email: known_username }),
      });
      const fake_resp = await this.coordinator.execute(this.agent_id, {
        method: 'POST',
        url: reset_endpoint,
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email: `nonexistent-dmass-${Date.now()}@example.com` }),
      });
      const len_diff = Math.abs(exists_resp.body.length - fake_resp.body.length);
      const status_diff = exists_resp.status !== fake_resp.status;
      if (len_diff > 20 || status_diff) {
        issues.push({
          kind: 'USER_ENUMERATION',
          confidence: 0.75,
          notes: [
            `응답 차이: 길이 ${exists_resp.body.length} vs ${fake_resp.body.length}`,
            `상태: ${exists_resp.status} vs ${fake_resp.status}`,
          ],
          evidence: exists_resp,
        });
      }
    } catch {
      // ignore
    }

    return issues;
  }
}
