import type { RequestCoordinator } from '../shared/request-coordinator';
import type { HttpResponse } from '../shared/types/common';

export interface SessionIssue {
  kind:
    | 'WEAK_COOKIE_FLAGS'
    | 'PREDICTABLE_SESSION_ID'
    | 'SESSION_FIXATION'
    | 'NO_ROTATION_ON_LOGIN'
    | 'LONG_LIFETIME';
  confidence: number;
  notes: string[];
  evidence: HttpResponse | null;
}

export class SessionAuditor {
  constructor(private coordinator: RequestCoordinator, private agent_id: string) {}

  audit_cookie_flags(resp: HttpResponse): SessionIssue[] {
    const issues: SessionIssue[] = [];
    const set_cookie = resp.headers['set-cookie'] ?? '';
    if (!set_cookie) return issues;

    const cookies = set_cookie.split(/,(?=\s*[A-Za-z0-9_\-]+=)/);
    for (const cookie of cookies) {
      const name = cookie.split('=')[0].trim();
      if (!/session|auth|token|jwt|sid/i.test(name)) continue;

      const notes: string[] = [];
      if (!/HttpOnly/i.test(cookie)) notes.push(`${name}: HttpOnly 누락`);
      if (!/Secure/i.test(cookie)) notes.push(`${name}: Secure 누락`);
      if (!/SameSite/i.test(cookie)) notes.push(`${name}: SameSite 누락`);

      if (notes.length > 0) {
        issues.push({
          kind: 'WEAK_COOKIE_FLAGS',
          confidence: 0.95,
          notes,
          evidence: resp,
        });
      }
    }

    return issues;
  }
}
