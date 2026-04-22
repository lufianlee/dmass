import type { RequestCoordinator } from '../shared/request-coordinator';
import type { HttpResponse } from '../shared/types/common';

export interface OAuthIssue {
  kind: 'MISSING_STATE' | 'PREDICTABLE_STATE' | 'REDIRECT_URI_BYPASS' | 'CODE_REUSE' | 'PKCE_MISSING';
  confidence: number;
  notes: string[];
  evidence: HttpResponse | null;
}

export class OAuthAuditor {
  constructor(private coordinator: RequestCoordinator, private agent_id: string) {}

  async audit_authorize_endpoint(
    authorize_url: string,
    params: {
      client_id: string;
      redirect_uri: string;
      response_type?: string;
    },
  ): Promise<OAuthIssue[]> {
    const issues: OAuthIssue[] = [];

    // 1. state 없이 시도
    try {
      const u = new URL(authorize_url);
      u.searchParams.set('client_id', params.client_id);
      u.searchParams.set('redirect_uri', params.redirect_uri);
      u.searchParams.set('response_type', params.response_type ?? 'code');
      const resp = await this.coordinator.execute(this.agent_id, {
        method: 'GET',
        url: u.toString(),
        headers: {},
      });
      if (resp.status < 400) {
        issues.push({
          kind: 'MISSING_STATE',
          confidence: 0.85,
          notes: ['state 파라미터 없이도 authorize 성공 (CSRF 취약)'],
          evidence: resp,
        });
      }
    } catch {
      // ignore
    }

    // 2. redirect_uri 우회 시도
    const bypass_variants = [
      `${params.redirect_uri}.attacker.com`,
      `${params.redirect_uri}@attacker.com`,
      `${params.redirect_uri}/../evil`,
      `${params.redirect_uri}%252Fevil`,
      `${params.redirect_uri}#@attacker.com`,
      `${params.redirect_uri}?next=https://attacker.com`,
    ];
    for (const variant of bypass_variants) {
      try {
        const u = new URL(authorize_url);
        u.searchParams.set('client_id', params.client_id);
        u.searchParams.set('redirect_uri', variant);
        u.searchParams.set('response_type', params.response_type ?? 'code');
        u.searchParams.set('state', 'dmass_test');
        const resp = await this.coordinator.execute(this.agent_id, {
          method: 'GET',
          url: u.toString(),
          headers: {},
        });
        const location = resp.headers['location'] ?? '';
        if (resp.status >= 300 && resp.status < 400 && location.includes('attacker.com')) {
          issues.push({
            kind: 'REDIRECT_URI_BYPASS',
            confidence: 0.95,
            notes: [`redirect_uri 우회 성공: ${variant}`, `Location: ${location}`],
            evidence: resp,
          });
          break;
        }
      } catch {
        // ignore
      }
    }

    // 3. PKCE 미적용 (public client인 경우)
    try {
      const u = new URL(authorize_url);
      u.searchParams.set('client_id', params.client_id);
      u.searchParams.set('redirect_uri', params.redirect_uri);
      u.searchParams.set('response_type', params.response_type ?? 'code');
      u.searchParams.set('state', 'dmass_test');
      const resp = await this.coordinator.execute(this.agent_id, {
        method: 'GET',
        url: u.toString(),
        headers: {},
      });
      if (resp.status < 400) {
        issues.push({
          kind: 'PKCE_MISSING',
          confidence: 0.6,
          notes: ['code_challenge 없이도 authorize 성공 (Public client PKCE 미적용 가능)'],
          evidence: resp,
        });
      }
    } catch {
      // ignore
    }

    return issues;
  }
}
