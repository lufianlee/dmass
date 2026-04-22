import type { RequestCoordinator } from '../shared/request-coordinator';
import type { HttpRequest, HttpResponse } from '../shared/types/common';

export interface GraphQLIssue {
  kind: 'INTROSPECTION_ENABLED' | 'BATCH_ABUSE' | 'DEEP_NESTING' | 'ALIAS_ABUSE';
  confidence: number;
  notes: string[];
  evidence: HttpResponse | null;
}

export class GraphQLAuditor {
  constructor(private coordinator: RequestCoordinator, private agent_id: string) {}

  async audit(endpoint_url: string): Promise<GraphQLIssue[]> {
    const issues: GraphQLIssue[] = [];

    // 1. Introspection 활성 여부
    const introspection_query = {
      query: '{ __schema { queryType { name } types { name } } }',
    };
    try {
      const resp = await this.post(endpoint_url, introspection_query);
      if (resp.status === 200 && /__schema|queryType/.test(resp.body)) {
        issues.push({
          kind: 'INTROSPECTION_ENABLED',
          confidence: 0.99,
          notes: ['introspection 쿼리에 정상 응답'],
          evidence: resp,
        });
      }
    } catch {
      // ignore
    }

    // 2. Batch abuse (여러 쿼리를 한 번에 전송 가능한지)
    try {
      const batch = [
        { query: '{ __typename }' },
        { query: '{ __typename }' },
        { query: '{ __typename }' },
      ];
      const resp = await this.post(endpoint_url, batch);
      if (resp.status === 200 && resp.body.trim().startsWith('[')) {
        issues.push({
          kind: 'BATCH_ABUSE',
          confidence: 0.85,
          notes: ['배치 쿼리 허용됨 (rate limit 우회 가능)'],
          evidence: resp,
        });
      }
    } catch {
      // ignore
    }

    // 3. Deep nesting (DoS 리스크)
    try {
      const deep_query = this.build_deep_query(25);
      const resp = await this.post(endpoint_url, { query: deep_query });
      if (resp.status === 200 && resp.timing_ms > 3000) {
        issues.push({
          kind: 'DEEP_NESTING',
          confidence: 0.7,
          notes: [`25단계 중첩 쿼리 허용 (응답 ${resp.timing_ms}ms)`],
          evidence: resp,
        });
      }
    } catch {
      // ignore
    }

    // 4. Alias abuse (같은 필드를 1000회 호출 가능한지)
    try {
      const aliases = Array.from({ length: 100 }, (_, i) => `a${i}: __typename`).join(' ');
      const query = `{ ${aliases} }`;
      const resp = await this.post(endpoint_url, { query });
      if (resp.status === 200 && resp.timing_ms > 1000) {
        issues.push({
          kind: 'ALIAS_ABUSE',
          confidence: 0.7,
          notes: [`100개 alias 허용 (응답 ${resp.timing_ms}ms)`],
          evidence: resp,
        });
      }
    } catch {
      // ignore
    }

    return issues;
  }

  private async post(url: string, body: unknown): Promise<HttpResponse> {
    const req: HttpRequest = {
      method: 'POST',
      url,
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    };
    return this.coordinator.execute(this.agent_id, req);
  }

  private build_deep_query(depth: number): string {
    let inner = '__typename';
    for (let i = 0; i < depth; i++) {
      inner = `field { ${inner} }`;
    }
    return `{ ${inner} }`;
  }
}
