import type { Finding } from '../shared/types/common';

export interface GraphEdge {
  from_id: string;
  to_id: string;
  relationship: 'prerequisite' | 'amplifies' | 'pivots_to';
  weight: number;
}

export class FindingGraph {
  private nodes: Map<string, Finding> = new Map();
  private adjacency: Map<string, GraphEdge[]> = new Map();

  constructor(findings: Finding[]) {
    for (const f of findings) {
      this.nodes.set(f.id, f);
      this.adjacency.set(f.id, []);
    }
    this.build_edges();
  }

  private build_edges(): void {
    const all = Array.from(this.nodes.values());
    for (const a of all) {
      for (const b of all) {
        if (a.id === b.id) continue;
        const edge = this.infer_edge(a, b);
        if (edge) {
          const list = this.adjacency.get(a.id);
          if (list) list.push(edge);
        }
      }
    }
  }

  private infer_edge(a: Finding, b: Finding): GraphEdge | null {
    // RULE-1: SSRF → Cloud Metadata
    if (a.category === 'SSRF' && b.category === 'CLOUD_METADATA_EXPOSURE') {
      return { from_id: a.id, to_id: b.id, relationship: 'pivots_to', weight: 0.95 };
    }
    // RULE-2: IDOR → Mass Assignment (같은 엔드포인트)
    if (a.category === 'IDOR' && b.category === 'MASS_ASSIGNMENT') {
      return { from_id: a.id, to_id: b.id, relationship: 'amplifies', weight: 0.9 };
    }
    // RULE-3: OPEN_REDIRECT → XSS_REFLECTED
    if (a.category === 'OPEN_REDIRECT' && b.category === 'XSS_REFLECTED') {
      return { from_id: a.id, to_id: b.id, relationship: 'pivots_to', weight: 0.85 };
    }
    // RULE-4: XSS_STORED → 관리자 탈취
    if (a.category === 'XSS_STORED' && b.category === 'BFLA') {
      return { from_id: a.id, to_id: b.id, relationship: 'amplifies', weight: 0.95 };
    }
    // RULE-5: SQLi + 낮은 conf credentials dump
    if (a.category === 'SQL_INJECTION' && b.category === 'BROKEN_AUTH') {
      return { from_id: a.id, to_id: b.id, relationship: 'pivots_to', weight: 0.9 };
    }
    // RULE-6: SECRETS_EXPOSURE → 계정 탈취/API 직접 접근
    if (a.category === 'SECRETS_EXPOSURE' && b.category === 'BROKEN_AUTH') {
      return { from_id: a.id, to_id: b.id, relationship: 'pivots_to', weight: 0.9 };
    }
    // RULE-7: JWT_VULNERABILITY + IDOR → 풀 계정 탈취
    if (a.category === 'JWT_VULNERABILITY' && b.category === 'IDOR') {
      return { from_id: a.id, to_id: b.id, relationship: 'amplifies', weight: 0.9 };
    }
    // RULE-8: Path Traversal → Secrets exposure
    if (a.category === 'PATH_TRAVERSAL' && b.category === 'SECRETS_EXPOSURE') {
      return { from_id: a.id, to_id: b.id, relationship: 'pivots_to', weight: 0.85 };
    }
    // RULE-9: INFORMATION_DISCLOSURE → Any auth-related
    if (a.category === 'INFORMATION_DISCLOSURE' && /AUTH|IDOR|BFLA/.test(b.category)) {
      return { from_id: a.id, to_id: b.id, relationship: 'prerequisite', weight: 0.7 };
    }
    return null;
  }

  get_neighbors(id: string): GraphEdge[] {
    return this.adjacency.get(id) ?? [];
  }

  /**
   * 특정 카테고리가 종점인 경로를 모두 반환 (DFS).
   */
  find_paths_ending_in(target_categories: Finding['category'][], max_depth = 4): Finding[][] {
    const paths: Finding[][] = [];

    const dfs = (node_id: string, path: Finding[], visited: Set<string>): void => {
      if (path.length > max_depth) return;
      const node = this.nodes.get(node_id);
      if (!node) return;
      const current_path = [...path, node];

      if (target_categories.includes(node.category) && current_path.length > 1) {
        paths.push(current_path);
      }

      visited.add(node_id);
      for (const edge of this.get_neighbors(node_id)) {
        if (!visited.has(edge.to_id)) {
          dfs(edge.to_id, current_path, new Set(visited));
        }
      }
    };

    for (const id of this.nodes.keys()) {
      dfs(id, [], new Set());
    }

    return paths;
  }

  get_all_nodes(): Finding[] {
    return Array.from(this.nodes.values());
  }

  get_all_edges(): GraphEdge[] {
    const out: GraphEdge[] = [];
    for (const edges of this.adjacency.values()) out.push(...edges);
    return out;
  }
}
