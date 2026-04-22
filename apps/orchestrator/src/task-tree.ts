import { v4 as uuid } from 'uuid';
import type { TaskNode, Finding, ScanPhase } from '../../agents/shared/types/common';
import { now_iso } from '../../agents/shared/utils';

/**
 * 계층적 Pentesting Task Tree (PTT).
 * 트리 노드는 1 / 1.1 / 1.1.1 스타일로 번호가 매겨지며, 리프 태스크만 실행된다.
 * 우선순위 스코어: impact × 0.4 + exploitability × 0.35 + evidence_strength × 0.25
 */
export class TaskTree {
  private root: TaskNode;
  private index: Map<string, TaskNode> = new Map();

  constructor(root?: TaskNode) {
    this.root = root ?? this.create_root();
    this.rebuild_index();
  }

  private create_root(): TaskNode {
    return {
      id: uuid(),
      phase: 'INIT',
      description: 'DMASS 스캔 루트',
      status: 'active',
      confidence: 1.0,
      evidence: [],
      next_actions: [],
      children: [],
      priority_score: 1.0,
      created_at: now_iso(),
      updated_at: now_iso(),
    };
  }

  private rebuild_index(): void {
    this.index.clear();
    const walk = (node: TaskNode): void => {
      this.index.set(node.id, node);
      for (const child of node.children) walk(child);
    };
    walk(this.root);
  }

  get_root(): TaskNode {
    return this.root;
  }

  find(id: string): TaskNode | undefined {
    return this.index.get(id);
  }

  add_child(parent_id: string, node: Omit<TaskNode, 'id' | 'children' | 'created_at' | 'updated_at'>): TaskNode {
    const parent = this.index.get(parent_id);
    if (!parent) {
      throw new Error(`상위 태스크를 찾을 수 없음: ${parent_id}`);
    }
    const full_node: TaskNode = {
      ...node,
      id: uuid(),
      parent_id: parent_id,
      children: [],
      created_at: now_iso(),
      updated_at: now_iso(),
    };
    parent.children.push(full_node);
    this.index.set(full_node.id, full_node);
    return full_node;
  }

  update_node(id: string, updates: Partial<Omit<TaskNode, 'id' | 'children'>>): void {
    const node = this.index.get(id);
    if (!node) {
      throw new Error(`태스크를 찾을 수 없음: ${id}`);
    }
    Object.assign(node, updates, { updated_at: now_iso() });
  }

  /**
   * 다음 실행할 task (우선순위 최고, 상태=pending/active).
   */
  next_priority_task(): TaskNode | null {
    const candidates = Array.from(this.index.values()).filter(
      (n) => n.status === 'pending' || n.status === 'active',
    );
    if (candidates.length === 0) return null;
    candidates.sort((a, b) => b.priority_score - a.priority_score);
    return candidates[0];
  }

  /**
   * Finding으로부터 파생 태스크 생성.
   */
  expand_from_finding(parent_id: string, finding: Finding): TaskNode {
    return this.add_child(parent_id, {
      phase: 'EXPLOITATION',
      description: `Exploit: ${finding.title}`,
      status: 'pending',
      confidence: finding.confidence,
      evidence: [finding],
      next_actions: finding.reproduction_steps.slice(0, 3),
      priority_score: this.calculate_priority(finding),
    });
  }

  private calculate_priority(finding: Finding): number {
    const severity_map: Record<string, number> = {
      CRITICAL: 1.0,
      HIGH: 0.8,
      MEDIUM: 0.6,
      LOW: 0.3,
      INFO: 0.1,
    };
    const impact = severity_map[finding.severity] ?? 0.5;
    const exploitability = finding.confidence;
    const evidence_strength = finding.status === 'validated' ? 1.0 : finding.status === 'confirmed' ? 0.8 : 0.5;
    return impact * 0.4 + exploitability * 0.35 + evidence_strength * 0.25;
  }

  /**
   * 특정 phase에서 상태 active 또는 pending 인 태스크들 반환.
   */
  get_pending_tasks_by_phase(phase: ScanPhase): TaskNode[] {
    return Array.from(this.index.values()).filter(
      (n) => n.phase === phase && (n.status === 'pending' || n.status === 'active'),
    );
  }

  get_all_nodes(): TaskNode[] {
    return Array.from(this.index.values());
  }

  /**
   * 주어진 노드를 루트로 하는 서브트리를 지정 깊이까지 평탄화해 반환
   * (long-horizon 엔게이지먼트에서 로컬 딥다이브에 사용).
   */
  get_local_subtasks(node_id: string, depth = 2): TaskNode[] {
    const start = this.index.get(node_id);
    if (!start) return [];
    const result: TaskNode[] = [];
    const walk = (n: TaskNode, remaining: number): void => {
      if (remaining < 0) return;
      result.push(n);
      for (const c of n.children) walk(c, remaining - 1);
    };
    walk(start, depth);
    return result;
  }

  serialize(): string {
    return JSON.stringify(this.root);
  }

  static deserialize(json: string): TaskTree {
    const data = JSON.parse(json) as TaskNode;
    return new TaskTree(data);
  }

  /**
   * 현재 트리 상태를 LLM이 소비 가능한 짧은 요약으로 압축.
   */
  summarize(max_tokens_estimate = 500): string {
    const lines: string[] = [];
    const all = this.get_all_nodes();
    lines.push(`총 태스크: ${all.length}`);
    const by_phase = new Map<ScanPhase, number>();
    const by_status = new Map<string, number>();
    for (const n of all) {
      by_phase.set(n.phase, (by_phase.get(n.phase) ?? 0) + 1);
      by_status.set(n.status, (by_status.get(n.status) ?? 0) + 1);
    }
    lines.push(`단계별: ${Array.from(by_phase.entries()).map(([p, c]) => `${p}=${c}`).join(', ')}`);
    lines.push(`상태별: ${Array.from(by_status.entries()).map(([s, c]) => `${s}=${c}`).join(', ')}`);

    const top = all
      .filter((n) => n.status === 'pending' || n.status === 'active')
      .sort((a, b) => b.priority_score - a.priority_score)
      .slice(0, 5);
    if (top.length > 0) {
      lines.push('우선순위 상위 5개:');
      for (const n of top) {
        lines.push(`  - [${n.priority_score.toFixed(2)}] ${n.phase}: ${n.description}`);
      }
    }
    const result = lines.join('\n');
    // 대략적 토큰 추정: 문자 수 / 4
    if (result.length / 4 > max_tokens_estimate) {
      return result.substring(0, max_tokens_estimate * 4) + '...(truncated)';
    }
    return result;
  }
}
