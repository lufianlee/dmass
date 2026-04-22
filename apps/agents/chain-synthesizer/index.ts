import { v4 as uuid } from 'uuid';
import { BaseVulnAgent } from '../shared/base-vuln-agent';
import { FindingGraph } from './finding-graph';
import { LLMReasoner } from '../shared/llm-reasoner';
import type { AgentDependencies } from '../../orchestrator/src/agent-spawner';
import type { AgentOutput, Finding, Severity, ChainCandidate } from '../shared/types/common';
import type { CompressedState } from '../shared/types/scan-state';

interface LLMChainProposal {
  chains?: Array<{
    finding_ids: string[];
    chain_type: string;
    severity: Severity;
    escalation_path: string[];
    reasoning: string;
  }>;
}

const TERMINAL_CATEGORIES: Finding['category'][] = [
  'CLOUD_METADATA_EXPOSURE',
  'BFLA',
  'BROKEN_AUTH',
  'COMMAND_INJECTION',
  'SQL_INJECTION',
  'XSS_STORED',
];

export class ChainSynthesizerAgent extends BaseVulnAgent {
  readonly agent_id = 'chain-synthesizer';
  readonly phase = 'CHAIN_SYNTHESIS' as const;

  chain_candidates: ChainCandidate[] = [];

  constructor(private findings: Finding[]) {
    super();
  }

  async run(_context: CompressedState, deps: AgentDependencies): Promise<AgentOutput> {
    const started = Date.now();
    const chain_findings: Finding[] = [];
    this.chain_candidates = [];

    const graph = new FindingGraph(this.findings.filter((f) => f.status !== 'false_positive'));
    const paths = graph.find_paths_ending_in(TERMINAL_CATEGORIES, 4);

    // 정적 규칙 기반 체인
    for (const path of paths) {
      if (path.length < 2) continue;
      const chain_type = this.infer_chain_type(path);
      const severity = this.compute_chain_severity(path);
      const component_ids = path.map((p) => p.id);

      const chain: ChainCandidate = {
        id: uuid(),
        component_finding_ids: component_ids,
        chain_type,
        estimated_severity: severity,
        escalation_path: path.map((p) => `${p.category}: ${p.title}`),
        validated: path.every((p) => p.status === 'validated'),
      };
      this.chain_candidates.push(chain);

      chain_findings.push(
        this.make_finding({
          category: 'ATTACK_CHAIN',
          confidence: Math.min(...path.map((p) => p.confidence)),
          severity,
          title: `Attack Chain: ${chain_type}`,
          description: `${path.length}단계 공격 체인: ${chain.escalation_path.join(' → ')}`,
          cwe: 'CWE-1188',
          payload: '',
          evidence: {},
          reproduction_steps: chain.escalation_path,
          chain_potential: 'high',
          remediation: '구성 요소 하나라도 패치하면 체인 차단 가능. 우선순위: ' + path[0].category,
          owasp_category: 'A04:2021 - Insecure Design',
          status: chain.validated ? 'validated' : 'probable',
        }),
      );
    }

    // LLM이 창의적 체인 제안 (정적 규칙으로 발견 못한 비표준 경로)
    if (this.findings.length >= 2) {
      try {
        const llm_chains = await this.propose_chains_via_llm(deps);
        for (const c of llm_chains) {
          // 이미 정적 규칙이 찾은 체인과 중복 제외
          const key = c.finding_ids.slice().sort().join('|');
          const dup = this.chain_candidates.some(
            (existing) => existing.component_finding_ids.slice().sort().join('|') === key,
          );
          if (dup) continue;

          const chain: ChainCandidate = {
            id: uuid(),
            component_finding_ids: c.finding_ids,
            chain_type: `LLM:${c.chain_type}`,
            estimated_severity: c.severity,
            escalation_path: c.escalation_path,
            validated: false,
          };
          this.chain_candidates.push(chain);
          chain_findings.push(
            this.make_finding({
              category: 'ATTACK_CHAIN',
              confidence: 0.7,
              severity: c.severity,
              title: `Attack Chain (LLM-proposed): ${c.chain_type}`,
              description: c.reasoning,
              cwe: 'CWE-1188',
              payload: '',
              evidence: {},
              reproduction_steps: c.escalation_path,
              chain_potential: 'high',
              remediation: 'LLM 제안 체인 - 수동 재현으로 검증 필요',
              owasp_category: 'A04:2021 - Insecure Design',
              status: 'hypothesis',
            }),
          );
        }
      } catch (err) {
        this.logger.warn({
          message: 'LLM 체인 제안 실패',
          error: err instanceof Error ? err.message : String(err),
        });
      }
    }

    return this.build_output(
      `CHAIN: ${this.chain_candidates.length}개 공격 체인 도출 (정적+LLM)`,
      chain_findings,
      ['ATTACK_CHAIN'],
      started,
    );
  }

  private async propose_chains_via_llm(
    deps: AgentDependencies,
  ): Promise<NonNullable<LLMChainProposal['chains']>> {
    const reasoner = new LLMReasoner(deps.llm, this.agent_id);
    if (!reasoner.can_afford()) return [];

    const findings_summary = this.findings.slice(0, 30).map((f) => ({
      id: f.id,
      category: f.category,
      severity: f.severity,
      title: f.title,
      confidence: f.confidence,
      status: f.status,
    }));

    const system = `당신은 침투 테스트 체인 합성 전문가입니다.
주어진 개별 취약점 목록을 분석하여, 2개 이상을 조합해 더 큰 피해를 만드는 공격 체인을 제안하세요.

체인 예시:
- INFORMATION_DISCLOSURE(config leak) + BROKEN_AUTH = credential stuffing
- XSS_REFLECTED + SESSION_MANAGEMENT weak = session hijacking
- SSRF + IAM overprivilege = cloud account takeover
- OPEN_REDIRECT + OAuth = auth token theft

각 체인은 반드시 실제 findings에서 2개 이상 finding_id를 조합해야 합니다.`;

    const user = `발견된 findings:
${JSON.stringify(findings_summary, null, 2)}

위 findings 중 2개 이상을 조합해 만들 수 있는 공격 체인을 최대 3개까지 제안하세요.
다음 JSON 스키마로만 응답:
{
  "chains": [
    {
      "finding_ids": ["id1", "id2"],
      "chain_type": "예: SESSION_HIJACK_VIA_XSS",
      "severity": "CRITICAL|HIGH|MEDIUM|LOW",
      "escalation_path": ["step 1", "step 2"],
      "reasoning": "이 체인이 성립하는 이유"
    }
  ]
}`;

    const result = await reasoner.ask_json<LLMChainProposal>(system, user, 2048);
    return result?.chains ?? [];
  }

  private infer_chain_type(path: Finding[]): string {
    const categories = path.map((p) => p.category);
    if (categories.includes('SSRF') && categories.includes('CLOUD_METADATA_EXPOSURE')) {
      return 'CLOUD_ACCOUNT_COMPROMISE';
    }
    if (categories.includes('IDOR') && categories.includes('MASS_ASSIGNMENT')) {
      return 'PRIVILEGE_ESCALATION_VIA_OBJECT_ACCESS';
    }
    if (categories.includes('OPEN_REDIRECT') && categories.some((c) => c.startsWith('XSS'))) {
      return 'OPEN_REDIRECT_XSS_CHAIN';
    }
    if (categories.includes('XSS_STORED') && categories.includes('BFLA')) {
      return 'STORED_XSS_ADMIN_TAKEOVER';
    }
    if (categories.includes('SQL_INJECTION') && categories.includes('BROKEN_AUTH')) {
      return 'SQLI_CRED_DUMP_AUTH_BYPASS';
    }
    if (categories.includes('SECRETS_EXPOSURE')) {
      return 'SECRETS_TO_ACCOUNT_TAKEOVER';
    }
    return `CUSTOM_CHAIN(${categories.join('->')})`;
  }

  private compute_chain_severity(path: Finding[]): Severity {
    // 체인의 종점 심각도 + 길이 보너스
    const last = path[path.length - 1];
    const order: Severity[] = ['INFO', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL'];
    const idx = order.indexOf(last.severity);
    if (path.length >= 3 && idx < order.length - 1) {
      return order[idx + 1];
    }
    return last.severity;
  }
}
