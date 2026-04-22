import { v4 as uuid } from 'uuid';
import { BaseVulnAgent } from '../shared/base-vuln-agent';
import { LLMReasoner } from '../shared/llm-reasoner';
import type { AgentDependencies } from '../../orchestrator/src/agent-spawner';
import type { AgentOutput, Finding, VulnCategory, TaskNode, ScanPhase } from '../shared/types/common';
import type { CompressedState, ScanState } from '../shared/types/scan-state';
import { now_iso } from '../shared/utils';

interface LLMCoverageAnalysis {
  overall_quality: string;
  confidence_concerns: string[];
  missing_tests: string[];
  recommendations: string[];
}

export interface CoverageReport {
  tested_categories: VulnCategory[];
  untested_categories: VulnCategory[];
  coverage_ratio: number;
  confidence_outliers: {
    too_high: Finding[];
    too_low: Finding[];
  };
  recommended_retasks: VulnCategory[];
}

// OWASP Top 10 2021 매핑 - 커버리지 계산 기준
const OWASP_COVERAGE_BASELINE: VulnCategory[] = [
  'SQL_INJECTION',
  'NOSQL_INJECTION',
  'COMMAND_INJECTION',
  'SSTI',
  'XXE',
  'BROKEN_AUTH',
  'JWT_VULNERABILITY',
  'IDOR',
  'BOLA',
  'BFLA',
  'MASS_ASSIGNMENT',
  'SSRF',
  'XSS_REFLECTED',
  'XSS_STORED',
  'XSS_DOM',
  'PATH_TRAVERSAL',
  'DESERIALIZATION',
  'CORS_MISCONFIGURATION',
  'SECRETS_EXPOSURE',
  'VULNERABLE_DEPENDENCY',
  'SECURITY_HEADER_MISSING',
  'OPEN_REDIRECT',
];

export class MetacogAgent extends BaseVulnAgent {
  readonly agent_id = 'metacog';
  readonly phase = 'VALIDATION' as const;

  constructor(private state_snapshot: Pick<ScanState, 'confirmed_findings'>) {
    super();
  }

  async run(_context: CompressedState, deps: AgentDependencies): Promise<AgentOutput> {
    const started = Date.now();
    const report = this.assess_coverage(this.state_snapshot.confirmed_findings);
    const retask_findings: Finding[] = [];

    // 재태스킹 목록을 INFO finding으로 기록 (Reporter에서 사용)
    for (const cat of report.recommended_retasks) {
      retask_findings.push({
        id: uuid(),
        category: cat,
        status: 'hypothesis',
        confidence: 0.3,
        severity: 'INFO',
        title: `재태스킹 권장: ${cat}`,
        description: `커버리지 분석 결과 ${cat} 카테고리는 테스트되지 않았거나 결과가 빈약함`,
        evidence: {},
        cwe: '',
        cvss_vector: '',
        cvss_score: 0,
        payload: '',
        reproduction_steps: [],
        chain_potential: 'none',
        remediation: '스캔 재실행 시 이 카테고리 포함',
        owasp_category: '',
        created_at: now_iso(),
      });
    }

    // LLM 메타인지: confidence outlier + 누락 카테고리에 대한 추가 통찰
    try {
      const analysis = await this.llm_meta_analysis(deps, report);
      if (analysis) {
        retask_findings.push({
          id: uuid(),
          category: 'BUSINESS_LOGIC',
          status: 'hypothesis',
          confidence: 0.6,
          severity: 'INFO',
          title: `메타인지 분석: ${analysis.overall_quality}`,
          description: [
            'LLM 메타인지 분석 결과:',
            `- 신뢰도 우려: ${analysis.confidence_concerns.join('; ') || '(없음)'}`,
            `- 미테스트: ${analysis.missing_tests.join(', ') || '(없음)'}`,
          ].join('\n'),
          evidence: {},
          cwe: '',
          cvss_vector: '',
          cvss_score: 0,
          payload: '',
          reproduction_steps: analysis.recommendations,
          chain_potential: 'none',
          remediation: 'LLM 권고: ' + analysis.recommendations.join(' / '),
          owasp_category: '',
          created_at: now_iso(),
        });
      }
    } catch (err) {
      this.logger.warn({
        message: 'LLM 메타인지 분석 실패',
        error: err instanceof Error ? err.message : String(err),
      });
    }

    return this.build_output(
      `METACOG: 커버리지 ${(report.coverage_ratio * 100).toFixed(1)}%, ` +
        `재태스킹 권장 ${report.recommended_retasks.length}개`,
      retask_findings,
      [],
      started,
    );
  }

  assess_coverage(findings: Finding[]): CoverageReport {
    const tested = new Set<VulnCategory>();
    for (const f of findings) tested.add(f.category);

    const untested = OWASP_COVERAGE_BASELINE.filter((c) => !tested.has(c));
    const coverage_ratio = (OWASP_COVERAGE_BASELINE.length - untested.length) / OWASP_COVERAGE_BASELINE.length;

    const too_high: Finding[] = [];
    const too_low: Finding[] = [];
    for (const f of findings) {
      // 너무 높은 conf인데 validated 아님
      if (f.confidence >= 0.95 && f.status !== 'validated' && f.status !== 'false_positive') {
        too_high.push(f);
      }
      // 너무 낮은 conf (탐지 민감도 이슈)
      if (f.confidence < 0.4 && f.status === 'hypothesis') {
        too_low.push(f);
      }
    }

    return {
      tested_categories: Array.from(tested),
      untested_categories: untested,
      coverage_ratio,
      confidence_outliers: { too_high, too_low },
      recommended_retasks: untested.slice(0, 5),
    };
  }

  private async llm_meta_analysis(
    deps: AgentDependencies,
    report: CoverageReport,
  ): Promise<LLMCoverageAnalysis | null> {
    const reasoner = new LLMReasoner(deps.llm, this.agent_id);
    if (!reasoner.can_afford()) return null;

    const findings_summary = this.state_snapshot.confirmed_findings.map((f) => ({
      category: f.category,
      severity: f.severity,
      status: f.status,
      confidence: f.confidence,
      title: f.title.slice(0, 80),
    }));

    const system = `당신은 침투 테스트 품질 감사자입니다.
주어진 findings의 품질을 분석해 false positive 의심, 신뢰도 이상치, 미테스트 영역을 식별하세요.`;

    const user = `전체 findings (${findings_summary.length}개):
${JSON.stringify(findings_summary.slice(0, 40), null, 2)}

정적 분석 결과:
- 테스트된 카테고리: ${report.tested_categories.join(', ')}
- 미테스트: ${report.untested_categories.join(', ')}
- 커버리지: ${(report.coverage_ratio * 100).toFixed(1)}%
- 과신 의심: ${report.confidence_outliers.too_high.length}개
- 저신 hypothesis: ${report.confidence_outliers.too_low.length}개

다음 JSON 스키마로만 응답:
{
  "overall_quality": "Good|Fair|Poor + 한 줄 요약",
  "confidence_concerns": ["구체 finding 제목들 - false positive 의심"],
  "missing_tests": ["타겟 앱 특성상 추가로 필요한 테스트"],
  "recommendations": ["다음 스캔에서 우선해야 할 액션 3개"]
}`;

    return reasoner.ask_json<LLMCoverageAnalysis>(system, user, 1500);
  }

  check_task_stagnation(task_tree_nodes: TaskNode[]): { phase: ScanPhase; count: number } | null {
    const by_phase: Record<string, number> = {};
    for (const n of task_tree_nodes) {
      if (n.status === 'failed') {
        by_phase[n.phase] = (by_phase[n.phase] ?? 0) + 1;
      }
    }
    for (const [phase, count] of Object.entries(by_phase)) {
      if (count >= 3) return { phase: phase as ScanPhase, count };
    }
    return null;
  }
}
