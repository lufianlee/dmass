import fs from 'fs';
import path from 'path';
import { BaseVulnAgent } from '../shared/base-vuln-agent';
import { CVSSCalculator } from './cvss-calculator';
import { SARIFExporter } from './sarif-exporter';
import { ReportBuilder } from './report-builder';
import { LLMReasoner } from '../shared/llm-reasoner';
import type { AgentDependencies } from '../../orchestrator/src/agent-spawner';
import type { AgentOutput, Finding } from '../shared/types/common';
import type { CompressedState, ScanState } from '../shared/types/scan-state';

export class ReporterAgent extends BaseVulnAgent {
  readonly agent_id = 'reporter';
  readonly phase = 'REPORTING' as const;

  constructor(private state_snapshot: ScanState) {
    super();
  }

  async run(_context: CompressedState, deps: AgentDependencies): Promise<AgentOutput> {
    const started = Date.now();
    const workspace = deps.workspace_path;

    // 1. CVSS 재계산 (벡터가 있는 finding은 score 갱신)
    const cvss = new CVSSCalculator();
    for (const f of this.state_snapshot.confirmed_findings) {
      if (f.cvss_vector) {
        const score = cvss.calculate(f.cvss_vector);
        if (score > 0) f.cvss_score = score;
      }
    }

    // 2. SARIF export
    const sarif = new SARIFExporter().export(this.state_snapshot.confirmed_findings);
    this.write_file(workspace, 'findings.sarif', JSON.stringify(sarif, null, 2));

    // 3. JSON
    this.write_file(workspace, 'findings.json', JSON.stringify(this.state_snapshot.confirmed_findings, null, 2));

    // 4. CSV
    this.write_file(workspace, 'findings.csv', this.to_csv(this.state_snapshot.confirmed_findings));

    // 5. scan-metadata.json
    const metadata = this.build_metadata();
    this.write_file(workspace, 'scan-metadata.json', JSON.stringify(metadata, null, 2));

    // 6. 3종 보고서 (결정론 베이스 + LLM 내러티브 보강)
    const builder = new ReportBuilder();
    const static_exec = builder.executive(this.state_snapshot);
    const static_tech = builder.technical(this.state_snapshot);
    const static_rem = builder.remediation(this.state_snapshot);

    let llm_narrative = '';
    try {
      llm_narrative = await this.write_llm_narrative(deps);
    } catch (err) {
      this.logger.warn({
        message: 'LLM 내러티브 생성 실패',
        error: err instanceof Error ? err.message : String(err),
      });
    }

    const executive_final = llm_narrative
      ? `${static_exec}\n\n---\n\n## 🤖 LLM 종합 분석\n\n${llm_narrative}`
      : static_exec;

    this.write_file(workspace, 'executive-report.md', executive_final);
    this.write_file(workspace, 'technical-report.md', static_tech);
    this.write_file(workspace, 'remediation-guide.md', static_rem);

    return this.build_output(
      `REPORTER: ${this.state_snapshot.confirmed_findings.length}개 finding 문서화, SARIF/JSON/CSV/MD 생성` +
        (llm_narrative ? ' + LLM 내러티브' : ''),
      [],
      [],
      started,
    );
  }

  private async write_llm_narrative(deps: AgentDependencies): Promise<string> {
    const reasoner = new LLMReasoner(deps.llm, this.agent_id);
    if (!reasoner.can_afford()) return '';

    const top_findings = [...this.state_snapshot.confirmed_findings]
      .sort((a, b) => b.cvss_score - a.cvss_score)
      .slice(0, 15);
    const chains = this.state_snapshot.chain_candidates.slice(0, 5);

    const system = `당신은 보안 컨설턴트입니다. 침투 테스트 결과를 비기술 임원이 이해할 수 있도록
간결한 한국어 요약으로 작성합니다. 과장 없이, 비즈니스 영향 중심으로 기술합니다.`;

    const user = `스캔 대상: ${JSON.stringify(this.state_snapshot.target)}
모드: ${this.state_snapshot.mode}
소요: ${this.state_snapshot.execution_time_seconds.toFixed(1)}초

주요 발견 (상위 ${top_findings.length}개):
${JSON.stringify(
  top_findings.map((f) => ({
    category: f.category,
    severity: f.severity,
    title: f.title,
    status: f.status,
    confidence: f.confidence,
  })),
  null,
  2,
)}

공격 체인:
${JSON.stringify(chains.map((c) => ({ type: c.chain_type, severity: c.estimated_severity, steps: c.escalation_path })), null, 2)}

아래 3개 섹션으로 요약하세요 (각 3-5문장):
1. **핵심 리스크 요약**
2. **비즈니스 영향 (규제/재무/평판)**
3. **즉각 조치 권고 (top 3)**`;

    return reasoner.ask(system, user, 2000);
  }

  private build_metadata(): Record<string, unknown> {
    const by_severity = this.state_snapshot.confirmed_findings.reduce<Record<string, number>>(
      (acc, f) => {
        acc[f.severity] = (acc[f.severity] ?? 0) + 1;
        return acc;
      },
      {},
    );
    return {
      scan_id: this.state_snapshot.scan_id,
      mode: this.state_snapshot.mode,
      target: this.state_snapshot.target,
      phase: this.state_snapshot.phase,
      started_at: this.state_snapshot.started_at,
      execution_time_seconds: this.state_snapshot.execution_time_seconds,
      total_findings: this.state_snapshot.confirmed_findings.length,
      critical_count: by_severity.CRITICAL ?? 0,
      high_count: by_severity.HIGH ?? 0,
      medium_count: by_severity.MEDIUM ?? 0,
      low_count: by_severity.LOW ?? 0,
      info_count: by_severity.INFO ?? 0,
      chain_count: this.state_snapshot.chain_candidates.length,
      api_cost_usd: this.state_snapshot.cost_tracking.total_usd,
      token_usage: this.state_snapshot.cost_tracking.token_usage,
    };
  }

  private to_csv(findings: Finding[]): string {
    const header = ['id', 'category', 'severity', 'status', 'confidence', 'cvss_score', 'cwe', 'title'];
    const escape = (s: unknown): string => {
      const str = String(s ?? '').replace(/"/g, '""');
      return /[",\n]/.test(str) ? `"${str}"` : str;
    };
    const rows = findings.map((f) =>
      [f.id, f.category, f.severity, f.status, f.confidence, f.cvss_score, f.cwe, f.title].map(escape).join(','),
    );
    return [header.join(','), ...rows].join('\n');
  }

  private write_file(workspace: string, name: string, content: string): void {
    try {
      const p = path.join(workspace, name);
      fs.writeFileSync(p, content);
      this.logger.debug({ message: '보고서 저장', file: p, size: content.length });
    } catch (err) {
      this.logger.warn({
        message: '보고서 저장 실패',
        file: name,
        error: err instanceof Error ? err.message : String(err),
      });
    }
  }
}
