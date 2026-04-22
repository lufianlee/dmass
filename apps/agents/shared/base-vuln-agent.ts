import { v4 as uuid } from 'uuid';
import type { AgentOutput, Finding, Severity, VulnCategory } from './types/common';
import type { CompressedState } from './types/scan-state';
import type { AgentDependencies, BaseAgent } from '../../orchestrator/src/agent-spawner';
import type { ScanPhase } from './types/common';
import { now_iso } from './utils';
import { create_logger } from './logger';
import { WAFFeedbackLoop } from './waf-feedback-loop';
import type { WAFProfile } from '../recon-dynamic/waf-detector';

export abstract class BaseVulnAgent implements BaseAgent {
  abstract readonly agent_id: string;
  readonly phase: ScanPhase = 'ANALYSIS';

  protected waf_feedback: WAFFeedbackLoop | null = null;
  protected logger = create_logger(this.constructor.name);

  abstract run(context: CompressedState, deps: AgentDependencies): Promise<AgentOutput>;

  set_waf_profile(profile: WAFProfile): void {
    this.waf_feedback = new WAFFeedbackLoop(profile);
  }

  protected make_finding(params: {
    category: VulnCategory;
    confidence: number;
    severity: Severity;
    title: string;
    description: string;
    cwe: string;
    cvss_vector?: string;
    cvss_score?: number;
    payload: string;
    evidence: Finding['evidence'];
    reproduction_steps?: string[];
    chain_potential?: Finding['chain_potential'];
    remediation?: string;
    owasp_category?: string;
    status?: Finding['status'];
  }): Finding {
    return {
      id: uuid(),
      category: params.category,
      status: params.status ?? 'hypothesis',
      confidence: params.confidence,
      severity: params.severity,
      title: params.title,
      description: params.description,
      evidence: params.evidence,
      cwe: params.cwe,
      cvss_vector: params.cvss_vector ?? this.default_cvss_vector(params.severity),
      cvss_score: params.cvss_score ?? this.default_cvss_score(params.severity),
      payload: params.payload,
      reproduction_steps: params.reproduction_steps ?? [],
      chain_potential: params.chain_potential ?? 'medium',
      remediation: params.remediation ?? '입력 검증과 컨텍스트별 인코딩을 적용하세요',
      owasp_category: params.owasp_category ?? 'A03:2021 - Injection',
      created_at: now_iso(),
    };
  }

  protected default_cvss_vector(severity: Severity): string {
    switch (severity) {
      case 'CRITICAL': return 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H';
      case 'HIGH':     return 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H';
      case 'MEDIUM':   return 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:N';
      case 'LOW':      return 'CVSS:3.1/AV:N/AC:H/PR:L/UI:R/S:U/C:L/I:N/A:N';
      case 'INFO':     return '';
    }
  }

  protected default_cvss_score(severity: Severity): number {
    switch (severity) {
      case 'CRITICAL': return 9.8;
      case 'HIGH':     return 8.1;
      case 'MEDIUM':   return 5.4;
      case 'LOW':      return 3.1;
      case 'INFO':     return 0;
    }
  }

  protected bucketize_confidence(findings: Finding[]): Record<string, number> {
    const out: Record<string, number> = { very_high: 0, high: 0, medium: 0, low: 0 };
    for (const f of findings) {
      if (f.confidence >= 0.9) out.very_high++;
      else if (f.confidence >= 0.75) out.high++;
      else if (f.confidence >= 0.5) out.medium++;
      else out.low++;
    }
    return out;
  }

  protected build_output(
    reasoning: string,
    findings: Finding[],
    tested_categories: VulnCategory[],
    started_at: number,
    next_actions: string[] = [],
  ): AgentOutput {
    return {
      agent_id: this.agent_id,
      phase: this.phase,
      reasoning,
      findings,
      coverage_assessment: { tested_categories, untested_categories: [] },
      next_actions,
      confidence_distribution: this.bucketize_confidence(findings),
      execution_time_ms: Date.now() - started_at,
    };
  }
}
