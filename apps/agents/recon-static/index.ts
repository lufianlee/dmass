import { SecretsScanner } from './secrets-scanner';
import { EntryPointExtractor } from './entry-point-extractor';
import { TaintAnalyzer } from './taint-analyzer';
import { SCAAnalyzer } from './sca-analyzer';
import { v4 as uuid } from 'uuid';
import type { AgentOutput, Finding } from '../shared/types/common';
import type { CompressedState } from '../shared/types/scan-state';
import type { AgentDependencies, BaseAgent } from '../../orchestrator/src/agent-spawner';
import { now_iso } from '../shared/utils';
import { create_logger } from '../shared/logger';

const logger = create_logger('recon-static');

export class ReconStaticAgent implements BaseAgent {
  readonly agent_id = 'recon-static';
  readonly phase = 'RECON' as const;

  constructor(private repo_path: string) {}

  async run(_context: CompressedState, _deps: AgentDependencies): Promise<AgentOutput> {
    const start = Date.now();
    const findings: Finding[] = [];

    logger.info({ message: 'recon-static 시작', repo_path: this.repo_path });

    // 1. Secrets scan
    try {
      const secrets_scanner = new SecretsScanner();
      const secrets = await secrets_scanner.scan_directory(this.repo_path);
      for (const s of secrets) {
        if (s.confidence < 0.5) continue;
        findings.push({
          id: uuid(),
          category: 'SECRETS_EXPOSURE',
          status: 'hypothesis',
          confidence: s.confidence,
          severity: s.confidence > 0.9 ? 'CRITICAL' : 'HIGH',
          title: `하드코딩된 시크릿: ${s.kind}`,
          description: `파일 ${s.file}:${s.line} 에서 ${s.kind} 패턴 탐지`,
          evidence: {
            whitebox: {
              file: s.file,
              line: s.line,
              code_snippet: s.snippet,
              flow_path: `static_scan -> ${s.kind}`,
              cwe: 'CWE-798',
            },
          },
          cwe: 'CWE-798',
          cvss_vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N',
          cvss_score: 7.5,
          payload: '(static analysis)',
          reproduction_steps: [`파일 ${s.file} 의 ${s.line}행 확인`],
          chain_potential: 'high',
          remediation: '시크릿을 환경변수 또는 시크릿 관리 시스템으로 이전',
          owasp_category: 'A07:2021 - Identification and Authentication Failures',
          created_at: now_iso(),
        });
      }
    } catch (err) {
      logger.warn({
        message: 'secrets 스캔 실패',
        error: err instanceof Error ? err.message : String(err),
      });
    }

    // 2. Entry points
    const entry_points = await new EntryPointExtractor().extract_from_directory(this.repo_path);
    logger.info({ message: '진입점 발견', count: entry_points.length });

    // 3. Taint analysis
    try {
      const taint_flows = await new TaintAnalyzer().analyze_directory(this.repo_path);
      for (const tf of taint_flows) {
        if (tf.confidence < 0.5) continue;
        findings.push({
          id: tf.finding_id,
          category: this.sink_to_category(tf.sink.type),
          status: 'hypothesis',
          confidence: tf.confidence,
          severity: tf.confidence > 0.8 ? 'HIGH' : 'MEDIUM',
          title: `Taint flow: ${tf.source.type} → ${tf.sink.type}`,
          description: `${tf.source.file}:${tf.source.line} 에서 ${tf.sink.file}:${tf.sink.line} 로의 오염 전파`,
          evidence: {
            whitebox: {
              file: tf.sink.file,
              line: tf.sink.line,
              code_snippet: tf.sink.name,
              flow_path: tf.path.join(' → '),
              cwe: tf.cwe,
            },
          },
          cwe: tf.cwe,
          cvss_vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
          cvss_score: 9.8,
          payload: '(static analysis)',
          reproduction_steps: [`${tf.source.file}:${tf.source.line} 에서 입력`, `${tf.sink.file}:${tf.sink.line} 의 sink 도달`],
          chain_potential: 'medium',
          remediation: tf.sanitizations.length === 0
            ? '입력 검증 + 파라미터화된 쿼리/명령 사용'
            : `기존 sanitization(${tf.sanitizations.join(', ')}) 강화 필요`,
          owasp_category: 'A03:2021 - Injection',
          created_at: now_iso(),
        });
      }
    } catch (err) {
      logger.warn({
        message: 'taint 분석 실패',
        error: err instanceof Error ? err.message : String(err),
      });
    }

    // 4. SCA
    try {
      const sca = new SCAAnalyzer();
      const cve_findings = await sca.analyze(this.repo_path);
      for (const cve of cve_findings) {
        findings.push({
          id: uuid(),
          category: 'VULNERABLE_DEPENDENCY',
          status: 'hypothesis',
          confidence: cve.reachable ? 0.85 : 0.5,
          severity: cve.severity as 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFO',
          title: `취약 의존성: ${cve.package_name}@${cve.installed_version} - ${cve.cve_id}`,
          description: cve.description,
          evidence: {
            whitebox: {
              file: `${cve.ecosystem} 의존성`,
              line: 0,
              code_snippet: `${cve.package_name}@${cve.installed_version}`,
              flow_path: 'SCA',
              cwe: 'CWE-1035',
            },
          },
          cwe: 'CWE-1035',
          cvss_vector: '',
          cvss_score: 0,
          payload: '',
          reproduction_steps: [`${cve.cve_id} 참조`],
          chain_potential: cve.reachable ? 'high' : 'low',
          remediation: `${cve.package_name} 를 패치된 버전으로 업그레이드`,
          owasp_category: 'A06:2021 - Vulnerable and Outdated Components',
          created_at: now_iso(),
        });
      }
    } catch (err) {
      logger.warn({
        message: 'SCA 분석 실패',
        error: err instanceof Error ? err.message : String(err),
      });
    }

    return {
      agent_id: this.agent_id,
      phase: this.phase,
      reasoning: `Recon-Static: ${findings.length} 개 발견 (entry_points=${entry_points.length})`,
      findings,
      coverage_assessment: {
        tested_categories: ['SECRETS_EXPOSURE', 'VULNERABLE_DEPENDENCY', 'SQL_INJECTION', 'COMMAND_INJECTION'],
        untested_categories: [],
      },
      next_actions: findings.slice(0, 5).map((f) => `검증: ${f.title}`),
      confidence_distribution: this.bucketize(findings),
      execution_time_ms: Date.now() - start,
    };
  }

  private sink_to_category(sink_type: string): Finding['category'] {
    switch (sink_type) {
      case 'SQL_SINK': return 'SQL_INJECTION';
      case 'NOSQL_SINK': return 'NOSQL_INJECTION';
      case 'CMD_SINK': return 'COMMAND_INJECTION';
      case 'FILE_SINK': return 'PATH_TRAVERSAL';
      case 'TEMPLATE_SINK': return 'SSTI';
      case 'EVAL_SINK': return 'COMMAND_INJECTION';
      case 'URL_SINK': return 'SSRF';
      case 'HTML_SINK': return 'XSS_REFLECTED';
      case 'REDIRECT_SINK': return 'OPEN_REDIRECT';
      case 'DESERIALIZE_SINK': return 'DESERIALIZATION';
      default: return 'BUSINESS_LOGIC';
    }
  }

  private bucketize(findings: Finding[]): Record<string, number> {
    const out: Record<string, number> = {};
    for (const f of findings) {
      const bucket =
        f.confidence >= 0.9 ? 'very_high' :
        f.confidence >= 0.75 ? 'high' :
        f.confidence >= 0.5 ? 'medium' : 'low';
      out[bucket] = (out[bucket] ?? 0) + 1;
    }
    return out;
  }
}
