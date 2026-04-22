import { BaseVulnAgent } from '../shared/base-vuln-agent';
import { IDORDetector } from './idor-detector';
import { MassAssignmentDetector } from './mass-assignment-detector';
import { PathTraversalDetector } from './path-traversal-detector';
import { BFLADetector } from './bfla-detector';
import type { AgentDependencies } from '../../orchestrator/src/agent-spawner';
import type { AgentOutput, Finding, HttpRequest } from '../shared/types/common';
import type { CompressedState } from '../shared/types/scan-state';

export interface AuthzTarget {
  request: HttpRequest;
  id_param_name?: string;
  resource_id?: string;
  file_param?: string;
  file_baseline?: string;
  admin_endpoint?: boolean;
  mass_assignment_target?: boolean;
}

export class VulnAuthzAgent extends BaseVulnAgent {
  readonly agent_id = 'vuln-authz';

  constructor(private targets: AuthzTarget[]) {
    super();
  }

  async run(_context: CompressedState, deps: AgentDependencies): Promise<AgentOutput> {
    const started = Date.now();
    const findings: Finding[] = [];

    const idor = new IDORDetector(deps.coordinator, this.agent_id, deps.session_store);
    const mass = new MassAssignmentDetector(deps.coordinator, this.agent_id);
    const path = new PathTraversalDetector(deps.coordinator, this.agent_id);
    const bfla = new BFLADetector(deps.coordinator, this.agent_id, deps.session_store);

    for (const target of this.targets) {
      // IDOR
      if (target.id_param_name && target.resource_id) {
        try {
          const r = await idor.detect(target.request, target.id_param_name, target.resource_id);
          if (r.detected) {
            findings.push(
              this.make_finding({
                category: 'IDOR',
                confidence: r.confidence,
                severity: 'HIGH',
                title: 'Insecure Direct Object Reference',
                description: r.notes.join('; '),
                cwe: 'CWE-639',
                payload: `id=${target.resource_id}`,
                evidence: r.cross_account_response
                  ? {
                      blackbox: {
                        request: target.request,
                        response: r.cross_account_response,
                        timing_ms: r.cross_account_response.timing_ms,
                      },
                    }
                  : {},
                remediation: '소유자 확인 로직 추가, 간접 참조 맵 사용',
                owasp_category: 'A01:2021 - Broken Access Control',
              }),
            );
          }
        } catch (err) {
          this.logger.warn({
            message: 'IDOR 탐지 실패',
            error: err instanceof Error ? err.message : String(err),
          });
        }
      }

      // Mass Assignment
      if (target.mass_assignment_target) {
        try {
          const r = await mass.detect(target.request);
          if (r.detected) {
            findings.push(
              this.make_finding({
                category: 'MASS_ASSIGNMENT',
                confidence: r.confidence,
                severity: 'HIGH',
                title: 'Mass Assignment',
                description: `주입 성공 필드: ${r.injected_fields.join(', ')}`,
                cwe: 'CWE-915',
                payload: r.injected_fields.join(','),
                evidence: r.evidence_response
                  ? {
                      blackbox: {
                        request: target.request,
                        response: r.evidence_response,
                        timing_ms: r.evidence_response.timing_ms,
                      },
                    }
                  : {},
                remediation: '허용 필드 allowlist (DTO/strong parameters)',
                owasp_category: 'A08:2021 - Software and Data Integrity Failures',
              }),
            );
          }
        } catch (err) {
          this.logger.warn({
            message: 'Mass Assignment 탐지 실패',
            error: err instanceof Error ? err.message : String(err),
          });
        }
      }

      // Path Traversal
      if (target.file_param && target.file_baseline) {
        try {
          const r = await path.detect(target.request, target.file_param, target.file_baseline);
          if (r.detected) {
            findings.push(
              this.make_finding({
                category: 'PATH_TRAVERSAL',
                confidence: r.confidence,
                severity: 'HIGH',
                title: 'Path Traversal (LFI)',
                description: `파일 파라미터 ${target.file_param} 에서 /etc/passwd 등 시스템 파일 노출`,
                cwe: 'CWE-22',
                payload: r.payload ?? '',
                evidence: r.evidence
                  ? {
                      blackbox: {
                        request: target.request,
                        response: r.evidence,
                        timing_ms: r.evidence.timing_ms,
                      },
                    }
                  : {},
                remediation: '파일 경로 정규화 + 베이스 디렉토리 검증 + allowlist',
                owasp_category: 'A01:2021 - Broken Access Control',
              }),
            );
          }
        } catch (err) {
          this.logger.warn({
            message: 'Path Traversal 탐지 실패',
            error: err instanceof Error ? err.message : String(err),
          });
        }
      }

      // BFLA
      if (target.admin_endpoint) {
        try {
          const r = await bfla.detect(target.request);
          if (r.detected) {
            findings.push(
              this.make_finding({
                category: 'BFLA',
                confidence: r.confidence,
                severity: 'CRITICAL',
                title: 'Broken Function Level Authorization',
                description: `관리자 엔드포인트 ${r.privileged_endpoint} 가 저권한 계정에 노출`,
                cwe: 'CWE-285',
                payload: '',
                evidence: r.low_priv_response
                  ? {
                      blackbox: {
                        request: target.request,
                        response: r.low_priv_response,
                        timing_ms: r.low_priv_response.timing_ms,
                      },
                    }
                  : {},
                remediation: '엔드포인트 단위 역할 기반 접근 제어(RBAC) 추가',
                owasp_category: 'A01:2021 - Broken Access Control',
              }),
            );
          }
        } catch (err) {
          this.logger.warn({
            message: 'BFLA 탐지 실패',
            error: err instanceof Error ? err.message : String(err),
          });
        }
      }
    }

    return this.build_output(
      `VULN-AUTHZ: ${findings.length}개 발견`,
      findings,
      ['IDOR', 'MASS_ASSIGNMENT', 'PATH_TRAVERSAL', 'BFLA'],
      started,
    );
  }
}
