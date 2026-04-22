import { BaseVulnAgent } from '../shared/base-vuln-agent';
import { SQLiDetector } from './sqli-detector';
import { NoSQLInjectionDetector } from './nosql-detector';
import { SSTIDetector } from './ssti-detector';
import { CommandInjectionDetector } from './cmdi-detector';
import { XXEDetector } from './xxe-detector';
import { HTTPSmugglingDetector } from './smuggling-detector';
import { GraphQLAuditor } from './graphql-auditor';
import type { AgentDependencies } from '../../orchestrator/src/agent-spawner';
import type { AgentOutput, Finding, HttpRequest } from '../shared/types/common';
import type { CompressedState } from '../shared/types/scan-state';

export interface InjectionTestTarget {
  request: HttpRequest;
  params: Array<{ name: string; value: string; location: 'query' | 'body' | 'path' }>;
  is_graphql?: boolean;
  check_smuggling?: boolean;
}

export class VulnInjectionAgent extends BaseVulnAgent {
  readonly agent_id = 'vuln-injection';

  constructor(private targets: InjectionTestTarget[]) {
    super();
  }

  async run(_context: CompressedState, deps: AgentDependencies): Promise<AgentOutput> {
    const started = Date.now();
    const findings: Finding[] = [];

    const sqli = new SQLiDetector(deps.coordinator, this.agent_id);
    const nosql = new NoSQLInjectionDetector(deps.coordinator, this.agent_id);
    const ssti = new SSTIDetector(deps.coordinator, this.agent_id);
    const cmdi = new CommandInjectionDetector(deps.coordinator, this.agent_id, deps.oob_server);
    const xxe = new XXEDetector(deps.coordinator, this.agent_id, deps.oob_server);
    const smuggling = new HTTPSmugglingDetector(deps.coordinator, this.agent_id);
    const graphql = new GraphQLAuditor(deps.coordinator, this.agent_id);

    for (const target of this.targets) {
      for (const param of target.params) {
        // SQLi
        try {
          const r = await sqli.detect(target.request, param.name, param.value);
          if (r.detected) {
            findings.push(
              this.make_finding({
                category: 'SQL_INJECTION',
                confidence: r.confidence,
                severity: r.confidence >= 0.9 ? 'CRITICAL' : 'HIGH',
                title: `SQL Injection (${r.technique})${r.dbms ? ` - ${r.dbms}` : ''}`,
                description: `파라미터 ${param.name} 에서 ${r.technique}-based SQLi 탐지`,
                cwe: 'CWE-89',
                payload: r.evidence_payload ?? '',
                evidence: r.evidence_response
                  ? {
                      blackbox: {
                        request: target.request,
                        response: r.evidence_response,
                        timing_ms: r.evidence_response.timing_ms,
                      },
                    }
                  : {},
                reproduction_steps: [
                  `${target.request.method} ${target.request.url}`,
                  `파라미터 ${param.name}=${r.evidence_payload} 주입`,
                ],
                chain_potential: 'high',
                remediation: '파라미터화된 쿼리(prepared statement) 사용',
                owasp_category: 'A03:2021 - Injection',
              }),
            );
          }
        } catch (err) {
          this.logger.warn({
            message: 'SQLi 탐지 실패',
            param: param.name,
            error: err instanceof Error ? err.message : String(err),
          });
        }

        // NoSQLi
        if (target.request.body && target.request.body.trim().startsWith('{')) {
          try {
            const r = await nosql.detect(target.request, param.name, param.value);
            if (r.detected) {
              findings.push(
                this.make_finding({
                  category: 'NOSQL_INJECTION',
                  confidence: r.confidence,
                  severity: 'HIGH',
                  title: `NoSQL Injection (operator)`,
                  description: `필드 ${param.name} 에 MongoDB operator 주입 성공`,
                  cwe: 'CWE-943',
                  payload: r.payload ?? '',
                  evidence: r.evidence_response
                    ? {
                        blackbox: {
                          request: target.request,
                          response: r.evidence_response,
                          timing_ms: r.evidence_response.timing_ms,
                        },
                      }
                    : {},
                  remediation: '입력값 타입 검증 + MongoDB operator 화이트리스트',
                }),
              );
            }
          } catch (err) {
            this.logger.warn({
              message: 'NoSQLi 탐지 실패',
              error: err instanceof Error ? err.message : String(err),
            });
          }
        }

        // SSTI
        try {
          const r = await ssti.detect(target.request, param.name, param.value);
          if (r.detected) {
            findings.push(
              this.make_finding({
                category: 'SSTI',
                confidence: r.confidence,
                severity: r.rce_possible ? 'CRITICAL' : 'HIGH',
                title: `Server-Side Template Injection (${r.engine})${r.rce_possible ? ' - RCE' : ''}`,
                description: `파라미터 ${param.name} 에서 ${r.engine} 템플릿 표현식이 렌더링됨`,
                cwe: 'CWE-1336',
                payload: r.evidence_payload ?? '',
                evidence: r.evidence_response
                  ? {
                      blackbox: {
                        request: target.request,
                        response: r.evidence_response,
                        timing_ms: r.evidence_response.timing_ms,
                      },
                    }
                  : {},
                remediation: '템플릿 엔진에 사용자 입력을 절대 전달하지 말 것. 샌드박스 모드 활성화.',
              }),
            );
          }
        } catch (err) {
          this.logger.warn({
            message: 'SSTI 탐지 실패',
            error: err instanceof Error ? err.message : String(err),
          });
        }

        // CMDi
        try {
          const r = await cmdi.detect(target.request, param.name, param.value);
          if (r.detected) {
            findings.push(
              this.make_finding({
                category: 'COMMAND_INJECTION',
                confidence: r.confidence,
                severity: 'CRITICAL',
                title: `Command Injection (${r.technique})`,
                description: `파라미터 ${param.name} 에서 OS 명령 인젝션 확인`,
                cwe: 'CWE-78',
                payload: r.evidence_payload ?? '',
                evidence: r.evidence_response
                  ? {
                      blackbox: {
                        request: target.request,
                        response: r.evidence_response,
                        timing_ms: r.evidence_response.timing_ms,
                      },
                    }
                  : {},
                remediation: 'exec/system 함수에 사용자 입력 전달 금지. argv 배열 사용.',
              }),
            );
          }
        } catch (err) {
          this.logger.warn({
            message: 'CMDi 탐지 실패',
            error: err instanceof Error ? err.message : String(err),
          });
        }
      }

      // XXE (요청 단위)
      try {
        const r = await xxe.detect(target.request);
        if (r.detected) {
          findings.push(
            this.make_finding({
              category: 'XXE',
              confidence: r.confidence,
              severity: 'HIGH',
              title: `XML External Entity (${r.technique})`,
              description: `XXE 페이로드가 처리됨`,
              cwe: 'CWE-611',
              payload: r.payload ?? '',
              evidence: r.evidence_response
                ? {
                    blackbox: {
                      request: target.request,
                      response: r.evidence_response,
                      timing_ms: r.evidence_response.timing_ms,
                    },
                  }
                : {},
              remediation: 'XML 파서에 external entity 처리 비활성화',
            }),
          );
        }
      } catch (err) {
        this.logger.warn({
          message: 'XXE 탐지 실패',
          error: err instanceof Error ? err.message : String(err),
        });
      }

      // GraphQL
      if (target.is_graphql) {
        try {
          const issues = await graphql.audit(target.request.url);
          for (const issue of issues) {
            findings.push(
              this.make_finding({
                category: 'GRAPHQL_INJECTION',
                confidence: issue.confidence,
                severity:
                  issue.kind === 'INTROSPECTION_ENABLED'
                    ? 'MEDIUM'
                    : issue.kind === 'DEEP_NESTING'
                    ? 'HIGH'
                    : 'MEDIUM',
                title: `GraphQL: ${issue.kind}`,
                description: issue.notes.join('; '),
                cwe: 'CWE-863',
                payload: '',
                evidence: issue.evidence
                  ? {
                      blackbox: {
                        request: target.request,
                        response: issue.evidence,
                        timing_ms: issue.evidence.timing_ms,
                      },
                    }
                  : {},
                remediation: 'introspection 프로덕션에서 비활성화. depth/alias limit 적용.',
              }),
            );
          }
        } catch (err) {
          this.logger.warn({
            message: 'GraphQL 감사 실패',
            error: err instanceof Error ? err.message : String(err),
          });
        }
      }

      // HTTP Smuggling
      if (target.check_smuggling) {
        try {
          const r = await smuggling.probe(target.request.url);
          if (r.detected) {
            findings.push(
              this.make_finding({
                category: 'HTTP_SMUGGLING',
                confidence: r.confidence,
                severity: 'HIGH',
                title: `HTTP Request Smuggling (${r.variant})`,
                description: `타이밍 기반 ${r.variant} 스머글링 가능성 탐지`,
                cwe: 'CWE-444',
                payload: `${r.variant} chunked/CL 조합`,
                evidence: {},
                remediation: '프론트엔드/백엔드 HTTP 파서 일관성 확보, Transfer-Encoding 정규화',
              }),
            );
          }
        } catch (err) {
          this.logger.warn({
            message: 'smuggling 탐지 실패',
            error: err instanceof Error ? err.message : String(err),
          });
        }
      }
    }

    return this.build_output(
      `VULN-INJECTION: ${findings.length}개 발견, ${this.targets.length}개 타겟 검사`,
      findings,
      ['SQL_INJECTION', 'NOSQL_INJECTION', 'SSTI', 'COMMAND_INJECTION', 'XXE', 'HTTP_SMUGGLING', 'GRAPHQL_INJECTION'],
      started,
    );
  }
}
