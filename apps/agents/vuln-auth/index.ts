import { BaseVulnAgent } from '../shared/base-vuln-agent';
import { JWTAuditor } from './jwt-auditor';
import { OAuthAuditor } from './oauth-auditor';
import { SAMLAuditor } from './saml-auditor';
import { PasswordResetAuditor } from './password-reset-auditor';
import { SessionAuditor } from './session-auditor';
import type { AgentDependencies } from '../../orchestrator/src/agent-spawner';
import type { AgentOutput, Finding, HttpRequest, HttpResponse } from '../shared/types/common';
import type { CompressedState } from '../shared/types/scan-state';

export interface AuthTestTarget {
  kind: 'jwt' | 'oauth' | 'saml' | 'password_reset' | 'session_cookie';
  authenticated_request?: HttpRequest;
  jwt_token?: string;
  jwt_header_name?: string;
  jwt_scheme?: string;
  oauth_authorize_url?: string;
  oauth_params?: { client_id: string; redirect_uri: string; response_type?: string };
  saml_acs_url?: string;
  saml_sample_response?: string;
  reset_endpoint?: string;
  known_username?: string;
  response_sample?: HttpResponse;
}

export class VulnAuthAgent extends BaseVulnAgent {
  readonly agent_id = 'vuln-auth';

  constructor(private targets: AuthTestTarget[]) {
    super();
  }

  async run(_context: CompressedState, deps: AgentDependencies): Promise<AgentOutput> {
    const started = Date.now();
    const findings: Finding[] = [];

    const jwt_auditor = new JWTAuditor(deps.coordinator, this.agent_id);
    const oauth_auditor = new OAuthAuditor(deps.coordinator, this.agent_id);
    const saml_auditor = new SAMLAuditor(deps.coordinator, this.agent_id);
    const reset_auditor = new PasswordResetAuditor(deps.coordinator, this.agent_id);
    const session_auditor = new SessionAuditor(deps.coordinator, this.agent_id);

    for (const target of this.targets) {
      if (target.kind === 'jwt' && target.authenticated_request && target.jwt_token) {
        try {
          const results = await jwt_auditor.audit(
            target.authenticated_request,
            target.jwt_token,
            target.jwt_header_name,
            target.jwt_scheme,
          );
          for (const r of results) {
            if (!r.detected) continue;
            findings.push(
              this.make_finding({
                category: 'JWT_VULNERABILITY',
                confidence: r.confidence,
                severity: (['alg_none', 'weak_secret', 'rs256_to_hs256', 'kid_path_traversal'] as const).includes(
                  r.attack as 'alg_none',
                )
                  ? 'CRITICAL'
                  : 'HIGH',
                title: `JWT: ${r.attack}`,
                description: r.notes.join('; '),
                cwe: 'CWE-347',
                payload: r.attack,
                evidence: r.evidence_response
                  ? {
                      blackbox: {
                        request: target.authenticated_request,
                        response: r.evidence_response,
                        timing_ms: r.evidence_response.timing_ms,
                      },
                    }
                  : {},
                remediation: '서명 검증 엄격화, 약한 시크릿 교체, alg allowlist 적용',
                owasp_category: 'A07:2021 - Identification and Authentication Failures',
              }),
            );
          }
        } catch (err) {
          this.logger.warn({
            message: 'JWT 감사 실패',
            error: err instanceof Error ? err.message : String(err),
          });
        }
      }

      if (target.kind === 'oauth' && target.oauth_authorize_url && target.oauth_params) {
        try {
          const issues = await oauth_auditor.audit_authorize_endpoint(
            target.oauth_authorize_url,
            target.oauth_params,
          );
          for (const issue of issues) {
            findings.push(
              this.make_finding({
                category: 'OAUTH_ABUSE',
                confidence: issue.confidence,
                severity: issue.kind === 'REDIRECT_URI_BYPASS' ? 'CRITICAL' : 'HIGH',
                title: `OAuth: ${issue.kind}`,
                description: issue.notes.join('; '),
                cwe: 'CWE-601',
                payload: '',
                evidence: issue.evidence
                  ? {
                      blackbox: {
                        request: { method: 'GET', url: target.oauth_authorize_url, headers: {} },
                        response: issue.evidence,
                        timing_ms: issue.evidence.timing_ms,
                      },
                    }
                  : {},
                remediation: 'state 필수화, redirect_uri 정확 매칭, PKCE 강제',
                owasp_category: 'A07:2021 - Identification and Authentication Failures',
              }),
            );
          }
        } catch (err) {
          this.logger.warn({
            message: 'OAuth 감사 실패',
            error: err instanceof Error ? err.message : String(err),
          });
        }
      }

      if (target.kind === 'saml' && target.saml_acs_url && target.saml_sample_response) {
        try {
          const issues = await saml_auditor.audit_acs(
            target.saml_acs_url,
            target.saml_sample_response,
          );
          for (const issue of issues) {
            findings.push(
              this.make_finding({
                category: 'SAML_ATTACK',
                confidence: issue.confidence,
                severity: issue.kind === 'XSW' || issue.kind === 'XXE' ? 'CRITICAL' : 'HIGH',
                title: `SAML: ${issue.kind}`,
                description: issue.notes.join('; '),
                cwe: issue.kind === 'XXE' ? 'CWE-611' : 'CWE-347',
                payload: '',
                evidence: issue.evidence
                  ? {
                      blackbox: {
                        request: { method: 'POST', url: target.saml_acs_url, headers: {} },
                        response: issue.evidence,
                        timing_ms: issue.evidence.timing_ms,
                      },
                    }
                  : {},
                remediation: 'XML 서명 참조 검증 엄격화, XXE 비활성화, 엔티티 화이트리스트',
                owasp_category: 'A07:2021 - Identification and Authentication Failures',
              }),
            );
          }
        } catch (err) {
          this.logger.warn({
            message: 'SAML 감사 실패',
            error: err instanceof Error ? err.message : String(err),
          });
        }
      }

      if (target.kind === 'password_reset' && target.reset_endpoint && target.known_username) {
        try {
          const issues = await reset_auditor.audit(target.reset_endpoint, target.known_username);
          for (const issue of issues) {
            findings.push(
              this.make_finding({
                category: 'PASSWORD_RESET_FLAW',
                confidence: issue.confidence,
                severity: issue.kind === 'HOST_HEADER_INJECTION' ? 'CRITICAL' : 'MEDIUM',
                title: `Password Reset: ${issue.kind}`,
                description: issue.notes.join('; '),
                cwe: 'CWE-640',
                payload: '',
                evidence: issue.evidence
                  ? {
                      blackbox: {
                        request: { method: 'POST', url: target.reset_endpoint, headers: {} },
                        response: issue.evidence,
                        timing_ms: issue.evidence.timing_ms,
                      },
                    }
                  : {},
                remediation: 'Host 헤더 검증, 토큰 랜덤성 + 짧은 만료, 응답 일관화',
                owasp_category: 'A07:2021 - Identification and Authentication Failures',
              }),
            );
          }
        } catch (err) {
          this.logger.warn({
            message: 'Password reset 감사 실패',
            error: err instanceof Error ? err.message : String(err),
          });
        }
      }

      if (target.kind === 'session_cookie' && target.response_sample) {
        const issues = session_auditor.audit_cookie_flags(target.response_sample);
        for (const issue of issues) {
          findings.push(
            this.make_finding({
              category: 'SESSION_MANAGEMENT',
              confidence: issue.confidence,
              severity: 'MEDIUM',
              title: `Session cookie: ${issue.kind}`,
              description: issue.notes.join('; '),
              cwe: 'CWE-614',
              payload: '',
              evidence: issue.evidence
                ? {
                    blackbox: {
                      request: { method: 'GET', url: 'N/A', headers: {} },
                      response: issue.evidence,
                      timing_ms: issue.evidence.timing_ms,
                    },
                  }
                : {},
              remediation: 'Set-Cookie에 HttpOnly; Secure; SameSite=Lax|Strict 적용',
              owasp_category: 'A07:2021 - Identification and Authentication Failures',
            }),
          );
        }
      }
    }

    return this.build_output(
      `VULN-AUTH: ${findings.length}개 발견`,
      findings,
      ['JWT_VULNERABILITY', 'OAUTH_ABUSE', 'SAML_ATTACK', 'PASSWORD_RESET_FLAW', 'SESSION_MANAGEMENT'],
      started,
    );
  }
}
