import type { Finding } from '../shared/types/common';

export interface SARIFLog {
  $schema: string;
  version: string;
  runs: Array<{
    tool: {
      driver: {
        name: string;
        version: string;
        informationUri: string;
        rules: Array<{
          id: string;
          name: string;
          shortDescription: { text: string };
          fullDescription: { text: string };
          help: { text: string };
          properties: { security_severity: string };
        }>;
      };
    };
    results: Array<{
      ruleId: string;
      level: 'error' | 'warning' | 'note';
      message: { text: string };
      locations: Array<{
        physicalLocation: {
          artifactLocation: { uri: string };
          region?: { startLine: number };
        };
      }>;
      properties?: Record<string, unknown>;
    }>;
  }>;
}

/**
 * SARIF 2.1.0 export (CI/CD 연동 - GitHub code scanning 등).
 */
export class SARIFExporter {
  export(findings: Finding[]): SARIFLog {
    const rule_ids = Array.from(new Set(findings.map((f) => f.category)));

    return {
      $schema: 'https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json',
      version: '2.1.0',
      runs: [
        {
          tool: {
            driver: {
              name: 'DMASS',
              version: '2.0.0',
              informationUri: 'https://github.com/dmass/dmass',
              rules: rule_ids.map((id) => ({
                id,
                name: id,
                shortDescription: { text: id },
                fullDescription: { text: this.category_description(id) },
                help: { text: this.category_description(id) },
                properties: { security_severity: this.category_cvss_default(id) },
              })),
            },
          },
          results: findings.map((f) => this.finding_to_result(f)),
        },
      ],
    };
  }

  private finding_to_result(f: Finding): SARIFLog['runs'][0]['results'][0] {
    const level: 'error' | 'warning' | 'note' =
      f.severity === 'CRITICAL' || f.severity === 'HIGH'
        ? 'error'
        : f.severity === 'MEDIUM'
        ? 'warning'
        : 'note';

    const wb = f.evidence.whitebox;
    const bb = f.evidence.blackbox;

    const uri = wb?.file ?? bb?.request.url ?? 'unknown';
    const region = wb?.line ? { startLine: wb.line } : undefined;

    return {
      ruleId: f.category,
      level,
      message: { text: `${f.title} — ${f.description}` },
      locations: [
        {
          physicalLocation: {
            artifactLocation: { uri },
            region,
          },
        },
      ],
      properties: {
        confidence: f.confidence,
        status: f.status,
        cwe: f.cwe,
        cvss_score: f.cvss_score,
        cvss_vector: f.cvss_vector,
        owasp_category: f.owasp_category,
      },
    };
  }

  private category_description(category: string): string {
    const descriptions: Record<string, string> = {
      SQL_INJECTION: 'SQL Injection vulnerability (CWE-89)',
      XSS_REFLECTED: 'Reflected Cross-Site Scripting (CWE-79)',
      XSS_STORED: 'Stored Cross-Site Scripting (CWE-79)',
      SSRF: 'Server-Side Request Forgery (CWE-918)',
      IDOR: 'Insecure Direct Object Reference (CWE-639)',
    };
    return descriptions[category] ?? category;
  }

  private category_cvss_default(category: string): string {
    if (/SQL_INJECTION|COMMAND_INJECTION|SSTI/i.test(category)) return '9.8';
    if (/SSRF|IDOR|XSS_STORED/i.test(category)) return '8.1';
    if (/XSS_REFLECTED|OPEN_REDIRECT/i.test(category)) return '6.1';
    return '5.0';
  }
}
