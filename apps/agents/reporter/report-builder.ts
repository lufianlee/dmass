import type { Finding, Severity } from '../shared/types/common';
import type { ScanState } from '../shared/types/scan-state';

export class ReportBuilder {
  /**
   * Executive Summary (비기술 임원용).
   */
  executive(state: ScanState): string {
    const severity_counts = this.count_by_severity(state.confirmed_findings);
    const total = state.confirmed_findings.length;
    const validated = state.confirmed_findings.filter((f) => f.status === 'validated').length;

    const lines: string[] = [
      '# DMASS Security Assessment - Executive Summary',
      '',
      `**Scan ID**: ${state.scan_id}`,
      `**Mode**: ${state.mode}`,
      `**Duration**: ${(state.execution_time_seconds / 60).toFixed(1)} minutes`,
      `**Started**: ${state.started_at}`,
      '',
      '## 요약',
      '',
      `총 ${total}개의 취약점이 발견되었으며, 그 중 ${validated}개가 PoC로 검증되었습니다.`,
      '',
      '| Severity | Count |',
      '|----------|-------|',
      `| 🔴 CRITICAL | ${severity_counts.CRITICAL} |`,
      `| 🟠 HIGH     | ${severity_counts.HIGH} |`,
      `| 🟡 MEDIUM   | ${severity_counts.MEDIUM} |`,
      `| 🟢 LOW      | ${severity_counts.LOW} |`,
      `| ⚪ INFO     | ${severity_counts.INFO} |`,
      '',
      '## 주요 공격 체인',
      '',
      ...this.chain_summary(state),
      '',
      '## 비즈니스 영향',
      '',
      ...this.business_impact(state.confirmed_findings),
      '',
      '## 권장 조치 우선순위',
      '',
      ...this.priority_actions(state.confirmed_findings),
    ];
    return lines.join('\n');
  }

  /**
   * Technical Report (개발자/보안팀용).
   */
  technical(state: ScanState): string {
    const lines: string[] = [
      '# DMASS Technical Report',
      '',
      `Scan ID: ${state.scan_id}`,
      `Target: ${JSON.stringify(state.target)}`,
      '',
      '## Findings',
      '',
    ];

    const sorted = [...state.confirmed_findings].sort(
      (a, b) => b.cvss_score - a.cvss_score,
    );

    for (const f of sorted) {
      lines.push(`### [${f.severity}] ${f.title} (${f.id})`);
      lines.push('');
      lines.push(`- **Category**: ${f.category}`);
      lines.push(`- **Status**: ${f.status}`);
      lines.push(`- **Confidence**: ${(f.confidence * 100).toFixed(1)}%`);
      lines.push(`- **CWE**: ${f.cwe}`);
      lines.push(`- **CVSS**: ${f.cvss_score} (${f.cvss_vector})`);
      lines.push(`- **OWASP**: ${f.owasp_category}`);
      lines.push('');
      lines.push(`**Description**: ${f.description}`);
      lines.push('');

      if (f.payload) {
        lines.push('**Payload**:');
        lines.push('```');
        lines.push(f.payload);
        lines.push('```');
        lines.push('');
      }

      if (f.evidence.blackbox) {
        const bb = f.evidence.blackbox;
        lines.push('**Request**:');
        lines.push('```http');
        lines.push(`${bb.request.method} ${bb.request.url}`);
        for (const [k, v] of Object.entries(bb.request.headers)) {
          lines.push(`${k}: ${v}`);
        }
        if (bb.request.body) lines.push(`\n${bb.request.body.slice(0, 500)}`);
        lines.push('```');
        lines.push('');
        lines.push('**Response**:');
        lines.push('```http');
        lines.push(`HTTP ${bb.response.status}`);
        for (const [k, v] of Object.entries(bb.response.headers).slice(0, 10)) {
          lines.push(`${k}: ${v}`);
        }
        lines.push('\n' + bb.response.body.slice(0, 500));
        lines.push('```');
        lines.push('');
      }

      if (f.evidence.whitebox) {
        const wb = f.evidence.whitebox;
        lines.push('**Source Location**:');
        lines.push(`- File: \`${wb.file}\``);
        lines.push(`- Line: ${wb.line}`);
        lines.push(`- Flow: ${wb.flow_path}`);
        lines.push('```');
        lines.push(wb.code_snippet);
        lines.push('```');
        lines.push('');
      }

      if (f.reproduction_steps.length > 0) {
        lines.push('**Reproduction**:');
        for (const s of f.reproduction_steps) lines.push(`1. ${s}`);
        lines.push('');
      }

      lines.push(`**Remediation**: ${f.remediation}`);
      lines.push('');
      lines.push('---');
      lines.push('');
    }

    return lines.join('\n');
  }

  /**
   * Remediation Guide (구체적 수정 방법).
   */
  remediation(state: ScanState): string {
    const lines: string[] = [
      '# DMASS Remediation Guide',
      '',
      '## 우선순위 1: CRITICAL 이슈 (즉시 조치 필요)',
      '',
    ];

    const critical = state.confirmed_findings.filter((f) => f.severity === 'CRITICAL');
    if (critical.length === 0) lines.push('_CRITICAL 이슈 없음_');
    for (const f of critical) {
      lines.push(`### ${f.title}`);
      lines.push(`- **CWE**: ${f.cwe}`);
      lines.push(`- **조치**: ${f.remediation}`);
      lines.push('');
    }

    lines.push('## 우선순위 2: HIGH 이슈 (1주 내 조치)');
    lines.push('');
    const high = state.confirmed_findings.filter((f) => f.severity === 'HIGH');
    if (high.length === 0) lines.push('_HIGH 이슈 없음_');
    for (const f of high) {
      lines.push(`### ${f.title}`);
      lines.push(`- **조치**: ${f.remediation}`);
      lines.push('');
    }

    lines.push('## 우선순위 3: MEDIUM / LOW');
    lines.push('');
    const lower = state.confirmed_findings.filter((f) => f.severity === 'MEDIUM' || f.severity === 'LOW');
    for (const f of lower) {
      lines.push(`- **[${f.severity}]** ${f.title}: ${f.remediation}`);
    }

    return lines.join('\n');
  }

  private count_by_severity(findings: Finding[]): Record<Severity, number> {
    const out: Record<Severity, number> = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 };
    for (const f of findings) out[f.severity]++;
    return out;
  }

  private chain_summary(state: ScanState): string[] {
    if (state.chain_candidates.length === 0) return ['- 단일 취약점만 발견됨 (체인 없음)'];
    return state.chain_candidates.slice(0, 5).map(
      (c) => `- **${c.chain_type}** (${c.estimated_severity}): ${c.escalation_path.join(' → ')}`,
    );
  }

  private business_impact(findings: Finding[]): string[] {
    const critical_count = findings.filter((f) => f.severity === 'CRITICAL').length;
    const high_count = findings.filter((f) => f.severity === 'HIGH').length;
    const lines: string[] = [];

    if (critical_count > 0) {
      lines.push(`- **즉각적 비즈니스 리스크**: ${critical_count}개의 CRITICAL 취약점은 데이터 유출, 서비스 중단, 또는 계정 탈취를 유발할 수 있습니다.`);
    }
    if (high_count > 0) {
      lines.push(`- **규제 리스크**: ${high_count}개의 HIGH 취약점은 GDPR/PCI-DSS/HIPAA 등 컴플라이언스 위반 가능성이 있습니다.`);
    }
    if (findings.some((f) => f.category === 'SECRETS_EXPOSURE')) {
      lines.push('- **자격증명 노출**: 소스코드에 하드코딩된 시크릿이 탐지되어 즉시 회전(rotation) 필요합니다.');
    }
    if (findings.some((f) => f.category === 'CLOUD_METADATA_EXPOSURE')) {
      lines.push('- **클라우드 계정 위험**: SSRF를 통한 메타데이터 접근으로 클라우드 IAM 탈취 가능성이 있습니다.');
    }
    return lines.length > 0 ? lines : ['- 발견된 취약점의 비즈니스 영향 평가가 필요합니다.'];
  }

  private priority_actions(findings: Finding[]): string[] {
    const sorted = [...findings]
      .filter((f) => f.severity === 'CRITICAL' || f.severity === 'HIGH')
      .sort((a, b) => b.cvss_score - a.cvss_score)
      .slice(0, 10);
    return sorted.map((f, i) => `${i + 1}. **${f.title}** — ${f.remediation}`);
  }
}
