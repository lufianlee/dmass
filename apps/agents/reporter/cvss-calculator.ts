/**
 * CVSS v3.1 Base Score 계산기.
 * 벡터 문자열에서 각 메트릭을 파싱하고 공식대로 정확한 수치 산출.
 */
export interface CVSSMetrics {
  AV: 'N' | 'A' | 'L' | 'P';   // Attack Vector
  AC: 'L' | 'H';                // Attack Complexity
  PR: 'N' | 'L' | 'H';          // Privileges Required
  UI: 'N' | 'R';                // User Interaction
  S:  'U' | 'C';                // Scope
  C:  'N' | 'L' | 'H';          // Confidentiality
  I:  'N' | 'L' | 'H';          // Integrity
  A:  'N' | 'L' | 'H';          // Availability
}

const METRIC_WEIGHTS = {
  AV: { N: 0.85, A: 0.62, L: 0.55, P: 0.2 },
  AC: { L: 0.77, H: 0.44 },
  PR: {
    U: { N: 0.85, L: 0.62, H: 0.27 },
    C: { N: 0.85, L: 0.68, H: 0.5 },
  },
  UI: { N: 0.85, R: 0.62 },
  CIA: { N: 0, L: 0.22, H: 0.56 },
};

export class CVSSCalculator {
  calculate(vector: string): number {
    const metrics = this.parse_vector(vector);
    if (!metrics) return 0;

    const impact_sub_score =
      1 -
      (1 - METRIC_WEIGHTS.CIA[metrics.C]) *
        (1 - METRIC_WEIGHTS.CIA[metrics.I]) *
        (1 - METRIC_WEIGHTS.CIA[metrics.A]);

    const impact =
      metrics.S === 'U'
        ? 6.42 * impact_sub_score
        : 7.52 * (impact_sub_score - 0.029) - 3.25 * Math.pow(impact_sub_score - 0.02, 15);

    const exploitability =
      8.22 *
      METRIC_WEIGHTS.AV[metrics.AV] *
      METRIC_WEIGHTS.AC[metrics.AC] *
      METRIC_WEIGHTS.PR[metrics.S][metrics.PR] *
      METRIC_WEIGHTS.UI[metrics.UI];

    if (impact <= 0) return 0;

    const base =
      metrics.S === 'U'
        ? Math.min(impact + exploitability, 10)
        : Math.min(1.08 * (impact + exploitability), 10);

    return this.round_up(base);
  }

  parse_vector(vector: string): CVSSMetrics | null {
    if (!vector.startsWith('CVSS:3.1/') && !vector.startsWith('CVSS:3.0/')) return null;
    const parts = vector.replace(/^CVSS:3\.[01]\//, '').split('/');
    const map: Record<string, string> = {};
    for (const part of parts) {
      const [k, v] = part.split(':');
      if (k && v) map[k] = v;
    }

    const required = ['AV', 'AC', 'PR', 'UI', 'S', 'C', 'I', 'A'];
    for (const k of required) {
      if (!(k in map)) return null;
    }

    return {
      AV: map.AV as CVSSMetrics['AV'],
      AC: map.AC as CVSSMetrics['AC'],
      PR: map.PR as CVSSMetrics['PR'],
      UI: map.UI as CVSSMetrics['UI'],
      S: map.S as CVSSMetrics['S'],
      C: map.C as CVSSMetrics['C'],
      I: map.I as CVSSMetrics['I'],
      A: map.A as CVSSMetrics['A'],
    };
  }

  private round_up(value: number): number {
    return Math.ceil(value * 10) / 10;
  }

  severity_from_score(score: number): 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFO' {
    if (score >= 9.0) return 'CRITICAL';
    if (score >= 7.0) return 'HIGH';
    if (score >= 4.0) return 'MEDIUM';
    if (score > 0) return 'LOW';
    return 'INFO';
  }
}
