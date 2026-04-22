import { v4 as uuid } from 'uuid';
import { EndpointDiscoverer, type DiscoveredEndpoint } from './endpoint-discoverer';
import { TechFingerprinter, type TechFingerprint } from './tech-fingerprinter';
import { WAFDetector, type WAFProfile } from './waf-detector';
import type { AgentOutput, Finding, HttpResponse } from '../shared/types/common';
import type { CompressedState } from '../shared/types/scan-state';
import type { AgentDependencies, BaseAgent } from '../../orchestrator/src/agent-spawner';
import { now_iso } from '../shared/utils';
import { create_logger } from '../shared/logger';

const logger = create_logger('recon-dynamic');

export interface ReconDynamicResult {
  endpoints: DiscoveredEndpoint[];
  fingerprint: TechFingerprint;
  waf: WAFProfile;
}

export class ReconDynamicAgent implements BaseAgent {
  readonly agent_id = 'recon-dynamic';
  readonly phase = 'RECON' as const;

  result: ReconDynamicResult | null = null;

  constructor(private target_url: string) {}

  async run(_context: CompressedState, deps: AgentDependencies): Promise<AgentOutput> {
    const start = Date.now();
    const findings: Finding[] = [];

    logger.info({ message: 'recon-dynamic 시작', target: this.target_url });

    // 1. WAF 탐지
    let waf: WAFProfile;
    try {
      waf = await new WAFDetector().detect(this.target_url);
    } catch (err) {
      logger.warn({
        message: 'WAF 탐지 실패',
        error: err instanceof Error ? err.message : String(err),
      });
      waf = this.default_waf();
    }

    // 2. 정상 요청으로 기술스택 핑거프린트
    let fingerprint: TechFingerprint = {
      stacks: new Set(),
      server: null,
      powered_by: null,
      generator: null,
      headers_of_interest: {},
      cookies_of_interest: [],
    };
    try {
      const resp = await deps.coordinator.execute(this.agent_id, {
        method: 'GET',
        url: this.target_url,
        headers: {},
      });
      fingerprint = new TechFingerprinter().fingerprint(resp);

      // 보안 헤더 점검 Finding 생성
      for (const f of this.audit_security_headers(resp)) findings.push(f);
    } catch (err) {
      logger.warn({
        message: '기술스택 핑거프린트 실패',
        error: err instanceof Error ? err.message : String(err),
      });
    }

    // 3. 엔드포인트 발견
    let endpoints: DiscoveredEndpoint[] = [];
    try {
      endpoints = await new EndpointDiscoverer().discover(
        this.target_url,
        fingerprint.stacks,
      );
    } catch (err) {
      logger.warn({
        message: '엔드포인트 발견 실패',
        error: err instanceof Error ? err.message : String(err),
      });
    }

    // 4. 민감 디렉토리/파일 노출 Finding
    //    실제 signature 검증을 위해 GET으로 body 재조회 필요
    for (const ep of endpoints) {
      if (!this.is_sensitive_path(ep.url)) continue;
      if (ep.status === 404 || ep.status === 0) continue;

      // 실제 민감 내용이 노출되었는지 body로 검증
      let body = '';
      let actual_status = ep.status ?? 0;
      let headers: Record<string, string> = {};
      try {
        const resp = await deps.coordinator.execute(this.agent_id, {
          method: 'GET',
          url: ep.url,
          headers: {},
        });
        body = resp.body;
        actual_status = resp.status;
        headers = resp.headers;
      } catch {
        continue;
      }

      const confirmed = this.body_looks_sensitive(ep.url, body, headers);
      if (!confirmed) continue;

      findings.push({
        id: uuid(),
        category: 'INFORMATION_DISCLOSURE',
        status: 'confirmed',
        confidence: 0.9,
        severity: this.exposure_severity(ep.url),
        title: `민감 파일 노출: ${new URL(ep.url).pathname}`,
        description: `HTTP ${actual_status} 응답으로 민감 경로가 실제 내용과 함께 공개됨`,
        evidence: {
          blackbox: {
            request: { method: ep.method, url: ep.url, headers: {} },
            response: { status: actual_status, headers, body: body.slice(0, 500), timing_ms: 0 },
            timing_ms: 0,
          },
        },
        cwe: 'CWE-200',
        cvss_vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N',
        cvss_score: 7.5,
        payload: `GET ${ep.url}`,
        reproduction_steps: [`curl -i ${ep.url}`],
        chain_potential: 'high',
        remediation: '해당 경로를 웹 루트 밖으로 이동하거나 접근 제어 추가',
        owasp_category: 'A01:2021 - Broken Access Control',
        created_at: now_iso(),
      });
    }

    this.result = { endpoints, fingerprint, waf };

    return {
      agent_id: this.agent_id,
      phase: this.phase,
      reasoning: `Recon-Dynamic: endpoints=${endpoints.length}, stacks=${Array.from(fingerprint.stacks).join(',')}, waf=${waf.vendor}`,
      findings,
      coverage_assessment: {
        tested_categories: ['INFORMATION_DISCLOSURE', 'SECURITY_HEADER_MISSING', 'BACKUP_FILE_EXPOSURE'],
        untested_categories: [],
      },
      next_actions: [
        ...(endpoints.slice(0, 10).map((e) => `엔드포인트 검증: ${e.url}`)),
        waf.detected ? `WAF 우회 전략 적용: ${waf.vendor}` : 'WAF 미탐지',
      ],
      confidence_distribution: {},
      execution_time_ms: Date.now() - start,
    };
  }

  private audit_security_headers(resp: HttpResponse): Finding[] {
    const missing: string[] = [];
    const checks: Array<{ name: string; severity: Finding['severity']; cwe: string }> = [
      { name: 'strict-transport-security', severity: 'MEDIUM', cwe: 'CWE-319' },
      { name: 'x-frame-options', severity: 'MEDIUM', cwe: 'CWE-1021' },
      { name: 'x-content-type-options', severity: 'LOW', cwe: 'CWE-436' },
      { name: 'content-security-policy', severity: 'MEDIUM', cwe: 'CWE-1021' },
      { name: 'referrer-policy', severity: 'LOW', cwe: 'CWE-200' },
    ];
    const out: Finding[] = [];
    for (const c of checks) {
      if (!resp.headers[c.name]) {
        missing.push(c.name);
        out.push({
          id: uuid(),
          category: 'SECURITY_HEADER_MISSING',
          status: 'confirmed',
          confidence: 0.99,
          severity: c.severity,
          title: `보안 헤더 누락: ${c.name}`,
          description: `응답에 ${c.name} 헤더가 설정되지 않았습니다`,
          evidence: {
            blackbox: {
              request: { method: 'GET', url: this.target_url, headers: {} },
              response: resp,
              timing_ms: resp.timing_ms,
            },
          },
          cwe: c.cwe,
          cvss_vector: '',
          cvss_score: 0,
          payload: '',
          reproduction_steps: [`curl -I ${this.target_url}`],
          chain_potential: 'low',
          remediation: `${c.name} 헤더를 웹 서버 또는 앱에서 설정`,
          owasp_category: 'A05:2021 - Security Misconfiguration',
          created_at: now_iso(),
        });
      }
    }
    logger.debug({ message: '보안 헤더 감사', missing });
    return out;
  }

  private is_sensitive_path(url: string): boolean {
    const sensitive = [
      '/.env', '/.git/', '/Dockerfile', '/docker-compose',
      '/phpinfo', '/info.php', '/config.json', '/config.yaml',
      '/backup', '/dump.sql', '/db.sqlite',
      '/actuator/env', '/actuator/heapdump', '/actuator/httptrace',
      '/wp-config', '/.svn/', '/WEB-INF/', '/META-INF/',
    ];
    return sensitive.some((s) => url.includes(s));
  }

  /**
   * body 가 실제로 해당 파일 내용처럼 보이는지 signature 기반 검증.
   * SPA/프록시가 모든 경로에 index.html 반환하는 경우를 거른다.
   */
  private body_looks_sensitive(
    url: string,
    body: string,
    headers: Record<string, string>,
  ): boolean {
    if (!body) return false;
    // HTML 응답이면 거의 무조건 SPA/프레임워크 캐치올
    const ct = (headers['content-type'] ?? '').toLowerCase();
    if (ct.includes('text/html') && !url.endsWith('.php') && !url.endsWith('.html')) {
      return false;
    }

    const checks: Array<[RegExp, string]> = [
      [/^[A-Z_][A-Z0-9_]*\s*=.*$/m, '.env'],
      [/ref:\s*refs\/heads\//, '.git/HEAD'],
      [/\[core\][\s\S]*?repositoryformatversion/, '.git/config'],
      [/FROM\s+[\w/:.-]+/i, 'Dockerfile'],
      [/version:\s*['"]?[\d.]+['"]?\s*[\r\n]+services:/i, 'docker-compose'],
      [/(INSERT INTO|CREATE TABLE|PRAGMA|-- MySQL dump)/i, 'dump.sql'],
      [/<\?php|<!DOCTYPE html>[\s\S]{0,200}?phpinfo/i, 'phpinfo'],
      [/"[a-zA-Z_][\w]*"\s*:/, 'config.json'], // JSON config
      [/^---[\s\S]+[a-z_]+:\s/im, 'config.yaml'], // YAML
      [/PK\x03\x04|BZh|\x1f\x8b\x08/, 'backup archive'], // ZIP/BZ/GZ
      [/SQLite format 3\x00/, 'sqlite'],
      [/management:\s*[\s\S]+health:/, 'actuator'],
      [/define\s*\(\s*['"]DB_/i, 'wp-config'],
    ];
    for (const [pattern, _label] of checks) {
      if (pattern.test(body.slice(0, 5000))) return true;
    }
    return false;
  }

  private exposure_severity(url: string): Finding['severity'] {
    if (/actuator\/env|actuator\/heapdump|\.env|wp-config|dump\.sql|db\.sqlite/i.test(url)) return 'CRITICAL';
    if (/\.git|Dockerfile|config\.json|backup/i.test(url)) return 'HIGH';
    return 'MEDIUM';
  }

  private default_waf(): WAFProfile {
    return {
      detected: false,
      vendor: 'unknown',
      confidence: 0,
      bypass_strategy: {
        use_chunked_encoding: false,
        http_version: '1.1',
        add_noise_headers: false,
        preferred_encodings: ['url'],
        case_mutation: false,
        comment_injection: false,
        whitespace_variants: false,
        request_delay_ms: 100,
        jitter_ms: 50,
        vendor_specific: [],
      },
      block_response: { status_codes: [], body_signature: '', header_signature: '' },
    };
  }
}
