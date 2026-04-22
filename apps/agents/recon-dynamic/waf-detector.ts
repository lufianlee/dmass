import { create_http_client } from '../shared/http-client';
import { create_logger } from '../shared/logger';

const logger = create_logger('waf-detector');

export type WAFVendor =
  | 'cloudflare'
  | 'aws_waf'
  | 'akamai'
  | 'imperva'
  | 'f5_bigip'
  | 'barracuda'
  | 'sucuri'
  | 'fastly'
  | 'azure_frontdoor'
  | 'unknown';

export interface WAFBypassStrategy {
  use_chunked_encoding: boolean;
  http_version: '1.0' | '1.1' | '2.0';
  add_noise_headers: boolean;
  preferred_encodings: Array<'url' | 'double_url' | 'unicode' | 'html_entity' | 'base64' | 'hex'>;
  case_mutation: boolean;
  comment_injection: boolean;
  whitespace_variants: boolean;
  request_delay_ms: number;
  jitter_ms: number;
  vendor_specific: string[];
}

export interface WAFProfile {
  detected: boolean;
  vendor: WAFVendor;
  confidence: number;
  bypass_strategy: WAFBypassStrategy;
  block_response: {
    status_codes: number[];
    body_signature: string;
    header_signature: string;
  };
}

interface ProbeResponse {
  type: string;
  status: number;
  headers: Record<string, string>;
  body_snippet: string;
}

export class WAFDetector {
  private client = create_http_client({ timeout: 8000 });

  async detect(target_url: string): Promise<WAFProfile> {
    try {
      const responses = await this.collect_probe_responses(target_url);
      return this.fingerprint(responses);
    } catch (err) {
      logger.warn({
        message: 'WAF 탐지 실패, unknown 으로 반환',
        target: target_url,
        error: err instanceof Error ? err.message : String(err),
      });
      return this.default_unknown_profile();
    }
  }

  private async collect_probe_responses(url: string): Promise<ProbeResponse[]> {
    const results: ProbeResponse[] = [];

    // 1) 정상 요청
    const normal = await this.safe_request(url);
    results.push({ type: 'normal', ...normal });

    // 2) 명백한 공격 패턴 (탐지 전용)
    let attack_url: string;
    try {
      const u = new URL(url);
      u.searchParams.set('q', '<script>alert(1)</script>');
      u.searchParams.set('id', "1' OR 1=1--");
      attack_url = u.toString();
    } catch {
      attack_url = url;
    }

    const blocked = await this.safe_request(attack_url);
    results.push({ type: 'attack_probe', ...blocked });

    return results;
  }

  private async safe_request(url: string): Promise<Omit<ProbeResponse, 'type'>> {
    try {
      const resp = await this.client.get(url, { validateStatus: () => true });
      const raw_headers = resp.headers as Record<string, unknown>;
      const headers: Record<string, string> = {};
      for (const [k, v] of Object.entries(raw_headers)) {
        if (typeof v === 'string') headers[k.toLowerCase()] = v;
        else if (Array.isArray(v)) headers[k.toLowerCase()] = v.join(', ');
      }
      const body = typeof resp.data === 'string' ? resp.data : JSON.stringify(resp.data);
      return {
        status: resp.status,
        headers,
        body_snippet: (body ?? '').slice(0, 4000),
      };
    } catch {
      return { status: 0, headers: {}, body_snippet: '' };
    }
  }

  private fingerprint(responses: ProbeResponse[]): WAFProfile {
    const all_headers: Record<string, string> = {};
    for (const r of responses) Object.assign(all_headers, r.headers);
    const bodies = responses.map((r) => r.body_snippet).join('\n');
    const statuses = responses.map((r) => r.status);

    // Cloudflare
    if (
      all_headers['cf-ray'] ||
      all_headers['cf-cache-status'] ||
      (all_headers['server'] ?? '').includes('cloudflare') ||
      /Cloudflare Ray ID|cloudflare\.com\/5xx-error-landing/i.test(bodies)
    ) {
      return this.build('cloudflare', 0.97, statuses, bodies, all_headers, {
        use_chunked_encoding: true,
        http_version: '1.1',
        add_noise_headers: true,
        preferred_encodings: ['url', 'unicode', 'double_url'],
        case_mutation: true,
        comment_injection: true,
        whitespace_variants: true,
        request_delay_ms: 500,
        jitter_ms: 300,
        vendor_specific: [
          'CF_BYPASS_CHUNKED_BODY',
          'CF_BYPASS_UNICODE_NORMALIZATION',
          'CF_BYPASS_PATH_OBFUSCATION',
          'CF_BYPASS_HEADER_INJECTION',
          'CF_BYPASS_JSON_UNICODE',
        ],
      });
    }

    // AWS WAF
    if (
      all_headers['x-amzn-requestid'] ||
      all_headers['x-amz-cf-id'] ||
      all_headers['x-amz-id-2'] ||
      (statuses.includes(403) && /AWSAccessDenied|AccessDenied/i.test(bodies))
    ) {
      return this.build('aws_waf', 0.93, statuses, bodies, all_headers, {
        use_chunked_encoding: false,
        http_version: '1.1',
        add_noise_headers: false,
        preferred_encodings: ['url', 'double_url', 'html_entity'],
        case_mutation: true,
        comment_injection: true,
        whitespace_variants: true,
        request_delay_ms: 300,
        jitter_ms: 200,
        vendor_specific: [
          'AWS_BYPASS_MANAGED_RULE_SQLI',
          'AWS_BYPASS_BODY_SIZE_LIMIT',
          'AWS_BYPASS_REGEX_EDGE_CASES',
          'AWS_BYPASS_JSON_BODY_SMUGGLING',
        ],
      });
    }

    // Akamai
    if (
      all_headers['x-akamai-transformed'] ||
      all_headers['akamai-grn'] ||
      /Reference&#32;#|Access Denied\. Your request has been blocked/i.test(bodies)
    ) {
      return this.build('akamai', 0.9, statuses, bodies, all_headers, {
        use_chunked_encoding: true,
        http_version: '2.0',
        add_noise_headers: false,
        preferred_encodings: ['unicode', 'html_entity'],
        case_mutation: false,
        comment_injection: true,
        whitespace_variants: true,
        request_delay_ms: 800,
        jitter_ms: 400,
        vendor_specific: [
          'AKAMAI_BYPASS_PRAGMA_NO_CACHE',
          'AKAMAI_BYPASS_SLOW_POST',
          'AKAMAI_BYPASS_MULTIPART_CONFUSION',
        ],
      });
    }

    // Imperva (Incapsula)
    if (
      all_headers['x-iinfo'] ||
      (all_headers['x-cdn'] ?? '').toLowerCase().includes('imperva') ||
      /incapsula incident id|_incap_ses_/i.test(bodies)
    ) {
      return this.build('imperva', 0.92, statuses, bodies, all_headers, {
        use_chunked_encoding: false,
        http_version: '1.1',
        add_noise_headers: true,
        preferred_encodings: ['url', 'double_url'],
        case_mutation: true,
        comment_injection: true,
        whitespace_variants: false,
        request_delay_ms: 600,
        jitter_ms: 250,
        vendor_specific: [
          'IMPERVA_BYPASS_COOKIE_MANIPULATION',
          'IMPERVA_BYPASS_PARAMETER_POLLUTION',
        ],
      });
    }

    // F5 BIG-IP
    if (
      (all_headers['x-cnection'] ?? '').includes('close') ||
      (all_headers['server'] ?? '').includes('BigIP') ||
      /The requested URL was rejected|Your support ID is/i.test(bodies)
    ) {
      return this.build('f5_bigip', 0.88, statuses, bodies, all_headers, {
        use_chunked_encoding: true,
        http_version: '1.0',
        add_noise_headers: false,
        preferred_encodings: ['url', 'hex'],
        case_mutation: true,
        comment_injection: true,
        whitespace_variants: true,
        request_delay_ms: 400,
        jitter_ms: 200,
        vendor_specific: [
          'F5_BYPASS_HTTP10_DOWNGRADE',
          'F5_BYPASS_CHUNKED_TRANSFER',
          'F5_BYPASS_PARAMETER_LIMIT',
        ],
      });
    }

    // Azure Front Door
    if (
      all_headers['x-azure-ref'] ||
      all_headers['x-fd-healthprobe'] ||
      (statuses.includes(403) && (all_headers['server'] ?? '').includes('AzureFrontDoor'))
    ) {
      return this.build('azure_frontdoor', 0.85, statuses, bodies, all_headers, {
        use_chunked_encoding: false,
        http_version: '1.1',
        add_noise_headers: false,
        preferred_encodings: ['url', 'unicode'],
        case_mutation: true,
        comment_injection: true,
        whitespace_variants: true,
        request_delay_ms: 350,
        jitter_ms: 150,
        vendor_specific: [
          'AZURE_BYPASS_OWASP_RULESET_GAPS',
          'AZURE_BYPASS_CUSTOM_RULE_LOGIC',
        ],
      });
    }

    // Sucuri
    if (
      (all_headers['server'] ?? '').toLowerCase().includes('sucuri') ||
      /sucuri website firewall/i.test(bodies)
    ) {
      return this.build('sucuri', 0.88, statuses, bodies, all_headers, {
        use_chunked_encoding: false,
        http_version: '1.1',
        add_noise_headers: true,
        preferred_encodings: ['url', 'unicode'],
        case_mutation: true,
        comment_injection: false,
        whitespace_variants: true,
        request_delay_ms: 500,
        jitter_ms: 200,
        vendor_specific: ['SUCURI_GENERIC_ENCODE'],
      });
    }

    // Fastly
    if (all_headers['x-served-by'] && all_headers['x-served-by'].includes('cache')) {
      return this.build('fastly', 0.8, statuses, bodies, all_headers, {
        use_chunked_encoding: false,
        http_version: '1.1',
        add_noise_headers: false,
        preferred_encodings: ['url'],
        case_mutation: false,
        comment_injection: false,
        whitespace_variants: false,
        request_delay_ms: 300,
        jitter_ms: 100,
        vendor_specific: ['FASTLY_VCL_EDGE'],
      });
    }

    // 미탐지
    return this.default_unknown_profile(statuses, bodies);
  }

  private build(
    vendor: WAFVendor,
    confidence: number,
    statuses: number[],
    bodies: string,
    _headers: Record<string, string>,
    strategy: WAFBypassStrategy,
  ): WAFProfile {
    return {
      detected: vendor !== 'unknown',
      vendor,
      confidence,
      bypass_strategy: strategy,
      block_response: {
        status_codes: Array.from(new Set(statuses)),
        body_signature: bodies.slice(0, 200),
        header_signature: '',
      },
    };
  }

  private default_unknown_profile(statuses: number[] = [], bodies = ''): WAFProfile {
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
      block_response: {
        status_codes: Array.from(new Set(statuses)),
        body_signature: bodies.slice(0, 200),
        header_signature: '',
      },
    };
  }
}
