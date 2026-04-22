import { WAFEvasionLayer } from '../../apps/agents/shared/waf-evasion-layer';
import type { WAFProfile } from '../../apps/agents/recon-dynamic/waf-detector';

const cf_profile: WAFProfile = {
  detected: true,
  vendor: 'cloudflare',
  confidence: 0.97,
  bypass_strategy: {
    use_chunked_encoding: true,
    http_version: '1.1',
    add_noise_headers: true,
    preferred_encodings: ['url', 'unicode', 'double_url'],
    case_mutation: true,
    comment_injection: true,
    whitespace_variants: true,
    request_delay_ms: 500,
    jitter_ms: 300,
    vendor_specific: ['CF_BYPASS_CHUNKED_BODY'],
  },
  block_response: { status_codes: [403], body_signature: 'Ray ID', header_signature: '' },
};

describe('WAFEvasionLayer', () => {
  it('Cloudflare 프로파일로 SQLi 우회 변형 3개 이상 생성', () => {
    const layer = new WAFEvasionLayer(cf_profile);
    const variants = layer.generate_evasion_variants("' OR 1=1--", 'sqli');
    expect(variants.length).toBeGreaterThanOrEqual(3);
  });

  it('미탐지 WAF는 원본 페이로드 하나만 반환', () => {
    const none_profile: WAFProfile = { ...cf_profile, detected: false, vendor: 'unknown' };
    const layer = new WAFEvasionLayer(none_profile);
    const variants = layer.generate_evasion_variants('<script>alert(1)</script>', 'xss');
    expect(variants).toHaveLength(1);
    expect(variants[0].strategy_used).toEqual('NONE');
  });

  it('XSS 페이로드에 Cloudflare 전각문자 우회 포함', () => {
    const layer = new WAFEvasionLayer(cf_profile);
    const variants = layer.generate_evasion_variants('<script>alert(1)</script>', 'xss');
    const strategies = variants.map((v) => v.strategy_used);
    expect(strategies).toContain('CF_UNICODE_FULLWIDTH');
  });
});
