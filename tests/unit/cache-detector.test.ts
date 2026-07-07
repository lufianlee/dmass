import {
  is_cacheable,
  build_wcd_paths,
  wcd_verdict,
  detect_nextjs,
  nextjs_cache_verdict,
  header_poisoning_verdict,
} from '../../apps/agents/vuln-cache/cache-detector';
import type { HttpResponse } from '../../apps/agents/shared/types/common';

function resp(partial: Partial<HttpResponse>): HttpResponse {
  return { status: 200, headers: {}, body: '', timing_ms: 10, ...partial };
}

describe('cache-detector: is_cacheable', () => {
  it('CDN HIT 상태는 캐시됨으로 판정(강한 증거)', () => {
    expect(is_cacheable({ 'cf-cache-status': 'HIT' }).vulnerable).toBe(true);
    expect(is_cacheable({ 'x-cache': 'Hit from cloudfront' }).vulnerable).toBe(true);
    expect(is_cacheable({ 'x-vercel-cache': 'STALE' }).vulnerable).toBe(true);
  });

  it('Age > 0 은 캐시 서빙으로 판정', () => {
    expect(is_cacheable({ age: '120' }).vulnerable).toBe(true);
    expect(is_cacheable({ age: '0' }).vulnerable).toBe(false);
  });

  it('no-store/private는 캐시 불가로 판정 (HIT 없을 때)', () => {
    expect(is_cacheable({ 'cache-control': 'no-store' }).vulnerable).toBe(false);
    expect(is_cacheable({ 'cache-control': 'private, max-age=600' }).vulnerable).toBe(false);
  });

  it('public 또는 양수 max-age는 캐시 가능', () => {
    expect(is_cacheable({ 'cache-control': 'public, max-age=3600' }).vulnerable).toBe(true);
    expect(is_cacheable({ 'cache-control': 's-maxage=60' }).vulnerable).toBe(true);
  });

  it('max-age=0 은 캐시 불가', () => {
    expect(is_cacheable({ 'cache-control': 'max-age=0' }).vulnerable).toBe(false);
  });

  it('캐시 신호 없는 헤더는 불가', () => {
    expect(is_cacheable({}).vulnerable).toBe(false);
  });
});

describe('cache-detector: build_wcd_paths', () => {
  it('경로 뒤 static 확장자/구분자 변형을 생성한다', () => {
    const paths = build_wcd_paths('/account/profile');
    expect(paths).toContain('/account/profile/nonexistent.css');
    expect(paths).toContain('/account/profile;.css');
    expect(paths.some((p) => p.includes('%00'))).toBe(true);
    expect(paths.some((p) => p.includes('%3b'))).toBe(true);
  });

  it('빈 경로/루트도 안전하게 처리한다 (경계값)', () => {
    expect(build_wcd_paths('').length).toBeGreaterThan(0);
    expect(build_wcd_paths('/').length).toBeGreaterThan(0);
  });
});

describe('cache-detector: wcd_verdict', () => {
  const marker = 'user@victim.com';

  it('static URL이 동적 marker를 반환하고 캐시되면 취약', () => {
    const v = wcd_verdict(
      resp({ status: 200, headers: { 'cache-control': 'public, max-age=300' }, body: `hi ${marker}` }),
      marker,
    );
    expect(v.vulnerable).toBe(true);
    expect(v.confidence).toBeGreaterThan(0.6);
  });

  it('동적 콘텐츠 반환하나 캐시 안 되면 비취약', () => {
    const v = wcd_verdict(resp({ status: 200, headers: { 'cache-control': 'no-store' }, body: `hi ${marker}` }), marker);
    expect(v.vulnerable).toBe(false);
  });

  it('static URL이 동적 콘텐츠를 반환하지 않으면 비취약', () => {
    const v = wcd_verdict(resp({ status: 200, headers: { 'cache-control': 'public' }, body: 'generic css' }), marker);
    expect(v.vulnerable).toBe(false);
  });

  it('200이 아니면 비취약 (경계값)', () => {
    const v = wcd_verdict(resp({ status: 404, body: marker, headers: { 'cache-control': 'public' } }), marker);
    expect(v.vulnerable).toBe(false);
  });
});

describe('cache-detector: Next.js', () => {
  it('detect_nextjs는 헤더/본문 시그널을 인식', () => {
    expect(detect_nextjs(resp({ headers: { 'x-powered-by': 'Next.js' } }))).toBe(true);
    expect(detect_nextjs(resp({ headers: { 'x-nextjs-cache': 'HIT' } }))).toBe(true);
    expect(detect_nextjs(resp({ body: '<script id="__NEXT_DATA__">' }))).toBe(true);
    expect(detect_nextjs(resp({ headers: { 'x-powered-by': 'Express' } }))).toBe(false);
  });

  it('캐시 가능한 204는 CVE-2025-49826 취약으로 판정', () => {
    const v = nextjs_cache_verdict(resp({ status: 204, headers: { 'cache-control': 'public, max-age=31536000' } }), true);
    expect(v.vulnerable).toBe(true);
  });

  it('Next.js가 아니면 판정하지 않음', () => {
    expect(nextjs_cache_verdict(resp({ status: 204, headers: { 'cache-control': 'public' } }), false).vulnerable).toBe(false);
  });

  it('200 정상 응답은 비취약 (경계값)', () => {
    expect(nextjs_cache_verdict(resp({ status: 200, headers: { 'cache-control': 'public' } }), true).vulnerable).toBe(false);
  });
});

describe('cache-detector: header_poisoning_verdict', () => {
  const marker = 'dmass-cache-probe-xyz.example';

  it('주입 헤더가 반영되고(baseline엔 없음) 캐시되면 취약', () => {
    const baseline = resp({ body: 'clean page' });
    const injected = resp({ body: `<link href="//${marker}/x.css">`, headers: { 'cache-control': 'public, max-age=60' } });
    const v = header_poisoning_verdict(baseline, injected, marker);
    expect(v.vulnerable).toBe(true);
  });

  it('baseline에도 marker가 있으면(무관한 반영) 비취약', () => {
    const baseline = resp({ body: marker });
    const injected = resp({ body: marker, headers: { 'cache-control': 'public' } });
    expect(header_poisoning_verdict(baseline, injected, marker).vulnerable).toBe(false);
  });

  it('반영되나 캐시 불가면 비취약', () => {
    const baseline = resp({ body: 'clean' });
    const injected = resp({ body: marker, headers: { 'cache-control': 'no-store' } });
    expect(header_poisoning_verdict(baseline, injected, marker).vulnerable).toBe(false);
  });
});
