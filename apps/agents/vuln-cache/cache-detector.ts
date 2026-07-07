import type { RequestCoordinator } from '../shared/request-coordinator';
import type { HttpRequest, HttpResponse } from '../shared/types/common';

/**
 * 웹 캐시 공격 탐지 (2025 트렌드).
 *
 *  - Web Cache Deception (WCD): 동적/인증 페이지를 static 확장자(.css/.js)나 경로 구분자(;)로
 *    위장해 CDN이 민감 응답을 공용 캐시에 저장하도록 유도.
 *  - Web Cache Poisoning: unkeyed 헤더(X-Forwarded-Host 등)가 응답에 반영되고 그 응답이
 *    캐시되면, 다른 사용자에게 오염된 응답이 서빙됨.
 *  - Next.js 캐시 포이즈닝(CVE-2025-49826 계열): ISR/SSR 경로에서 캐시 가능한 204 응답이
 *    저장되어 빈 페이지가 모든 사용자에게 서빙되는 DoS.
 *
 * 순수 판정 함수(is_cacheable/wcd_verdict/…)는 네트워크 없이 테스트한다.
 * CacheDetector 클래스는 coordinator로 GET 프로빙만 수행(비파괴).
 */

export interface CacheVerdict {
  vulnerable: boolean;
  confidence: number;
  reason: string;
}

const HIT_STATUSES = ['hit', 'stale', 'expired', 'revalidated', 'updating'];

/**
 * 응답이 (공유) 캐시에 저장될 수 있는지 판정한다.
 * no-store/private가 명시되면 캐시 불가로 보되, CDN이 이미 HIT을 보고하면
 * 실제 캐시가 일어난 강한 증거로 간주한다.
 */
export function is_cacheable(headers: Record<string, string>): CacheVerdict {
  const h = (name: string): string => (headers[name] ?? '').toLowerCase();
  const cc = h('cache-control');

  // CDN 캐시 상태 헤더 — 실제 캐시 발생의 직접 증거
  const cdn_status = [h('x-cache'), h('cf-cache-status'), h('x-vercel-cache'), h('x-nextjs-cache')];
  const cdn_hit = cdn_status.some((v) => HIT_STATUSES.some((s) => v.includes(s)));
  if (cdn_hit) {
    return { vulnerable: true, confidence: 0.9, reason: `CDN 캐시 상태 HIT/STALE (${cdn_status.filter(Boolean).join(', ')})` };
  }

  // age 헤더가 0보다 크면 캐시에서 서빙됨
  const age = parseInt(h('age'), 10);
  if (!Number.isNaN(age) && age > 0) {
    return { vulnerable: true, confidence: 0.8, reason: `Age: ${age} — 캐시에서 서빙됨` };
  }

  const explicitly_uncacheable = /no-store|private/.test(cc);
  if (explicitly_uncacheable) {
    return { vulnerable: false, confidence: 0, reason: `Cache-Control이 캐시 금지: ${cc}` };
  }

  // public 또는 양수 max-age/s-maxage → 캐시 가능
  const maxage_match = cc.match(/(?:^|[ ,])(?:s-)?maxage=(\d+)/) ?? cc.match(/max-age=(\d+)/);
  const positive_maxage = maxage_match ? Number(maxage_match[1]) > 0 : false;
  if (/public/.test(cc) || positive_maxage) {
    return { vulnerable: true, confidence: 0.6, reason: `캐시 가능한 Cache-Control: ${cc || '(없음)'}` };
  }

  return { vulnerable: false, confidence: 0, reason: `캐시 신호 없음: ${cc || '(헤더 없음)'}` };
}

/** 경로에 붙이는 현대 WCD 변형 목록. */
export function build_wcd_paths(pathname: string): string[] {
  const clean = pathname === '' ? '/' : pathname;
  const base = clean.replace(/\/$/, '');
  const last = base.split('/').filter(Boolean).pop() ?? 'index';
  return [
    `${base}/nonexistent.css`, // 경로 뒤 가짜 static (Path Confusion)
    `${base}/nonexistent.js`,
    `${base};.css`, // 경로 파라미터 구분자
    `${base}%3b.css`, // 인코딩된 세미콜론
    `${base}%2f%2e%2e%2fstyle.css`, // 인코딩 traversal → static
    `${base}%00.css`, // null byte
    `${base}%0a${last}.css`, // 개행 주입
    `${base}%23.css`, // 인코딩 # (fragment 혼동)
  ];
}

/**
 * WCD 판정: static 확장자 URL이 동적/민감 콘텐츠(marker)를 반환하고, 그 응답이
 * 캐시 가능하면 공용 캐시에 민감 정보가 저장될 수 있다.
 */
export function wcd_verdict(
  deception_resp: HttpResponse,
  dynamic_marker: string,
): CacheVerdict {
  if (deception_resp.status !== 200) {
    return { vulnerable: false, confidence: 0, reason: `static URL 상태=${deception_resp.status}` };
  }
  const leaks_dynamic = dynamic_marker.length > 0 && deception_resp.body.includes(dynamic_marker);
  if (!leaks_dynamic) {
    return { vulnerable: false, confidence: 0, reason: 'static URL이 동적 콘텐츠를 반환하지 않음' };
  }
  const cache = is_cacheable(deception_resp.headers);
  if (cache.vulnerable) {
    return {
      vulnerable: true,
      confidence: Math.min(0.95, 0.6 + cache.confidence * 0.35),
      reason: `static 확장자 URL이 동적 콘텐츠를 반환하고 캐시됨 (${cache.reason})`,
    };
  }
  return { vulnerable: false, confidence: 0.2, reason: `동적 콘텐츠 반환하나 캐시 신호 없음 (${cache.reason})` };
}

/** 응답으로부터 Next.js 여부 판별. */
export function detect_nextjs(resp: HttpResponse): boolean {
  const powered = (resp.headers['x-powered-by'] ?? '').toLowerCase();
  return (
    powered.includes('next.js') ||
    'x-nextjs-cache' in resp.headers ||
    resp.body.includes('__NEXT_DATA__') ||
    resp.body.includes('/_next/static')
  );
}

/**
 * Next.js 캐시 포이즈닝(CVE-2025-49826) 판정.
 * ISR/SSR 경로에서 캐시 가능한 204(No Content)가 저장되면 빈 페이지가 서빙되는 DoS.
 */
export function nextjs_cache_verdict(resp: HttpResponse, is_nextjs: boolean): CacheVerdict {
  if (!is_nextjs) {
    return { vulnerable: false, confidence: 0, reason: 'Next.js 아님' };
  }
  const cache = is_cacheable(resp.headers);
  if (resp.status === 204 && cache.vulnerable) {
    return {
      vulnerable: true,
      confidence: 0.75,
      reason: `Next.js 경로가 캐시 가능한 204 응답 반환 — 빈 페이지 캐시 DoS 가능 (${cache.reason})`,
    };
  }
  const nx = (resp.headers['x-nextjs-cache'] ?? '').toLowerCase();
  if (resp.status === 204 && (nx === 'stale' || nx === 'hit')) {
    return { vulnerable: true, confidence: 0.7, reason: `x-nextjs-cache=${nx} 이면서 204 — 캐시된 빈 응답` };
  }
  return { vulnerable: false, confidence: 0, reason: `Next.js 이나 캐시 가능한 204 미관측 (status=${resp.status})` };
}

/**
 * unkeyed 헤더 캐시 포이즈닝 판정.
 * 주입 헤더 marker가 응답에 반영(baseline엔 없음)되고, 그 응답이 캐시 가능하면 포이즈닝 후보.
 */
export function header_poisoning_verdict(
  baseline_resp: HttpResponse,
  injected_resp: HttpResponse,
  marker: string,
): CacheVerdict {
  const reflected_in_injected =
    injected_resp.body.includes(marker) ||
    Object.values(injected_resp.headers).some((v) => v.includes(marker));
  const reflected_in_baseline =
    baseline_resp.body.includes(marker) ||
    Object.values(baseline_resp.headers).some((v) => v.includes(marker));
  if (!reflected_in_injected || reflected_in_baseline) {
    return { vulnerable: false, confidence: 0, reason: '주입 헤더가 응답에 반영되지 않음' };
  }
  const cache = is_cacheable(injected_resp.headers);
  if (cache.vulnerable) {
    return {
      vulnerable: true,
      confidence: Math.min(0.9, 0.55 + cache.confidence * 0.35),
      reason: `unkeyed 헤더가 응답에 반영되고 캐시됨 (${cache.reason})`,
    };
  }
  return { vulnerable: false, confidence: 0.2, reason: `헤더 반영되나 캐시 신호 없음 (${cache.reason})` };
}

// unkeyed 캐시 키에서 자주 제외되는 헤더들
export const UNKEYED_HEADERS = [
  'X-Forwarded-Host',
  'X-Forwarded-Scheme',
  'X-Forwarded-Port',
  'X-Host',
  'X-Original-URL',
  'X-Rewrite-URL',
];

export interface CacheFinding {
  kind: 'WCD' | 'HEADER_POISONING' | 'NEXTJS_CACHE';
  verdict: CacheVerdict;
  payload: string;
  request: HttpRequest;
  response: HttpResponse;
}

export class CacheDetector {
  constructor(
    private coordinator: RequestCoordinator,
    private agent_id: string,
  ) {}

  /** 캐시 공격 3종을 GET 프로빙으로 탐지한다(비파괴). */
  async detect(base: HttpRequest): Promise<CacheFinding[]> {
    const findings: CacheFinding[] = [];
    const get_base: HttpRequest = { method: 'GET', url: base.url, headers: { ...base.headers } };

    let baseline: HttpResponse;
    try {
      baseline = await this.coordinator.execute(this.agent_id, get_base);
    } catch {
      return findings;
    }

    // 동적 콘텐츠 marker: baseline 본문에서 안정적으로 존재할 substring을 하나 고른다.
    const dynamic_marker = this.pick_dynamic_marker(baseline.body);

    // 1) Web Cache Deception
    let pathname = '/';
    try {
      pathname = new URL(base.url).pathname;
    } catch {
      /* keep default */
    }
    for (const wcd_path of build_wcd_paths(pathname)) {
      try {
        const origin = new URL(base.url).origin;
        const req: HttpRequest = { method: 'GET', url: `${origin}${wcd_path}`, headers: { ...base.headers } };
        const resp = await this.coordinator.execute(this.agent_id, req);
        const verdict = wcd_verdict(resp, dynamic_marker);
        if (verdict.vulnerable) {
          findings.push({ kind: 'WCD', verdict, payload: wcd_path, request: req, response: resp });
          break; // 하나 확인되면 충분
        }
      } catch {
        // ignore
      }
    }

    // 2) unkeyed 헤더 캐시 포이즈닝. 캐시버스터로 실제 공용 키 오염을 피한다(책임 있는 프로빙).
    const marker_host = `dmass-cache-probe-${Math.floor(Math.random() * 1e9).toString(36)}.example`;
    for (const header of UNKEYED_HEADERS) {
      try {
        const cb_url = this.with_cache_buster(base.url);
        const req: HttpRequest = {
          method: 'GET',
          url: cb_url,
          headers: { ...base.headers, [header]: marker_host },
        };
        const resp = await this.coordinator.execute(this.agent_id, req);
        const verdict = header_poisoning_verdict(baseline, resp, marker_host);
        if (verdict.vulnerable) {
          findings.push({ kind: 'HEADER_POISONING', verdict, payload: `${header}: ${marker_host}`, request: req, response: resp });
          break;
        }
      } catch {
        // ignore
      }
    }

    // 3) Next.js 캐시 포이즈닝 (CVE-2025-49826 계열)
    if (detect_nextjs(baseline)) {
      try {
        const cb_url = this.with_cache_buster(base.url);
        const req: HttpRequest = {
          method: 'GET',
          url: cb_url,
          headers: { ...base.headers, RSC: '1', 'Next-Router-Prefetch': '1' },
        };
        const resp = await this.coordinator.execute(this.agent_id, req);
        const verdict = nextjs_cache_verdict(resp, true);
        if (verdict.vulnerable) {
          findings.push({ kind: 'NEXTJS_CACHE', verdict, payload: 'RSC:1 + Next-Router-Prefetch:1', request: req, response: resp });
        }
      } catch {
        // ignore
      }
    }

    return findings;
  }

  private with_cache_buster(url: string): string {
    try {
      const u = new URL(url);
      u.searchParams.set('dmass_cb', Math.floor(Math.random() * 1e9).toString(36));
      return u.toString();
    } catch {
      return url;
    }
  }

  private pick_dynamic_marker(body: string): string {
    // CSRF 토큰/사용자명 같은 동적 substring을 대신해, 본문에서 충분히 긴 안정 토큰을 사용.
    const csrf = body.match(/name=["']?_?csrf[^>]*value=["']([^"']{8,})["']/i);
    if (csrf) return csrf[1];
    const title = body.match(/<title>([^<]{4,60})<\/title>/i);
    if (title) return title[1].trim();
    return '';
  }
}
