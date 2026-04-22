import { create_http_client } from '../shared/http-client';
import { create_logger } from '../shared/logger';
import type { TechStack } from './tech-fingerprinter';

const logger = create_logger('endpoint-discoverer');

export interface DiscoveredEndpoint {
  url: string;
  method: string;
  status?: number;
  source: 'robots' | 'sitemap' | 'wellknown' | 'js_analysis' | 'wordlist' | 'openapi';
  content_type?: string;
}

// 기술스택별 wordlist 힌트
const STACK_WORDLIST_HINTS: Partial<Record<TechStack, string[]>> = {
  spring: [
    '/actuator', '/actuator/health', '/actuator/env', '/actuator/heapdump',
    '/actuator/httptrace', '/actuator/beans', '/h2-console', '/swagger-ui.html',
    '/v3/api-docs', '/v2/api-docs',
  ],
  wordpress: [
    '/wp-admin/', '/wp-login.php', '/wp-json/wp/v2/users',
    '/wp-json/wp/v2/posts', '/xmlrpc.php', '/wp-config.php.bak',
    '/wp-content/debug.log',
  ],
  rails: [
    '/rails/info/routes', '/rails/info/properties', '/assets/',
    '/cable', '/rails/conductor/',
  ],
  django: [
    '/admin/', '/static/admin/css/base.css', '/api/',
    '/accounts/login/', '/__debug__/',
  ],
  graphql: ['/graphql', '/graphiql', '/playground', '/altair'],
  laravel: [
    '/telescope', '/horizon', '/_ignition/health-check',
    '/storage/logs/laravel.log', '/.env',
  ],
  fastapi: ['/docs', '/redoc', '/openapi.json'],
  nextjs: ['/_next/static/', '/_next/data/', '/api/'],
};

const GENERIC_WORDLIST: string[] = [
  '/admin', '/administrator', '/admin.php', '/admin/login',
  '/api', '/api/v1', '/api/v2', '/api/users', '/api/admin',
  '/.env', '/.env.local', '/.env.production',
  '/config.json', '/config.yaml', '/.git/HEAD', '/.git/config',
  '/Dockerfile', '/docker-compose.yml', '/package.json',
  '/backup', '/backup.zip', '/dump.sql', '/db.sqlite',
  '/login', '/logout', '/register', '/signup',
  '/reset-password', '/forgot-password',
  '/phpinfo.php', '/info.php',
  '/robots.txt', '/sitemap.xml', '/crossdomain.xml',
  '/server-status', '/server-info',
  '/debug', '/console', '/health', '/status', '/metrics',
  '/upload', '/upload.php', '/files',
  '/static', '/public',
];

export class EndpointDiscoverer {
  private client = create_http_client();

  async discover(base_url: string, stacks: Set<TechStack> = new Set()): Promise<DiscoveredEndpoint[]> {
    const found: DiscoveredEndpoint[] = [];
    const seen = new Set<string>();

    const push = (ep: DiscoveredEndpoint): void => {
      const key = `${ep.method}:${ep.url}`;
      if (!seen.has(key)) {
        seen.add(key);
        found.push(ep);
      }
    };

    try {
      // Stage 1: robots.txt, sitemap.xml, .well-known/*
      for (const ep of await this.stage1_manifests(base_url)) push(ep);

      // Stage 2: JS 파일 분석
      for (const ep of await this.stage2_js_analysis(base_url)) push(ep);

      // Stage 3: 기술스택 기반 wordlist 확인
      for (const ep of await this.stage3_wordlist(base_url, stacks)) push(ep);
    } catch (err) {
      logger.warn({
        message: '엔드포인트 발견 실패',
        error: err instanceof Error ? err.message : String(err),
      });
    }

    logger.info({ message: '엔드포인트 발견 완료', count: found.length });
    return found;
  }

  private async stage1_manifests(base_url: string): Promise<DiscoveredEndpoint[]> {
    const found: DiscoveredEndpoint[] = [];

    // robots.txt
    try {
      const resp = await this.client.get(`${base_url}/robots.txt`, { validateStatus: () => true });
      if (resp.status === 200 && typeof resp.data === 'string') {
        const re = /(?:Disallow|Allow):\s*(\S+)/gi;
        let m: RegExpExecArray | null;
        while ((m = re.exec(resp.data)) !== null) {
          const rel = m[1];
          if (rel && rel !== '/' && !rel.startsWith('*')) {
            found.push({
              url: this.join(base_url, rel),
              method: 'GET',
              source: 'robots',
            });
          }
        }
      }
    } catch {
      // ignore
    }

    // sitemap.xml
    try {
      const resp = await this.client.get(`${base_url}/sitemap.xml`, { validateStatus: () => true });
      if (resp.status === 200 && typeof resp.data === 'string') {
        const re = /<loc>([^<]+)<\/loc>/gi;
        let m: RegExpExecArray | null;
        while ((m = re.exec(resp.data)) !== null) {
          found.push({ url: m[1], method: 'GET', source: 'sitemap' });
        }
      }
    } catch {
      // ignore
    }

    // .well-known paths
    const wellknown = [
      '/.well-known/security.txt',
      '/.well-known/openid-configuration',
      '/.well-known/change-password',
    ];
    for (const rel of wellknown) {
      try {
        const resp = await this.client.get(this.join(base_url, rel), { validateStatus: () => true });
        if (resp.status < 400) {
          found.push({
            url: this.join(base_url, rel),
            method: 'GET',
            source: 'wellknown',
            status: resp.status,
          });
        }
      } catch {
        // ignore
      }
    }

    return found;
  }

  private async stage2_js_analysis(base_url: string): Promise<DiscoveredEndpoint[]> {
    const found: DiscoveredEndpoint[] = [];

    try {
      const resp = await this.client.get(base_url, { validateStatus: () => true });
      if (resp.status !== 200) return found;
      const html = typeof resp.data === 'string' ? resp.data : '';

      // script src 추출
      const js_urls: string[] = [];
      const re = /<script[^>]+src=["']([^"']+\.js(?:\?[^"']*)?)["']/gi;
      let m: RegExpExecArray | null;
      while ((m = re.exec(html)) !== null) {
        js_urls.push(this.join(base_url, m[1]));
      }

      // 인라인 스크립트에서 API 패턴 추출
      this.extract_api_paths(html, base_url, found);

      // 외부 JS 파일 추출 (최대 5개, 각 150KB 상한)
      const limited = js_urls.slice(0, 5);
      for (const js_url of limited) {
        try {
          const js_resp = await this.client.get(js_url, { validateStatus: () => true });
          if (js_resp.status !== 200 || typeof js_resp.data !== 'string') continue;
          if (js_resp.data.length > 150_000) continue;
          this.extract_api_paths(js_resp.data, base_url, found);
        } catch {
          // ignore
        }
      }
    } catch {
      // ignore
    }

    return found;
  }

  private extract_api_paths(text: string, base_url: string, out: DiscoveredEndpoint[]): void {
    // 일반적인 API 경로 패턴
    const patterns = [
      /["'`](\/api\/v?[0-9]*\/[a-zA-Z0-9_\-/{}]+)["'`]/g,
      /["'`](\/graphql)["'`]/g,
      /fetch\s*\(\s*["'`]([^"'`]+)["'`]/g,
      /axios\.(get|post|put|patch|delete)\s*\(\s*["'`]([^"'`]+)["'`]/g,
    ];
    for (const p of patterns) {
      p.lastIndex = 0;
      let m: RegExpExecArray | null;
      while ((m = p.exec(text)) !== null) {
        const rel = m.length === 3 ? m[2] : m[1];
        if (rel && rel.startsWith('/') && rel.length < 200) {
          out.push({
            url: this.join(base_url, rel),
            method: 'GET',
            source: 'js_analysis',
          });
        }
      }
    }
  }

  private async stage3_wordlist(
    base_url: string,
    stacks: Set<TechStack>,
  ): Promise<DiscoveredEndpoint[]> {
    const wordlist = new Set<string>(GENERIC_WORDLIST);
    for (const stack of stacks) {
      const hints = STACK_WORDLIST_HINTS[stack];
      if (hints) hints.forEach((w) => wordlist.add(w));
    }

    // SPA 캐치올 baseline 측정 (false positive 방지)
    const baseline = await this.measure_spa_baseline(base_url);

    const found: DiscoveredEndpoint[] = [];
    const entries = Array.from(wordlist);

    const concurrency = 10;
    for (let i = 0; i < entries.length; i += concurrency) {
      const batch = entries.slice(i, i + concurrency);
      // GET 요청으로 body 내용도 비교 (SPA 캐치올 감지용)
      const results = await Promise.allSettled(
        batch.map((rel) =>
          this.client.get(this.join(base_url, rel), {
            validateStatus: () => true,
            maxRedirects: 0,
          }),
        ),
      );
      results.forEach((r, j) => {
        const rel = batch[j];
        if (r.status !== 'fulfilled') return;
        const status = r.value.status;
        if (!status || status === 404 || status === 0) return;

        const body = typeof r.value.data === 'string' ? r.value.data : JSON.stringify(r.value.data);
        const body_len = body.length;
        const content_type =
          typeof r.value.headers['content-type'] === 'string'
            ? r.value.headers['content-type']
            : undefined;

        // SPA 캐치올 응답과 동일하면 filter out
        if (baseline && this.looks_like_spa_catchall(status, content_type, body_len, baseline)) {
          return;
        }

        found.push({
          url: this.join(base_url, rel),
          method: 'GET',
          source: 'wordlist',
          status,
          content_type,
        });
      });
    }

    return found;
  }

  private async measure_spa_baseline(
    base_url: string,
  ): Promise<{ status: number; content_type: string | undefined; size: number } | null> {
    try {
      const rand_paths = [
        `/dmass-probe-${Math.random().toString(36).slice(2, 10)}`,
        `/dmass-probe-${Math.random().toString(36).slice(2, 10)}`,
      ];
      const resps = await Promise.all(
        rand_paths.map((p) =>
          this.client.get(this.join(base_url, p), {
            validateStatus: () => true,
            maxRedirects: 0,
          }),
        ),
      );
      const statuses = resps.map((r) => r.status);
      const ct =
        typeof resps[0].headers['content-type'] === 'string'
          ? resps[0].headers['content-type']
          : undefined;
      const sizes = resps.map((r) =>
        typeof r.data === 'string' ? r.data.length : JSON.stringify(r.data).length,
      );

      // 두 랜덤 경로가 동일 status + 유사 size → SPA catch-all
      if (statuses[0] === statuses[1] && Math.abs(sizes[0] - sizes[1]) < 200) {
        logger.debug({
          message: 'SPA 캐치올 baseline 감지',
          status: statuses[0],
          size: sizes[0],
        });
        return { status: statuses[0], content_type: ct, size: sizes[0] };
      }
      return null;
    } catch {
      return null;
    }
  }

  private looks_like_spa_catchall(
    status: number,
    content_type: string | undefined,
    body_size: number,
    baseline: { status: number; content_type: string | undefined; size: number },
  ): boolean {
    if (status !== baseline.status) return false;
    const ct_a = (content_type ?? '').split(';')[0];
    const ct_b = (baseline.content_type ?? '').split(';')[0];
    if (ct_a !== ct_b) return false;
    const diff = Math.abs(body_size - baseline.size);
    return diff < 200 || diff / Math.max(baseline.size, 1) < 0.05;
  }

  private join(base: string, relative: string): string {
    try {
      return new URL(relative, base).toString();
    } catch {
      return relative;
    }
  }
}
