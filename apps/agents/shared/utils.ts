/**
 * Async sleep
 */
export function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

/**
 * 랜덤 jitter (0 ~ max_ms)
 */
export function jitter(max_ms: number): number {
  if (max_ms <= 0) return 0;
  return Math.floor(Math.random() * max_ms);
}

/**
 * 평균과 표준편차
 */
export function stats(values: number[]): { avg: number; stddev: number } {
  if (values.length === 0) return { avg: 0, stddev: 0 };
  const avg = values.reduce((s, v) => s + v, 0) / values.length;
  const variance =
    values.reduce((s, v) => s + (v - avg) ** 2, 0) / values.length;
  return { avg, stddev: Math.sqrt(variance) };
}

/**
 * URL을 정규화해 /users/123 → /users/:id 형태로 변환
 */
export function normalize_url_path(url: string): string {
  try {
    const parsed = new URL(url);
    const path = parsed.pathname
      .replace(/\/\d+(?=\/|$)/g, '/:id')
      .replace(/\/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/gi, '/:uuid');
    return `${parsed.origin}${path}`;
  } catch {
    return url;
  }
}

/**
 * 환경변수 치환: "${VAR_NAME}" → process.env.VAR_NAME
 */
export function expand_env(value: string | undefined): string | undefined {
  if (!value) return value;
  return value.replace(/\$\{([A-Z_][A-Z0-9_]*)\}/g, (_match, name: string) => {
    const resolved = process.env[name];
    if (resolved === undefined) {
      throw new Error(`환경변수 ${name} 가 설정되지 않았습니다`);
    }
    return resolved;
  });
}

/**
 * 객체의 문자열 값을 재귀적으로 환경변수 치환
 */
export function expand_env_deep<T>(obj: T): T {
  if (typeof obj === 'string') {
    return expand_env(obj) as unknown as T;
  }
  if (Array.isArray(obj)) {
    return obj.map((item) => expand_env_deep(item)) as unknown as T;
  }
  if (obj && typeof obj === 'object') {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(obj)) {
      out[k] = expand_env_deep(v);
    }
    return out as unknown as T;
  }
  return obj;
}

/**
 * Buffer 또는 문자열을 안전하게 문자열로 변환 (로그용)
 */
export function safe_stringify(value: unknown, max_len = 2000): string {
  try {
    if (typeof value === 'string') return value.slice(0, max_len);
    if (Buffer.isBuffer(value)) return value.toString('utf-8').slice(0, max_len);
    return JSON.stringify(value).slice(0, max_len);
  } catch {
    return '[unserializable]';
  }
}

/**
 * 현재 ISO 타임스탬프
 */
export function now_iso(): string {
  return new Date().toISOString();
}
