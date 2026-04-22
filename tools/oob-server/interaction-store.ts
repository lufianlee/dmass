import { EventEmitter } from 'events';
import type { OOBCallback, OOBToken } from './types';

/**
 * 수신된 콜백을 토큰별로 저장하고, wait_for_callback 을 이벤트 기반으로 지원.
 */
export class InteractionStore extends EventEmitter {
  private callbacks: Map<string, OOBCallback[]> = new Map();
  private tokens: Map<string, OOBToken> = new Map();
  private readonly MAX_CALLBACKS_PER_TOKEN = 100;
  private readonly TOKEN_TTL_MS = 60 * 60 * 1000; // 1시간

  register_token(token: OOBToken): void {
    this.tokens.set(token.token, token);
    this.callbacks.set(token.token, []);

    // TTL 경과 후 자동 정리
    setTimeout(() => {
      this.tokens.delete(token.token);
      this.callbacks.delete(token.token);
    }, this.TOKEN_TTL_MS).unref();
  }

  /**
   * 도메인에서 토큰 추출: "abc123.oob.dmass.local" → "abc123"
   */
  extract_token(host_or_path: string, base_domain: string): string | null {
    // DNS 쿼리: {token}.{base_domain}
    if (host_or_path.endsWith(`.${base_domain}`)) {
      return host_or_path.substring(0, host_or_path.length - base_domain.length - 1);
    }
    // 정확히 base_domain일 수 있음 (토큰 없음)
    if (host_or_path === base_domain) return null;

    // HTTP path: /{token}
    if (host_or_path.startsWith('/')) {
      const segment = host_or_path.slice(1).split('/')[0].split('?')[0];
      if (segment && this.tokens.has(segment)) return segment;
    }

    return null;
  }

  record(callback: OOBCallback): void {
    const list = this.callbacks.get(callback.token);
    if (!list) return; // 등록되지 않은 토큰은 무시

    if (list.length >= this.MAX_CALLBACKS_PER_TOKEN) {
      list.shift();
    }
    list.push(callback);

    // 토큰 기반 이벤트 발행
    this.emit(`callback:${callback.token}`, callback);
    this.emit('callback', callback);
  }

  get_callbacks(token: string): OOBCallback[] {
    return [...(this.callbacks.get(token) ?? [])];
  }

  has_callback(token: string): boolean {
    const list = this.callbacks.get(token);
    return !!list && list.length > 0;
  }

  /**
   * 특정 토큰에 콜백이 도착할 때까지 대기 (최대 timeout_ms).
   */
  async wait_for_callback(
    token: string,
    timeout_ms: number,
  ): Promise<OOBCallback | null> {
    // 이미 있으면 즉시 반환
    const existing = this.callbacks.get(token);
    if (existing && existing.length > 0) {
      return existing[0];
    }

    return new Promise<OOBCallback | null>((resolve) => {
      const event_name = `callback:${token}`;
      const handler = (cb: OOBCallback) => {
        clearTimeout(timer);
        this.off(event_name, handler);
        resolve(cb);
      };
      const timer = setTimeout(() => {
        this.off(event_name, handler);
        resolve(null);
      }, timeout_ms);
      timer.unref();
      this.on(event_name, handler);
    });
  }

  list_tokens(): OOBToken[] {
    return Array.from(this.tokens.values());
  }
}
