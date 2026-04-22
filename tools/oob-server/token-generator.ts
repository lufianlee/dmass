import { randomBytes } from 'crypto';
import type { OOBToken, OOBServerConfig } from './types';

/**
 * 충돌 없는 OOB 토큰 발급.
 * 도메인 네임 제약(영숫자 + 최대 63자) 준수.
 */
export class TokenGenerator {
  constructor(private config: OOBServerConfig) {}

  issue(): OOBToken {
    // 8바이트 랜덤 → 16자 hex (영숫자, 도메인 안전)
    const token = randomBytes(8).toString('hex');
    return {
      token,
      dns_domain: `${token}.${this.config.domain}`,
      http_url: `http://${this.config.domain}:${this.config.http_port}/${token}`,
      https_url: `https://${this.config.domain}/${token}`,
      issued_at: new Date().toISOString(),
    };
  }
}
