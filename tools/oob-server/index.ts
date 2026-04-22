import { InteractionStore } from './interaction-store';
import { TokenGenerator } from './token-generator';
import { DNSListener } from './dns-listener';
import { HTTPListener } from './http-listener';
import { create_logger } from '../../apps/agents/shared/logger';
import type { OOBServerConfig, OOBToken, OOBCallback } from './types';

const logger = create_logger('oob-server');

export { OOBToken, OOBCallback };

export class OOBServer {
  private store: InteractionStore;
  private token_gen: TokenGenerator;
  private dns: DNSListener;
  private http: HTTPListener;
  private started = false;

  constructor(public readonly config: OOBServerConfig) {
    this.store = new InteractionStore();
    this.token_gen = new TokenGenerator(config);
    this.dns = new DNSListener(config, this.store);
    this.http = new HTTPListener(config, this.store);
  }

  async start(): Promise<void> {
    if (this.started) return;

    // DNS는 권한 문제로 실패해도 HTTP만이라도 살리기
    const results = await Promise.allSettled([this.dns.start(), this.http.start()]);

    const errors: string[] = [];
    results.forEach((r, i) => {
      if (r.status === 'rejected') {
        const name = i === 0 ? 'DNS' : 'HTTP';
        const msg = r.reason instanceof Error ? r.reason.message : String(r.reason);
        errors.push(`${name}: ${msg}`);
        logger.warn({ message: `${name} 리스너 시작 실패`, error: msg });
      }
    });

    if (errors.length === 2) {
      throw new Error(`OOB 서버 시작 실패: ${errors.join(' / ')}`);
    }

    this.started = true;
    logger.info({
      message: 'OOB 서버 시작 완료',
      domain: this.config.domain,
      dns_port: this.config.dns_port,
      http_port: this.config.http_port,
      errors: errors.length ? errors : undefined,
    });
  }

  async stop(): Promise<void> {
    if (!this.started) return;
    await Promise.allSettled([this.dns.stop(), this.http.stop()]);
    this.started = false;
    logger.info({ message: 'OOB 서버 중단' });
  }

  issue_token(): OOBToken {
    const token = this.token_gen.issue();
    this.store.register_token(token);
    return token;
  }

  async wait_for_callback(
    token: string,
    timeout_ms: number,
  ): Promise<OOBCallback | null> {
    return this.store.wait_for_callback(token, timeout_ms);
  }

  get_callbacks(token: string): OOBCallback[] {
    return this.store.get_callbacks(token);
  }

  has_callback(token: string): boolean {
    return this.store.has_callback(token);
  }

  static from_env(): OOBServer {
    return new OOBServer({
      domain: process.env.OOB_DOMAIN ?? 'oob.dmass.local',
      dns_port: parseInt(process.env.OOB_DNS_PORT ?? '53', 10),
      http_port: parseInt(process.env.OOB_HTTP_PORT ?? '8080', 10),
      bind_address: process.env.OOB_BIND ?? '0.0.0.0',
    });
  }
}

// 모듈을 직접 실행 시 standalone 서버로 구동
if (require.main === module) {
  const server = OOBServer.from_env();
  server
    .start()
    .then(() => {
      // 샘플 토큰 하나 발급 (동작 확인용)
      const t = server.issue_token();
      // eslint-disable-next-line no-console
      console.log('Sample token:', t);
    })
    .catch((err) => {
      // eslint-disable-next-line no-console
      console.error('OOB 서버 시작 실패:', err);
      process.exit(1);
    });

  process.on('SIGINT', async () => {
    await server.stop();
    process.exit(0);
  });
}
