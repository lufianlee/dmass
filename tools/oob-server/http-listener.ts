import http, { type IncomingMessage, type ServerResponse } from 'http';
import type { InteractionStore } from './interaction-store';
import type { OOBServerConfig } from './types';
import { create_logger } from '../../apps/agents/shared/logger';
import { now_iso } from '../../apps/agents/shared/utils';

const logger = create_logger('oob-http');

/**
 * OOB HTTP 리스너.
 * 모든 경로/메소드를 받아 InteractionStore에 기록하고 200 OK 반환.
 */
export class HTTPListener {
  private server: http.Server | null = null;

  constructor(
    private config: OOBServerConfig,
    private store: InteractionStore,
  ) {}

  start(): Promise<void> {
    return new Promise((resolve, reject) => {
      try {
        this.server = http.createServer((req, res) => {
          this.handle_request(req, res).catch((err) => {
            logger.warn({
              message: 'HTTP 요청 처리 실패',
              error: err instanceof Error ? err.message : String(err),
            });
            try {
              res.statusCode = 500;
              res.end();
            } catch {
              // ignore
            }
          });
        });

        this.server.on('error', (err) => {
          logger.error({ message: 'HTTP 서버 에러', error: err.message });
          reject(err);
        });

        this.server.listen(this.config.http_port, this.config.bind_address, () => {
          const addr = this.server?.address();
          logger.info({
            message: 'HTTP 리스너 시작',
            address: addr && typeof addr === 'object' ? `${addr.address}:${addr.port}` : String(addr),
          });
          resolve();
        });
      } catch (err) {
        reject(err instanceof Error ? err : new Error(String(err)));
      }
    });
  }

  async stop(): Promise<void> {
    return new Promise((resolve) => {
      if (!this.server) return resolve();
      this.server.close(() => {
        this.server = null;
        resolve();
      });
    });
  }

  private async handle_request(
    req: IncomingMessage,
    res: ServerResponse,
  ): Promise<void> {
    const url = req.url ?? '/';
    const host = (req.headers.host ?? '').split(':')[0];

    // 1) Host 기반 토큰 시도 (DNS처럼 서브도메인에 토큰 삽입)
    let token = this.store.extract_token(host, this.config.domain);
    // 2) Path 기반 토큰 시도: /{token}
    if (!token) {
      token = this.store.extract_token(url, this.config.domain);
    }

    const source_ip = (req.socket.remoteAddress ?? '').replace(/^::ffff:/, '');

    // 본문 읽기
    const body = await this.read_body(req);

    if (token) {
      this.store.record({
        token,
        protocol: 'http',
        source_ip,
        timestamp: now_iso(),
        http_method: req.method,
        http_path: url,
        http_headers: this.normalize_headers(req.headers),
        http_body: body,
      });
      logger.info({
        message: 'HTTP 콜백 수신',
        token,
        method: req.method,
        path: url,
        from: source_ip,
      });
    } else {
      logger.debug({
        message: '알 수 없는 HTTP 요청',
        host,
        path: url,
        from: source_ip,
      });
    }

    res.statusCode = 200;
    res.setHeader('Content-Type', 'text/plain');
    res.end('ok');
  }

  private read_body(req: IncomingMessage): Promise<string> {
    return new Promise((resolve) => {
      const chunks: Buffer[] = [];
      let total = 0;
      const MAX_BODY = 64 * 1024;

      req.on('data', (chunk: Buffer) => {
        total += chunk.length;
        if (total > MAX_BODY) {
          req.destroy();
          resolve(Buffer.concat(chunks).toString('utf-8').slice(0, MAX_BODY));
          return;
        }
        chunks.push(chunk);
      });
      req.on('end', () => {
        resolve(Buffer.concat(chunks).toString('utf-8'));
      });
      req.on('error', () => {
        resolve('');
      });
    });
  }

  private normalize_headers(headers: NodeJS.Dict<string | string[]>): Record<string, string> {
    const out: Record<string, string> = {};
    for (const [k, v] of Object.entries(headers)) {
      if (v === undefined) continue;
      out[k.toLowerCase()] = Array.isArray(v) ? v.join(', ') : v;
    }
    return out;
  }
}
