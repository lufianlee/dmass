import dgram from 'dgram';
import type { InteractionStore } from './interaction-store';
import type { OOBServerConfig } from './types';
import { create_logger } from '../../apps/agents/shared/logger';
import { now_iso } from '../../apps/agents/shared/utils';

const logger = create_logger('oob-dns');

/**
 * DNS UDP 리스너.
 * RFC 1035 호환 최소 구현 — 쿼리에서 QNAME만 추출해 InteractionStore에 기록하고
 * A 레코드로 127.0.0.1 응답 (blind 콜백 탐지에는 응답 내용 무관).
 */
export class DNSListener {
  private server: dgram.Socket | null = null;

  constructor(
    private config: OOBServerConfig,
    private store: InteractionStore,
  ) {}

  start(): Promise<void> {
    return new Promise((resolve, reject) => {
      try {
        this.server = dgram.createSocket('udp4');

        this.server.on('error', (err) => {
          logger.error({ message: 'DNS 서버 에러', error: err.message });
          reject(err);
        });

        this.server.on('message', (msg, rinfo) => {
          this.handle_query(msg, rinfo).catch((err) => {
            logger.warn({
              message: 'DNS 쿼리 처리 실패',
              error: err instanceof Error ? err.message : String(err),
            });
          });
        });

        this.server.on('listening', () => {
          const addr = this.server?.address();
          logger.info({
            message: 'DNS 리스너 시작',
            address: addr && typeof addr === 'object' ? `${addr.address}:${addr.port}` : String(addr),
          });
          resolve();
        });

        this.server.bind(this.config.dns_port, this.config.bind_address);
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

  private async handle_query(msg: Buffer, rinfo: dgram.RemoteInfo): Promise<void> {
    const parsed = this.parse_query(msg);
    if (!parsed) return;

    const { qname, transaction_id } = parsed;

    // 토큰 추출 시도
    const token = this.store.extract_token(qname, this.config.domain);
    if (token) {
      this.store.record({
        token,
        protocol: 'dns',
        source_ip: rinfo.address,
        timestamp: now_iso(),
        dns_query: qname,
      });
      logger.info({ message: 'DNS 콜백 수신', token, qname, from: rinfo.address });
    }

    // A 레코드 응답: 127.0.0.1
    if (this.server) {
      const response = this.build_a_response(transaction_id, msg, '127.0.0.1');
      this.server.send(response, rinfo.port, rinfo.address);
    }
  }

  /**
   * DNS 쿼리 파싱 (QNAME + Transaction ID만 추출).
   */
  private parse_query(
    msg: Buffer,
  ): { qname: string; transaction_id: Buffer } | null {
    if (msg.length < 12) return null;

    try {
      const transaction_id = msg.subarray(0, 2);

      // Header(12) 뒤부터 QNAME
      let offset = 12;
      const labels: string[] = [];

      while (offset < msg.length) {
        const len = msg[offset];
        if (len === 0) {
          offset++;
          break;
        }
        if ((len & 0xc0) !== 0) {
          // 포인터 압축 (단순 구현에서는 미지원)
          return null;
        }
        offset++;
        if (offset + len > msg.length) return null;
        labels.push(msg.subarray(offset, offset + len).toString('ascii'));
        offset += len;
      }

      return {
        qname: labels.join('.').toLowerCase(),
        transaction_id,
      };
    } catch {
      return null;
    }
  }

  /**
   * DNS A 레코드 응답 빌드.
   */
  private build_a_response(
    transaction_id: Buffer,
    original_query: Buffer,
    ip: string,
  ): Buffer {
    // Header: transaction_id + flags(8180 standard response) + QDCOUNT=1 + ANCOUNT=1 + NSCOUNT=0 + ARCOUNT=0
    const header = Buffer.alloc(12);
    transaction_id.copy(header, 0);
    header.writeUInt16BE(0x8180, 2); // flags: response, RA
    header.writeUInt16BE(1, 4); // QDCOUNT
    header.writeUInt16BE(1, 6); // ANCOUNT
    header.writeUInt16BE(0, 8); // NSCOUNT
    header.writeUInt16BE(0, 10); // ARCOUNT

    // 원본 쿼리의 question 섹션을 그대로 재사용
    let question_end = 12;
    while (question_end < original_query.length) {
      const len = original_query[question_end];
      if (len === 0) {
        question_end += 1 + 4; // null byte + QTYPE(2) + QCLASS(2)
        break;
      }
      question_end += 1 + len;
    }
    if (question_end > original_query.length) question_end = original_query.length;
    const question = original_query.subarray(12, question_end);

    // Answer: pointer(0xc00c) + TYPE(A=1) + CLASS(IN=1) + TTL(60) + RDLENGTH(4) + RDATA(IPv4)
    const answer = Buffer.alloc(16);
    answer.writeUInt16BE(0xc00c, 0); // name pointer to question
    answer.writeUInt16BE(1, 2); // TYPE A
    answer.writeUInt16BE(1, 4); // CLASS IN
    answer.writeUInt32BE(60, 6); // TTL 60s
    answer.writeUInt16BE(4, 10); // RDLENGTH
    const octets = ip.split('.').map((o) => parseInt(o, 10));
    for (let i = 0; i < 4; i++) {
      answer.writeUInt8(octets[i] ?? 0, 12 + i);
    }

    return Buffer.concat([header, question, answer]);
  }
}
