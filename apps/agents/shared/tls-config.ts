import fs from 'fs';
import https from 'https';
import { create_logger } from './logger';

const logger = create_logger('tls-config');

/**
 * 전역 TLS 설정.
 *
 * 보안 스캐너인 DMASS는 기본적으로 엄격한 TLS 검증을 수행한다. 그러나 회사
 * 네트워크의 SSL 인터셉션 프록시(MITM proxy) 뒤에서 실행될 때 Node.js가
 * `NODE_EXTRA_CA_CERTS`를 로드해도 AWS SDK v3의 HTTP/2 핸들러나 일부 내장
 * fetch 구현이 이 CA를 제대로 인식하지 못해 `unable to get local issuer
 * certificate` 에러가 발생할 수 있다.
 *
 * 이 모듈은 두 가지 opt-in 우회 메커니즘을 제공한다:
 *
 *   1) DMASS_TLS_CA_BUNDLE=<path>     — 추가 CA 번들을 명시적으로 주입 (권장)
 *   2) DMASS_TLS_INSECURE=true        — TLS 검증 완전 비활성화 (최후의 수단)
 *
 * opt-in 방식이며 기본값은 엄격한 검증이다. insecure 모드가 켜지면 stderr와
 * logger로 명시적 경고를 반복 출력한다.
 */
export interface TlsSettings {
  insecure: boolean;
  ca_bundle_path: string | null;
  ca_bundle_pem: string | null;
}

let cached_settings: TlsSettings | null = null;

export function get_tls_settings(): TlsSettings {
  if (cached_settings) return cached_settings;

  const insecure =
    process.env.DMASS_TLS_INSECURE === 'true' ||
    process.env.DMASS_TLS_INSECURE === '1';

  const ca_bundle_path =
    process.env.DMASS_TLS_CA_BUNDLE ??
    process.env.AWS_CA_BUNDLE ??
    process.env.NODE_EXTRA_CA_CERTS ??
    null;

  let ca_bundle_pem: string | null = null;
  if (ca_bundle_path) {
    try {
      ca_bundle_pem = fs.readFileSync(ca_bundle_path, 'utf-8');
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      logger.warn({
        message: 'CA bundle 파일 로드 실패 (무시)',
        path: ca_bundle_path,
        error: msg,
      });
      ca_bundle_pem = null;
    }
  }

  cached_settings = { insecure, ca_bundle_path, ca_bundle_pem };
  return cached_settings;
}

/**
 * 경고 배너를 stdout/stderr와 로거로 동시에 출력. 프로세스당 1회만.
 */
let warning_emitted = false;
export function emit_tls_insecure_warning_once(): void {
  if (warning_emitted) return;
  warning_emitted = true;
  const banner = [
    '',
    '╔════════════════════════════════════════════════════════════════╗',
    '║  ⚠  DMASS TLS INSECURE MODE                                    ║',
    '║  DMASS_TLS_INSECURE=true 활성화 — 모든 HTTPS 연결의             ║',
    '║  인증서 검증이 비활성화되었습니다.                               ║',
    '║  프로덕션 환경 또는 신뢰할 수 없는 네트워크에서 절대 사용 금지.  ║',
    '╚════════════════════════════════════════════════════════════════╝',
    '',
  ].join('\n');
  // eslint-disable-next-line no-console
  console.warn(banner);
  logger.warn({ message: 'TLS 검증 비활성화됨 (DMASS_TLS_INSECURE=true)' });
}

/**
 * Node https.Agent 생성. insecure가 true면 rejectUnauthorized=false,
 * 아니면 CA bundle(있을 경우)을 주입한 엄격 검증 agent.
 * AWS SDK v3 NodeHttpHandler, Anthropic SDK, OpenAI SDK의 httpAgent 옵션에 주입된다.
 */
export function create_https_agent(opts?: {
  keep_alive?: boolean;
  timeout_ms?: number;
}): https.Agent {
  const tls = get_tls_settings();
  if (tls.insecure) emit_tls_insecure_warning_once();

  const agent_opts: https.AgentOptions = {
    keepAlive: opts?.keep_alive ?? true,
    timeout: opts?.timeout_ms,
  };
  if (tls.insecure) {
    agent_opts.rejectUnauthorized = false;
  } else if (tls.ca_bundle_pem) {
    agent_opts.ca = tls.ca_bundle_pem;
  }
  return new https.Agent(agent_opts);
}

/**
 * axios용 httpsAgent 속성을 포함한 config fragment 반환.
 * create_http_client 등에서 ...spread로 병합해 사용.
 */
export function axios_tls_config(): { httpsAgent?: https.Agent } {
  const tls = get_tls_settings();
  if (!tls.insecure && !tls.ca_bundle_pem) return {};
  return { httpsAgent: create_https_agent() };
}
