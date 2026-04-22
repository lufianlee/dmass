import axios, { type AxiosInstance, type AxiosRequestConfig } from 'axios';
import { get_ua_manager } from './ua-manager';
import { axios_tls_config } from './tls-config';

export interface HttpClientOptions extends AxiosRequestConfig {
  /** Burp Suite 프록시 연동 (--burp 플래그) */
  use_burp_proxy?: boolean;
  burp_proxy_url?: string;
}

/**
 * 프로젝트 전체에서 이 함수로 생성된 인스턴스만 사용.
 * 직접 axios.create() 호출 금지.
 */
export function create_http_client(options: HttpClientOptions = {}): AxiosInstance {
  const ua = get_ua_manager();
  const { use_burp_proxy, burp_proxy_url, ...axios_options } = options;

  const tls_config = axios_tls_config();
  const instance = axios.create({
    timeout: 10_000,
    validateStatus: () => true, // 모든 상태 코드 반환 (에러 throw 방지)
    maxRedirects: 5,
    ...tls_config, // DMASS_TLS_INSECURE / DMASS_TLS_CA_BUNDLE 반영
    ...axios_options,
    headers: {
      ...ua.get_headers(),
      ...axios_options.headers,
    },
    ...(use_burp_proxy
      ? {
          proxy: {
            host: '127.0.0.1',
            port: 8080,
            protocol: 'http',
          },
        }
      : {}),
  });

  // 요청 인터셉터: 매 요청마다 UA 보장
  instance.interceptors.request.use((req) => {
    if (req.headers && !req.headers['User-Agent']) {
      req.headers['User-Agent'] = ua.session_user_agent;
    }
    return req;
  });

  return instance;
}
