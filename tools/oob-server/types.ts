export interface OOBToken {
  token: string;
  dns_domain: string;
  http_url: string;
  https_url: string;
  issued_at: string;
}

export interface OOBCallback {
  token: string;
  protocol: 'dns' | 'http' | 'https';
  source_ip: string;
  timestamp: string;
  dns_query?: string;
  http_method?: string;
  http_path?: string;
  http_headers?: Record<string, string>;
  http_body?: string;
}

export interface OOBServerConfig {
  domain: string;
  dns_port: number;
  http_port: number;
  bind_address: string;
}
