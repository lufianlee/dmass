import type { AuthConfig } from './auth';

// ── 스코프 설정 ────────────────────────────────────────────
export interface ScopeTargetSingle {
  url?: string;
  repo?: string;
  label?: string;
  profile?: string;
}

export interface ScopeConfig {
  // 단일 타겟 (legacy)
  target?: {
    urls: string[];
    repos: string[];
  };

  // 멀티 타겟 (권장)
  targets?: ScopeTargetSingle[];

  scope: {
    in_scope: string[];
    out_of_scope: string[];
  };

  constraints: {
    allow_mutations: boolean;
    allow_auth_bypass_attempts: boolean;
    max_requests_per_second: number;
    request_timeout_ms: number;
    max_scan_duration_minutes: number;
    simulate_only?: boolean;
  };

  auth: AuthConfig;
}
