import type { CookieJar } from './common';

// ── 인증 설정 (scope.yaml 전체 필드 포함) ─────────────────
export type AuthType = 'form' | 'api_key' | 'oauth' | 'basic' | 'totp' | 'saml' | 'none';

export type OAuthProvider = 'google' | 'okta' | 'azure-ad' | 'onelogin' | 'custom';

export type ApiKeyScheme = 'bearer' | 'basic' | 'header' | 'query';

export interface AuthCredentials {
  username?: string;
  password?: string;
  api_key?: string;
}

export interface AuthAdditionalAccount {
  label: string;
  type: AuthType;
  credentials?: AuthCredentials;
  totp_secret?: string;
}

export interface AuthConfig {
  type: AuthType;
  credentials?: AuthCredentials;

  // TOTP/MFA
  totp_secret?: string;

  // 폼 로그인
  login_url?: string;

  // OAuth
  oauth_provider?: OAuthProvider;
  oauth_client_id?: string;
  oauth_client_secret?: string;

  // API Key
  api_key_scheme?: ApiKeyScheme;
  api_key_header_name?: string;
  api_key_query_param?: string;

  // 세션 유지
  session_validation_url?: string;
  re_auth_on_403?: boolean;
  re_auth_on_redirect?: boolean;

  // 다중 계정 (IDOR 테스트 등)
  additional_accounts?: AuthAdditionalAccount[];
}

// ── 인증 세션 ──────────────────────────────────────────────
export interface AuthSession {
  cookies: CookieJar;
  headers: Record<string, string>;
  auth_type: AuthType;
  authenticated_at: string;
  expires_at: string | null;
  account_label: string;
}

// ── 인증 벽 탐지 결과 ──────────────────────────────────────
export interface AuthDetectionResult {
  requires_auth: boolean;
  detected_type: AuthType | 'unknown';
  login_url: string | null;
  auth_headers_required: string[];
  captcha_present: boolean;
  mfa_present: boolean;
  sso_provider: string | null;
}
