import { PlaywrightWrapper } from '../../../tools/playwright-wrapper';
import { FormLoginDriver } from '../../../tools/auth/form-login';
import { OAuthFlowDriver } from '../../../tools/auth/oauth-flow';
import { SAMLFlowDriver } from '../../../tools/auth/saml-flow';
import { ApiKeyInjector } from '../../../tools/auth/api-key-injector';
import { BasicAuthDriver } from '../../../tools/auth/basic-auth';
import { SessionRefresher } from '../../../tools/auth/session-refresher';
import { CaptchaHandler } from '../../../tools/auth/captcha-handler';
import { create_logger } from './logger';
import type {
  AuthConfig,
  AuthSession,
  AuthDetectionResult,
  AuthType,
} from './types/auth';
import type { ScopeConfig } from './types/scope';
import type { SessionStore } from './session-store';

const logger = create_logger('auth-handler');

export class AuthHandler {
  private pw = new PlaywrightWrapper();
  private captcha = new CaptchaHandler();
  private refresher = new SessionRefresher();

  constructor(private scope: ScopeConfig, private store: SessionStore) {}

  async pre_authenticate(): Promise<void> {
    const { auth } = this.scope;
    if (!auth || auth.type === 'none') return;

    logger.info({ message: '사전 인증 시작', type: auth.type });

    const primary_session = await this.login(auth, 'primary');
    this.store.set('primary', primary_session);

    if (auth.additional_accounts) {
      for (const acct of auth.additional_accounts) {
        try {
          const session = await this.login(
            {
              ...auth,
              type: acct.type,
              credentials: acct.credentials,
              totp_secret: acct.totp_secret,
            },
            acct.label,
          );
          this.store.set(acct.label, session);
        } catch (err) {
          logger.warn({
            message: `계정 ${acct.label} 인증 실패`,
            error: err instanceof Error ? err.message : String(err),
          });
        }
      }
    }

    logger.info({ message: '사전 인증 완료', sessions: this.store.labels() });
  }

  async login(auth: AuthConfig, label: string): Promise<AuthSession> {
    switch (auth.type) {
      case 'api_key':
        return ApiKeyInjector.create_session(auth, label);
      case 'basic':
        return BasicAuthDriver.create_session(auth, label);
      case 'form':
        await this.pw.launch();
        try {
          return await FormLoginDriver.execute(this.pw, auth, label, this.captcha);
        } finally {
          await this.pw.close();
        }
      case 'totp':
        await this.pw.launch();
        try {
          return await FormLoginDriver.execute_with_totp(this.pw, auth, label, this.captcha);
        } finally {
          await this.pw.close();
        }
      case 'oauth':
        await this.pw.launch();
        try {
          return await OAuthFlowDriver.execute(this.pw, auth, label);
        } finally {
          await this.pw.close();
        }
      case 'saml':
        await this.pw.launch();
        try {
          return await SAMLFlowDriver.execute(this.pw, auth, label);
        } finally {
          await this.pw.close();
        }
      case 'none':
        throw new Error('auth.type=none 에는 login 불필요');
    }
  }

  /**
   * 응답에서 인증 필요 여부 자동 감지.
   */
  detect_auth_wall(
    response_status: number,
    response_headers: Record<string, string>,
    response_body: string,
  ): AuthDetectionResult {
    const result: AuthDetectionResult = {
      requires_auth: false,
      detected_type: 'unknown',
      login_url: null,
      auth_headers_required: [],
      captcha_present: false,
      mfa_present: false,
      sso_provider: null,
    };

    if (response_status === 401) {
      result.requires_auth = true;
      const www_auth = response_headers['www-authenticate'] ?? '';
      if (www_auth.startsWith('Basic')) result.detected_type = 'basic';
      if (www_auth.startsWith('Bearer')) result.detected_type = 'api_key';
      result.auth_headers_required = [www_auth];
    }

    if (response_status === 302 || response_status === 301) {
      const location = response_headers['location'] ?? '';
      if (/login|signin|auth|sso/i.test(location)) {
        result.requires_auth = true;
        result.login_url = location;
      }
    }

    if (response_status === 403 && /login|sign.?in/i.test(response_body)) {
      result.requires_auth = true;
    }

    if (result.requires_auth || /login|sign.?in|authenticate/i.test(response_body)) {
      if (/accounts\.google\.com|google.*oauth/i.test(response_body)) result.sso_provider = 'google';
      else if (/okta\.com|oktacdn\.com/i.test(response_body)) result.sso_provider = 'okta';
      else if (/microsoftonline\.com|azure.*ad/i.test(response_body)) result.sso_provider = 'azure-ad';
      else if (/onelogin\.com/i.test(response_body)) result.sso_provider = 'onelogin';

      result.captcha_present = /recaptcha|hcaptcha|turnstile|captcha/i.test(response_body);
      result.mfa_present = /two.?factor|2fa|mfa|otp|authenticator|totp/i.test(response_body);

      if (/oauth|authorize\?client_id|response_type=code/i.test(response_body)) {
        result.detected_type = 'oauth';
      }
      if (/SAMLRequest|saml2|shibboleth/i.test(response_body)) {
        result.detected_type = 'saml';
      }
      if (result.detected_type === 'unknown' && /<form[^>]*>/i.test(response_body)) {
        result.detected_type = 'form';
      }
    }

    return result;
  }

  async ensure_valid_session(label: string, test_url?: string): Promise<AuthSession | null> {
    const session = this.store.get(label);
    if (!session) return null;

    // 만료 시간 기반
    if (session.expires_at) {
      const expires = new Date(session.expires_at).getTime();
      if (Date.now() + 60_000 > expires) {
        logger.info({ message: '세션 만료 임박, 재인증', label });
        const refreshed = await this.login(this.scope.auth, label);
        this.store.set(label, refreshed);
        return refreshed;
      }
    }

    // 실시간 검증 (test_url 있을 때만)
    if (test_url && !(await this.refresher.probe(session, test_url))) {
      logger.info({ message: '세션 만료 감지, 재인증', label });
      const refreshed = await this.login(this.scope.auth, label);
      this.store.set(label, refreshed);
      return refreshed;
    }

    return session;
  }

  async cleanup(): Promise<void> {
    await this.pw.close();
  }
}

export type { AuthConfig, AuthSession, AuthDetectionResult, AuthType };
