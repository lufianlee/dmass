import type { Page } from 'playwright';
import type { PlaywrightWrapper } from '../playwright-wrapper';
import type { AuthConfig, AuthSession } from '../../apps/agents/shared/types/auth';
import type { CaptchaHandler } from './captcha-handler';
import { TOTPGenerator } from './totp-generator';
import { get_ua_manager } from '../../apps/agents/shared/ua-manager';

export class FormLoginDriver {
  static async execute(
    pw: PlaywrightWrapper,
    auth: AuthConfig,
    label: string,
    captcha: CaptchaHandler,
  ): Promise<AuthSession> {
    const page = await pw.new_page();
    try {
      if (!auth.login_url) throw new Error('login_url 미지정');
      await page.goto(auth.login_url, { waitUntil: 'networkidle' });

      const fields = await FormLoginDriver.detect_form_fields(page);

      if (await captcha.detect(page)) {
        await captcha.handle(page);
      }

      if (fields.username_selector && auth.credentials?.username) {
        await page.fill(fields.username_selector, auth.credentials.username);
      }
      if (fields.password_selector && auth.credentials?.password) {
        await page.fill(fields.password_selector, auth.credentials.password);
      }

      try {
        await Promise.all([
          page.waitForNavigation({ waitUntil: 'networkidle', timeout: 15_000 }),
          page.click(fields.submit_selector),
        ]);
      } catch {
        // SPA는 navigation 이벤트 없음
        await page.click(fields.submit_selector).catch(() => undefined);
        await page.waitForTimeout(2000);
      }

      if (!FormLoginDriver.verify_login_success(page.url(), await page.content(), auth.login_url)) {
        throw new Error(`폼 로그인 실패: ${page.url()}`);
      }

      const raw_cookies = await page.context().cookies();
      return {
        cookies: {
          cookies: raw_cookies.map((c) => ({
            name: c.name,
            value: c.value,
            domain: c.domain,
            path: c.path,
            httponly: c.httpOnly,
            secure: c.secure,
          })),
        },
        headers: { 'User-Agent': get_ua_manager().session_user_agent },
        auth_type: 'form',
        authenticated_at: new Date().toISOString(),
        expires_at: FormLoginDriver.extract_expiry(raw_cookies),
        account_label: label,
      };
    } finally {
      await page.close();
    }
  }

  static async execute_with_totp(
    pw: PlaywrightWrapper,
    auth: AuthConfig,
    label: string,
    captcha: CaptchaHandler,
  ): Promise<AuthSession> {
    const page = await pw.new_page();
    try {
      if (!auth.login_url) throw new Error('login_url 미지정');
      await page.goto(auth.login_url, { waitUntil: 'networkidle' });

      const fields = await FormLoginDriver.detect_form_fields(page);
      if (await captcha.detect(page)) await captcha.handle(page);

      if (fields.username_selector && auth.credentials?.username) {
        await page.fill(fields.username_selector, auth.credentials.username);
      }
      if (fields.password_selector && auth.credentials?.password) {
        await page.fill(fields.password_selector, auth.credentials.password);
      }
      try {
        await Promise.all([
          page.waitForNavigation({ waitUntil: 'networkidle', timeout: 15_000 }),
          page.click(fields.submit_selector),
        ]);
      } catch {
        await page.click(fields.submit_selector).catch(() => undefined);
        await page.waitForTimeout(2000);
      }

      const mfa_detected = await FormLoginDriver.detect_mfa_screen(page);
      if (mfa_detected && auth.totp_secret) {
        const totp_code = TOTPGenerator.generate_safe(auth.totp_secret);
        const mfa_selector = await FormLoginDriver.find_mfa_input(page);
        await page.fill(mfa_selector, totp_code);
        const mfa_submit = await FormLoginDriver.find_mfa_submit(page);
        try {
          await Promise.all([
            page.waitForNavigation({ waitUntil: 'networkidle', timeout: 15_000 }),
            page.click(mfa_submit),
          ]);
        } catch {
          await page.click(mfa_submit).catch(() => undefined);
        }
      }

      const raw_cookies = await page.context().cookies();
      if (!FormLoginDriver.verify_login_success(page.url(), await page.content(), auth.login_url)) {
        throw new Error('TOTP 로그인 실패');
      }

      return {
        cookies: {
          cookies: raw_cookies.map((c) => ({
            name: c.name,
            value: c.value,
            domain: c.domain,
            path: c.path,
            httponly: c.httpOnly,
            secure: c.secure,
          })),
        },
        headers: {},
        auth_type: 'totp',
        authenticated_at: new Date().toISOString(),
        expires_at: FormLoginDriver.extract_expiry(raw_cookies),
        account_label: label,
      };
    } finally {
      await page.close();
    }
  }

  private static async detect_form_fields(page: Page): Promise<{
    username_selector: string;
    password_selector: string;
    submit_selector: string;
  }> {
    const username_selectors = [
      'input[type="email"]', 'input[name="email"]', 'input[name="username"]',
      'input[name="user"]', 'input[id*="email" i]', 'input[id*="username" i]',
      'input[id*="user" i]', 'input[placeholder*="email" i]',
      'input[autocomplete="email"]', 'input[autocomplete="username"]',
    ];
    const password_selectors = [
      'input[type="password"]', 'input[name="password"]',
      'input[id*="password" i]', 'input[autocomplete="current-password"]',
    ];
    const submit_selectors = [
      'button[type="submit"]', 'input[type="submit"]',
      'button:has-text("Login")', 'button:has-text("Sign in")',
      'button:has-text("Log in")', 'button:has-text("로그인")',
      '[data-testid*="login" i]', '[data-testid*="submit" i]',
    ];

    let username_selector = '';
    for (const s of username_selectors) {
      if (await page.$(s)) {
        username_selector = s;
        break;
      }
    }
    let password_selector = '';
    for (const s of password_selectors) {
      if (await page.$(s)) {
        password_selector = s;
        break;
      }
    }
    let submit_selector = 'button[type="submit"]';
    for (const s of submit_selectors) {
      if (await page.$(s)) {
        submit_selector = s;
        break;
      }
    }
    return { username_selector, password_selector, submit_selector };
  }

  private static async detect_mfa_screen(page: Page): Promise<boolean> {
    const content = await page.content();
    return /two.?factor|2fa|mfa|authenticator|one.?time|otp|verification code/i.test(content);
  }

  private static async find_mfa_input(page: Page): Promise<string> {
    const selectors = [
      'input[name="otp"]', 'input[name="totp"]', 'input[name="mfa"]',
      'input[name="code"]', 'input[name="token"]',
      'input[type="text"][maxlength="6"]',
      'input[autocomplete="one-time-code"]',
    ];
    for (const s of selectors) {
      if (await page.$(s)) return s;
    }
    return 'input[type="text"]';
  }

  private static async find_mfa_submit(page: Page): Promise<string> {
    const selectors = [
      'button[type="submit"]',
      'button:has-text("Verify")', 'button:has-text("Confirm")',
      'button:has-text("Submit")', 'button:has-text("Continue")',
    ];
    for (const s of selectors) {
      if (await page.$(s)) return s;
    }
    return 'button[type="submit"]';
  }

  private static verify_login_success(current_url: string, content: string, login_url: string): boolean {
    try {
      const login_path = new URL(login_url).pathname;
      if (current_url.includes(login_path) && current_url !== login_url) {
        // 여전히 login 경로에 있지만 에러가 없으면 성공일 수도
      } else if (current_url.includes(login_path)) {
        return false;
      }
    } catch {
      // ignore
    }
    if (/invalid.*password|wrong.*password|incorrect.*credentials|login.*failed/i.test(content)) {
      return false;
    }
    return true;
  }

  private static extract_expiry(cookies: Array<{ name: string; expires?: number }>): string | null {
    const session = cookies.find(
      (c) => /session|auth|token|jwt/i.test(c.name) && c.expires && c.expires > 0,
    );
    if (session?.expires) {
      return new Date(session.expires * 1000).toISOString();
    }
    return null;
  }
}
