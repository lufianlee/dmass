import type { Page } from 'playwright';
import type { PlaywrightWrapper } from '../playwright-wrapper';
import type { AuthConfig, AuthSession } from '../../apps/agents/shared/types/auth';
import { create_logger } from '../../apps/agents/shared/logger';

const logger = create_logger('oauth-flow');

export class OAuthFlowDriver {
  static async execute(pw: PlaywrightWrapper, auth: AuthConfig, label: string): Promise<AuthSession> {
    const page = await pw.new_page();
    try {
      if (!auth.login_url) throw new Error('login_url 미지정');
      await page.goto(auth.login_url, { waitUntil: 'networkidle' });

      const sso_button = await OAuthFlowDriver.find_sso_button(page);
      if (sso_button) {
        try {
          await Promise.all([
            page.waitForNavigation({ waitUntil: 'networkidle', timeout: 20_000 }),
            page.click(sso_button),
          ]);
        } catch {
          // navigation timeout은 SPA에서 정상
        }
      }

      await OAuthFlowDriver.handle_provider_login(page, auth);
      await OAuthFlowDriver.auto_accept_consent(page);

      try {
        await page.waitForURL(
          (url) => {
            const href = url.toString();
            return (
              !href.includes('accounts.google.com') &&
              !href.includes('okta.com') &&
              !href.includes('microsoftonline.com')
            );
          },
          { timeout: 15_000 },
        );
      } catch {
        logger.warn({ message: 'OAuth redirect 대기 타임아웃' });
      }

      const raw_cookies = await page.context().cookies();
      // page.evaluate 콜백은 브라우저 컨텍스트에서 실행되므로 localStorage 사용 가능.
      // TS 컴파일러 (DOM 타입 미포함) 대상으로는 Function 생성으로 우회.
      const local_storage_token = await page.evaluate<string | null>(
        new Function(
          'return (typeof localStorage !== "undefined") ? ' +
            '(localStorage.getItem("access_token") || localStorage.getItem("token") || ' +
            'localStorage.getItem("auth_token") || null) : null;',
        ) as () => string | null,
      );

      const headers: Record<string, string> = {};
      if (local_storage_token) {
        headers['Authorization'] = `Bearer ${local_storage_token}`;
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
        headers,
        auth_type: 'oauth',
        authenticated_at: new Date().toISOString(),
        expires_at: null,
        account_label: label,
      };
    } finally {
      await page.close();
    }
  }

  private static async find_sso_button(page: Page): Promise<string | null> {
    const patterns = [
      'button:has-text("Google")', 'a:has-text("Google")',
      'button:has-text("Okta")', 'a:has-text("Okta")',
      'button:has-text("Azure")', 'a:has-text("Microsoft")',
      'button:has-text("SSO")', 'a:has-text("SSO")',
      '[data-provider]', 'a[href*="oauth"]', 'a[href*="authorize"]',
    ];
    for (const s of patterns) {
      if (await page.$(s)) return s;
    }
    return null;
  }

  private static async handle_provider_login(page: Page, auth: AuthConfig): Promise<void> {
    const url = page.url();

    if (url.includes('accounts.google.com') && auth.credentials) {
      if (auth.credentials.username) {
        await page.fill('input[type="email"]', auth.credentials.username);
        await page.click('#identifierNext, button:has-text("Next")');
        await page.waitForSelector('input[type="password"]', { timeout: 5_000 });
      }
      if (auth.credentials.password) {
        await page.fill('input[type="password"]', auth.credentials.password);
        await page.click('#passwordNext, button:has-text("Next")');
      }
      return;
    }

    if (url.includes('okta.com') && auth.credentials) {
      if (auth.credentials.username) {
        await page.fill('#okta-signin-username', auth.credentials.username);
      }
      if (auth.credentials.password) {
        await page.fill('#okta-signin-password', auth.credentials.password);
      }
      await page.click('#okta-signin-submit');
      return;
    }

    if (url.includes('microsoftonline.com') && auth.credentials) {
      if (auth.credentials.username) {
        await page.fill('input[type="email"]', auth.credentials.username);
        await page.click('input[type="submit"]');
        await page.waitForSelector('input[type="password"]', { timeout: 5_000 });
      }
      if (auth.credentials.password) {
        await page.fill('input[type="password"]', auth.credentials.password);
        await page.click('input[type="submit"]');
      }
      return;
    }

    // 일반 폼
    if (auth.credentials?.username) {
      const email = await page.$('input[type="email"], input[name="email"]');
      if (email) {
        await page.fill('input[type="email"], input[name="email"]', auth.credentials.username);
      }
    }
    if (auth.credentials?.password) {
      const pwd = await page.$('input[type="password"]');
      if (pwd) await page.fill('input[type="password"]', auth.credentials.password);
    }
    const submit = await page.$('button[type="submit"], input[type="submit"]');
    if (submit) await page.click('button[type="submit"], input[type="submit"]');
  }

  private static async auto_accept_consent(page: Page): Promise<void> {
    const selectors = [
      'button:has-text("Allow")', 'button:has-text("Accept")',
      'button:has-text("Approve")', 'button:has-text("Grant")',
      'button:has-text("Continue")',
    ];
    await page.waitForTimeout(1000);
    for (const s of selectors) {
      const btn = await page.$(s);
      if (btn) {
        try {
          await btn.click();
          return;
        } catch {
          // continue
        }
      }
    }
  }
}
