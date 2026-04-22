import type { PlaywrightWrapper } from '../playwright-wrapper';
import type { AuthConfig, AuthSession } from '../../apps/agents/shared/types/auth';

export class SAMLFlowDriver {
  static async execute(pw: PlaywrightWrapper, auth: AuthConfig, label: string): Promise<AuthSession> {
    // SAML은 대부분 IdP 폼을 거치므로 OAuth flow와 유사하게 처리.
    // 여기서는 scope.yaml에 login_url + 자격증명이 있다고 가정하고 일반 폼 로그인 수행.
    const page = await pw.new_page();
    try {
      if (!auth.login_url) throw new Error('login_url 미지정');
      await page.goto(auth.login_url, { waitUntil: 'networkidle' });

      if (auth.credentials?.username) {
        const email = await page.$('input[type="email"], input[name="username"]');
        if (email) await page.fill('input[type="email"], input[name="username"]', auth.credentials.username);
      }
      if (auth.credentials?.password) {
        await page.fill('input[type="password"]', auth.credentials.password);
      }
      const submit = await page.$('button[type="submit"], input[type="submit"]');
      if (submit) await page.click('button[type="submit"], input[type="submit"]');

      await page.waitForTimeout(3000);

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
        headers: {},
        auth_type: 'saml',
        authenticated_at: new Date().toISOString(),
        expires_at: null,
        account_label: label,
      };
    } finally {
      await page.close();
    }
  }
}
