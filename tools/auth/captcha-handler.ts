import type { Page } from 'playwright';
import { create_logger } from '../../apps/agents/shared/logger';

const logger = create_logger('captcha');

export class CaptchaHandler {
  async detect(page: Page): Promise<boolean> {
    const content = await page.content();
    return (
      /recaptcha|hcaptcha|turnstile|cf-turnstile/i.test(content) ||
      (await page.$('iframe[src*="recaptcha"]')) !== null ||
      (await page.$('iframe[src*="hcaptcha"]')) !== null
    );
  }

  async handle(page: Page): Promise<void> {
    const content = await page.content();

    // Cloudflare Turnstile
    if (/turnstile|cf-turnstile/i.test(content)) {
      await page.waitForTimeout(3000);
      return;
    }

    // reCAPTCHA v3 (invisible)
    if (await page.$('script[src*="recaptcha/api.js?render"]')) {
      await page.waitForTimeout(2000);
      return;
    }

    // reCAPTCHA v2 체크박스 시도
    const checkbox = await page.$('.recaptcha-checkbox-border, #recaptcha-anchor');
    if (checkbox) {
      try {
        await checkbox.click();
        await page.waitForTimeout(3000);
        const solved = await page.$('.recaptcha-checkbox-checked');
        if (solved) return;
      } catch {
        // ignore
      }
    }

    logger.warn({ message: 'CAPTCHA 자동 해결 불가 - 인증 실패 처리' });
  }
}
