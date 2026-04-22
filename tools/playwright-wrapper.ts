import { chromium, type Browser, type BrowserContext, type Page } from 'playwright';
import { get_ua_manager } from '../apps/agents/shared/ua-manager';

export class PlaywrightWrapper {
  private browser: Browser | null = null;
  private context: BrowserContext | null = null;

  async launch(): Promise<void> {
    const ua = get_ua_manager();
    this.browser = await chromium.launch({
      headless: true,
      args: ['--no-sandbox', '--disable-setuid-sandbox', '--disable-dev-shm-usage'],
    });

    this.context = await this.browser.newContext({
      userAgent: ua.session_user_agent,
      locale: 'en-US',
      timezoneId: 'America/New_York',
      viewport: { width: 1920, height: 1080 },
      extraHTTPHeaders: {
        'Accept-Language': 'en-US,en;q=0.9',
        'sec-ch-ua': ua.get_headers()['sec-ch-ua'],
        'sec-ch-ua-mobile': '?0',
        'sec-ch-ua-platform': ua.get_headers()['sec-ch-ua-platform'],
      },
    });
  }

  async new_page(): Promise<Page> {
    if (!this.context) {
      throw new Error('browser not launched');
    }
    return this.context.newPage();
  }

  get browser_context(): BrowserContext | null {
    return this.context;
  }

  async close(): Promise<void> {
    await this.context?.close();
    await this.browser?.close();
    this.context = null;
    this.browser = null;
  }
}
