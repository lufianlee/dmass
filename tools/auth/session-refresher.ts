import { create_http_client } from '../../apps/agents/shared/http-client';
import type { AuthSession } from '../../apps/agents/shared/types/auth';

export class SessionRefresher {
  private client = create_http_client({ timeout: 5000 });

  async probe(session: AuthSession, test_url: string): Promise<boolean> {
    try {
      const cookie_str = session.cookies.cookies
        .map((c) => `${c.name}=${c.value}`)
        .join('; ');
      const resp = await this.client.get(test_url, {
        headers: {
          ...session.headers,
          ...(cookie_str ? { Cookie: cookie_str } : {}),
        },
        maxRedirects: 0,
        validateStatus: () => true,
      });
      if (resp.status === 302 || resp.status === 301) {
        const location = resp.headers['location'] ?? '';
        if (/login|signin|auth/i.test(location)) return false;
      }
      return resp.status < 400;
    } catch {
      return false;
    }
  }
}
