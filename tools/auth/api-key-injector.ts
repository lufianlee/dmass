import type { AuthConfig, AuthSession } from '../../apps/agents/shared/types/auth';

export class ApiKeyInjector {
  static create_session(auth: AuthConfig, label: string): AuthSession {
    const api_key = auth.credentials?.api_key ?? '';
    const headers: Record<string, string> = {};

    const scheme = auth.api_key_scheme ?? 'bearer';
    switch (scheme) {
      case 'bearer':
        headers['Authorization'] = `Bearer ${api_key}`;
        break;
      case 'basic': {
        const user = auth.credentials?.username ?? '';
        const encoded = Buffer.from(`${user}:${api_key}`).toString('base64');
        headers['Authorization'] = `Basic ${encoded}`;
        break;
      }
      case 'header': {
        const header_name = auth.api_key_header_name ?? 'X-API-Key';
        headers[header_name] = api_key;
        break;
      }
      case 'query':
        // query 방식은 per-request 처리
        break;
    }

    return {
      cookies: { cookies: [] },
      headers,
      auth_type: 'api_key',
      authenticated_at: new Date().toISOString(),
      expires_at: null,
      account_label: label,
    };
  }
}
