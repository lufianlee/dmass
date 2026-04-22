import type { AuthConfig, AuthSession } from '../../apps/agents/shared/types/auth';

export class BasicAuthDriver {
  static create_session(auth: AuthConfig, label: string): AuthSession {
    const user = auth.credentials?.username ?? '';
    const pass = auth.credentials?.password ?? '';
    const encoded = Buffer.from(`${user}:${pass}`).toString('base64');
    return {
      cookies: { cookies: [] },
      headers: { Authorization: `Basic ${encoded}` },
      auth_type: 'basic',
      authenticated_at: new Date().toISOString(),
      expires_at: null,
      account_label: label,
    };
  }
}
