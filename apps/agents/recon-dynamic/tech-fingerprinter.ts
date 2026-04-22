import type { HttpResponse } from '../shared/types/common';

export type TechStack =
  | 'nginx' | 'apache' | 'iis' | 'nodejs' | 'express' | 'nextjs'
  | 'react' | 'vue' | 'angular' | 'svelte'
  | 'wordpress' | 'drupal' | 'joomla'
  | 'laravel' | 'symfony' | 'rails' | 'django' | 'flask' | 'fastapi'
  | 'spring' | 'jboss' | 'tomcat'
  | 'graphql' | 'rest'
  | 'cloudflare' | 'aws' | 'vercel' | 'netlify' | 'heroku'
  | 'php' | 'python' | 'java' | 'dotnet' | 'ruby' | 'go';

export interface TechFingerprint {
  stacks: Set<TechStack>;
  server: string | null;
  powered_by: string | null;
  generator: string | null;
  headers_of_interest: Record<string, string>;
  cookies_of_interest: string[];
}

// 헤더/바디 시그니처 기반 탐지 (Wappalyzer 유사)
interface Rule {
  tech: TechStack;
  header?: { name: string; pattern: RegExp };
  cookie?: RegExp;
  body?: RegExp;
  meta_generator?: RegExp;
}

const RULES: Rule[] = [
  { tech: 'nginx', header: { name: 'server', pattern: /nginx/i } },
  { tech: 'apache', header: { name: 'server', pattern: /apache/i } },
  { tech: 'iis', header: { name: 'server', pattern: /iis/i } },
  { tech: 'nodejs', header: { name: 'x-powered-by', pattern: /express|node/i } },
  { tech: 'express', header: { name: 'x-powered-by', pattern: /express/i } },
  { tech: 'nextjs', header: { name: 'x-powered-by', pattern: /next\.js/i } },
  { tech: 'nextjs', body: /__NEXT_DATA__/ },
  { tech: 'react', body: /_next\/static|react-dom|__reactContainer/i },
  { tech: 'vue', body: /__VUE__|vue\.(min\.)?js/i },
  { tech: 'angular', body: /ng-version|angular/i },
  { tech: 'svelte', body: /svelte-/i },
  { tech: 'wordpress', body: /wp-content|wp-includes|wp-json/ },
  { tech: 'wordpress', meta_generator: /WordPress/i },
  { tech: 'drupal', body: /Drupal\.settings|sites\/default\/files/ },
  { tech: 'drupal', meta_generator: /Drupal/i },
  { tech: 'joomla', meta_generator: /Joomla/i },
  { tech: 'laravel', cookie: /^laravel_session$/i },
  { tech: 'laravel', cookie: /^XSRF-TOKEN$/ },
  { tech: 'symfony', header: { name: 'x-debug-token', pattern: /./ } },
  { tech: 'rails', cookie: /_session_id|^_.*_session$/i },
  { tech: 'rails', header: { name: 'x-runtime', pattern: /./ } },
  { tech: 'django', cookie: /^(csrftoken|sessionid)$/ },
  { tech: 'flask', cookie: /^session$/ },
  { tech: 'fastapi', header: { name: 'server', pattern: /uvicorn|fastapi/i } },
  { tech: 'spring', header: { name: 'x-application-context', pattern: /./ } },
  { tech: 'tomcat', header: { name: 'server', pattern: /tomcat/i } },
  { tech: 'jboss', header: { name: 'server', pattern: /jboss|wildfly/i } },
  { tech: 'graphql', body: /graphql|\/graphql\b/ },
  { tech: 'cloudflare', header: { name: 'server', pattern: /cloudflare/i } },
  { tech: 'aws', header: { name: 'x-amz-request-id', pattern: /./ } },
  { tech: 'vercel', header: { name: 'server', pattern: /vercel/i } },
  { tech: 'netlify', header: { name: 'server', pattern: /netlify/i } },
  { tech: 'heroku', header: { name: 'via', pattern: /heroku/i } },
  { tech: 'php', header: { name: 'x-powered-by', pattern: /php/i } },
  { tech: 'python', header: { name: 'server', pattern: /python|wsgiserver/i } },
  { tech: 'java', header: { name: 'x-powered-by', pattern: /servlet|jsp/i } },
  { tech: 'dotnet', header: { name: 'x-aspnet-version', pattern: /./ } },
  { tech: 'ruby', header: { name: 'x-powered-by', pattern: /phusion passenger|puma/i } },
];

export class TechFingerprinter {
  fingerprint(response: HttpResponse): TechFingerprint {
    const stacks = new Set<TechStack>();

    const headers = response.headers;
    const body = response.body ?? '';
    const cookies = this.parse_cookies(headers['set-cookie'] ?? '');

    const server = headers['server'] ?? null;
    const powered_by = headers['x-powered-by'] ?? null;
    const generator = this.extract_meta_generator(body);

    for (const rule of RULES) {
      if (rule.header) {
        const value = headers[rule.header.name.toLowerCase()];
        if (value && rule.header.pattern.test(value)) {
          stacks.add(rule.tech);
        }
      }
      if (rule.cookie) {
        for (const c of cookies) {
          if (rule.cookie.test(c)) stacks.add(rule.tech);
        }
      }
      if (rule.body && rule.body.test(body)) {
        stacks.add(rule.tech);
      }
      if (rule.meta_generator && generator && rule.meta_generator.test(generator)) {
        stacks.add(rule.tech);
      }
    }

    const headers_of_interest: Record<string, string> = {};
    for (const key of ['server', 'x-powered-by', 'x-generator', 'x-runtime', 'via', 'x-amz-request-id', 'x-debug-token']) {
      if (headers[key]) headers_of_interest[key] = headers[key];
    }

    return {
      stacks,
      server,
      powered_by,
      generator,
      headers_of_interest,
      cookies_of_interest: cookies,
    };
  }

  private parse_cookies(set_cookie: string): string[] {
    if (!set_cookie) return [];
    return set_cookie.split(/,(?=\s*\w+=)/).map((c) => c.split('=')[0].trim());
  }

  private extract_meta_generator(body: string): string | null {
    const m = /<meta[^>]+name=["']generator["'][^>]+content=["']([^"']+)["']/i.exec(body);
    return m ? m[1] : null;
  }
}
