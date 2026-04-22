export type ReflectionContext =
  | 'html_body'
  | 'html_attribute'
  | 'script_block'
  | 'url'
  | 'css'
  | 'json_body'
  | 'no_reflection';

export interface ReflectionAnalysis {
  context: ReflectionContext;
  reflected: boolean;
  snippet: string | null;
}

/**
 * 응답에서 마커 문자열이 어떤 컨텍스트에 반사되는지 판별.
 */
export class ContextIdentifier {
  analyze(body: string, marker: string, content_type?: string): ReflectionAnalysis {
    if (!body.includes(marker)) {
      return { context: 'no_reflection', reflected: false, snippet: null };
    }

    const idx = body.indexOf(marker);
    const snippet = body.substring(Math.max(0, idx - 80), Math.min(body.length, idx + marker.length + 80));

    if (content_type && content_type.includes('application/json')) {
      return { context: 'json_body', reflected: true, snippet };
    }

    // <script>...marker... 여부
    const script_re = /<script[^>]*>[\s\S]*?<\/script>/gi;
    let sm: RegExpExecArray | null;
    while ((sm = script_re.exec(body)) !== null) {
      if (sm.index < idx && idx < sm.index + sm[0].length) {
        return { context: 'script_block', reflected: true, snippet };
      }
    }

    // HTML attribute 내부 (= 뒤 따옴표 사이)
    const attr_re = /(=\s*["'])([^"']*)["']/g;
    let am: RegExpExecArray | null;
    while ((am = attr_re.exec(body)) !== null) {
      const start = am.index + am[1].length;
      const end = start + am[2].length;
      if (start <= idx && idx < end) {
        return { context: 'html_attribute', reflected: true, snippet };
      }
    }

    // CSS 블록 내부
    if (/<style[^>]*>[\s\S]*?<\/style>/i.test(snippet)) {
      return { context: 'css', reflected: true, snippet };
    }

    // URL 컨텍스트 (href, src)
    if (/(?:href|src|action)\s*=\s*["'][^"']*$/i.test(body.substring(Math.max(0, idx - 100), idx))) {
      return { context: 'url', reflected: true, snippet };
    }

    // 기본값: HTML body
    return { context: 'html_body', reflected: true, snippet };
  }
}
