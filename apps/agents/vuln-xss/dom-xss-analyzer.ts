import type { HttpResponse } from '../shared/types/common';

export interface DOMXSSFinding {
  source: string;
  sink: string;
  line_hint: string | null;
  confidence: number;
}

const DOM_SOURCES = [
  'document.URL',
  'document.documentURI',
  'location.href',
  'location.search',
  'location.hash',
  'location.pathname',
  'document.referrer',
  'window.name',
  'postMessage',
  'localStorage.getItem',
  'sessionStorage.getItem',
];

const DOM_SINKS = [
  { name: 'innerHTML', cwe: 'CWE-79' },
  { name: 'outerHTML', cwe: 'CWE-79' },
  { name: 'document.write', cwe: 'CWE-79' },
  { name: 'document.writeln', cwe: 'CWE-79' },
  { name: 'eval', cwe: 'CWE-95' },
  { name: 'setTimeout', cwe: 'CWE-95' },
  { name: 'setInterval', cwe: 'CWE-95' },
  { name: 'Function', cwe: 'CWE-95' },
  { name: 'location.href', cwe: 'CWE-601' },
  { name: 'location.assign', cwe: 'CWE-601' },
  { name: 'location.replace', cwe: 'CWE-601' },
  { name: 'insertAdjacentHTML', cwe: 'CWE-79' },
];

export class DOMXSSAnalyzer {
  /**
   * HTML 페이지 내 인라인 스크립트 + 외부 JS URL 추출해서
   * source → sink 패턴 발견.
   */
  analyze(response: HttpResponse): DOMXSSFinding[] {
    const body = response.body;
    const findings: DOMXSSFinding[] = [];

    const scripts: string[] = [];
    const inline_re = /<script[^>]*>([\s\S]*?)<\/script>/gi;
    let m: RegExpExecArray | null;
    while ((m = inline_re.exec(body)) !== null) {
      if (m[1].trim()) scripts.push(m[1]);
    }

    for (const script of scripts) {
      for (const source of DOM_SOURCES) {
        if (!script.includes(source)) continue;
        for (const sink of DOM_SINKS) {
          if (!script.includes(sink.name)) continue;
          // source 변수가 sink에 도달하는지 단순 검사
          // 같은 script 블록 내에 둘 다 있으면 의심
          const confidence = this.proximity_confidence(script, source, sink.name);
          if (confidence > 0) {
            findings.push({
              source,
              sink: sink.name,
              line_hint: this.find_line_hint(script, sink.name),
              confidence,
            });
          }
        }
      }
    }

    return findings;
  }

  private proximity_confidence(script: string, source: string, sink: string): number {
    const src_idx = script.indexOf(source);
    const snk_idx = script.indexOf(sink);
    if (src_idx < 0 || snk_idx < 0) return 0;
    const distance = Math.abs(src_idx - snk_idx);
    // 소스가 sink보다 앞에 있고 가까우면 높음
    if (src_idx < snk_idx && distance < 200) return 0.8;
    if (src_idx < snk_idx && distance < 500) return 0.6;
    return 0.4;
  }

  private find_line_hint(script: string, sink: string): string | null {
    const idx = script.indexOf(sink);
    if (idx < 0) return null;
    const line = script.substring(Math.max(0, idx - 40), Math.min(script.length, idx + sink.length + 40));
    return line.trim().replace(/\s+/g, ' ').slice(0, 200);
  }
}
