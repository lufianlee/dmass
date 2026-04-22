import fs from 'fs';
import path from 'path';
import { v4 as uuid } from 'uuid';
import type { TaintFlow } from './types';
import { create_logger } from '../shared/logger';

const logger = create_logger('taint-analyzer');

const CODE_EXTENSIONS = new Set(['.js', '.ts', '.jsx', '.tsx', '.py', '.go', '.java', '.php', '.rb']);

const SKIP_DIRS = new Set([
  'node_modules', 'dist', 'build', '.git', 'venv', '.venv',
  'vendor', 'target', '__pycache__', '.next', 'coverage',
]);

interface SinkPattern {
  regex: RegExp;
  sink_type: string;
  cwe: string;
}

// ── SOURCE 패턴 ──────────────────────────────────────────
const SOURCE_PATTERNS: Array<{ regex: RegExp; type: string }> = [
  { regex: /req\.(query|params|body|cookies|headers)/g, type: 'request_input' },
  { regex: /request\.(args|form|json|cookies|headers)/g, type: 'request_input' },
  { regex: /\$_(GET|POST|REQUEST|COOKIE|FILES)/g, type: 'request_input' },
  { regex: /@(PathVariable|RequestParam|RequestBody|RequestHeader|CookieValue)/g, type: 'request_input' },
  { regex: /context\.(Query|PostForm|Param)/g, type: 'request_input' },
  { regex: /params\[:/g, type: 'request_input' },
  { regex: /c\.(Query|FormValue|Param|Request\(\)\.Header)/g, type: 'request_input' },
];

// ── SINK 패턴 ────────────────────────────────────────────
const SINK_PATTERNS: SinkPattern[] = [
  // SQL
  {
    regex: /\b(?:db|connection|client|knex|pool|sequelize)\.(query|execute|raw|exec)\s*\(/g,
    sink_type: 'SQL_SINK',
    cwe: 'CWE-89',
  },
  { regex: /\.(findOne|find|where)\s*\(\s*\{[^}]*\$where/g, sink_type: 'NOSQL_SINK', cwe: 'CWE-943' },

  // Command
  { regex: /\b(?:child_process|subprocess|os)\.(exec|spawn|execSync|spawnSync|system|popen)\s*\(/g, sink_type: 'CMD_SINK', cwe: 'CWE-78' },
  { regex: /\bRuntime\.getRuntime\(\)\.exec\s*\(/g, sink_type: 'CMD_SINK', cwe: 'CWE-78' },
  { regex: /\bProcessBuilder\s*\(/g, sink_type: 'CMD_SINK', cwe: 'CWE-78' },
  { regex: /\bshell_exec\s*\(|\bexec\s*\(|\bsystem\s*\(|\bpassthru\s*\(/g, sink_type: 'CMD_SINK', cwe: 'CWE-78' },

  // File
  { regex: /\b(?:fs|open|file)\.(readFile|createReadStream|readFileSync|writeFile)\s*\(/g, sink_type: 'FILE_SINK', cwe: 'CWE-22' },
  { regex: /\brequire\s*\(\s*[^'"`)]|import\s*\(/g, sink_type: 'FILE_SINK', cwe: 'CWE-98' },

  // Template (SSTI)
  { regex: /\b(?:render|template|jinja2|mako|freemarker)\.render\s*\(/g, sink_type: 'TEMPLATE_SINK', cwe: 'CWE-1336' },
  { regex: /\beval\s*\(|\bFunction\s*\(\s*['"`]/g, sink_type: 'EVAL_SINK', cwe: 'CWE-95' },

  // URL (SSRF)
  { regex: /\b(?:fetch|axios|request|urllib\.request|http\.get|requests\.get)\s*\(/g, sink_type: 'URL_SINK', cwe: 'CWE-918' },

  // HTML (XSS)
  { regex: /\.innerHTML\s*=|document\.write\s*\(|dangerouslySetInnerHTML/g, sink_type: 'HTML_SINK', cwe: 'CWE-79' },

  // Redirect
  { regex: /\b(?:res|response)\.redirect\s*\(|window\.location\s*=|Location:/gi, sink_type: 'REDIRECT_SINK', cwe: 'CWE-601' },

  // Deserialization
  { regex: /\bpickle\.loads?\s*\(|\bunserialize\s*\(|\bObjectInputStream|\byaml\.load\s*\(/g, sink_type: 'DESERIALIZE_SINK', cwe: 'CWE-502' },
];

// ── 샌티타이저 힌트 ──────────────────────────────────────
const SANITIZER_PATTERNS: Array<{ regex: RegExp; name: string }> = [
  { regex: /parameterize|prepared.statement|sql.sanitize/i, name: 'parameterized_query' },
  { regex: /html.escape|escape_html|sanitize.*html|dompurify/i, name: 'html_encoding' },
  { regex: /validate_url|url.validate|allowlist/i, name: 'url_validation' },
  { regex: /path\.normalize|normalize_path/i, name: 'path_normalization' },
];

export class TaintAnalyzer {
  async analyze_directory(root: string): Promise<TaintFlow[]> {
    const flows: TaintFlow[] = [];

    try {
      await this.walk(root, flows);
    } catch (err) {
      logger.warn({
        message: 'taint 분석 실패',
        root,
        error: err instanceof Error ? err.message : String(err),
      });
    }

    logger.info({ message: 'Taint 분석 완료', root, count: flows.length });
    return flows;
  }

  private async walk(dir: string, flows: TaintFlow[]): Promise<void> {
    let entries: fs.Dirent[];
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }

    for (const entry of entries) {
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        if (SKIP_DIRS.has(entry.name) || entry.name.startsWith('.')) continue;
        await this.walk(full, flows);
        continue;
      }
      if (!entry.isFile()) continue;
      const ext = path.extname(entry.name).toLowerCase();
      if (!CODE_EXTENSIONS.has(ext)) continue;

      try {
        const content = fs.readFileSync(full, 'utf-8');
        this.analyze_content(full, content, flows);
      } catch {
        // ignore
      }
    }
  }

  private analyze_content(file_path: string, content: string, flows: TaintFlow[]): void {
    const lines = content.split('\n');

    // 간단한 인트라-파일 데이터 플로우:
    // 1. 소스 변수 추출 (const x = req.body.foo 등)
    // 2. 각 sink가 사용하는 식별자가 소스 변수와 일치하는지
    // 이 구현은 AST 없이 휴리스틱으로 접근 — 추후 tree-sitter 통합 시 고도화

    const sources: Array<{ line: number; var_name: string; type: string }> = [];
    const assign_re = /(?:const|let|var|)\s*([a-zA-Z_][a-zA-Z0-9_]*)\s*=\s*([^;\n]+)/g;
    let am: RegExpExecArray | null;
    while ((am = assign_re.exec(content)) !== null) {
      const [, name, rhs] = am;
      for (const { regex, type } of SOURCE_PATTERNS) {
        regex.lastIndex = 0;
        if (regex.test(rhs)) {
          const line_num = content.substring(0, am.index).split('\n').length;
          sources.push({ line: line_num, var_name: name, type });
          break;
        }
      }
    }

    // 각 sink 패턴 검색
    for (const pattern of SINK_PATTERNS) {
      pattern.regex.lastIndex = 0;
      let sm: RegExpExecArray | null;
      while ((sm = pattern.regex.exec(content)) !== null) {
        const sink_line_num = content.substring(0, sm.index).split('\n').length;
        const context = content.substring(Math.max(0, sm.index - 200), Math.min(content.length, sm.index + 300));

        // 이 컨텍스트에서 소스 변수 사용 여부 확인
        const used_source = sources.find((src) =>
          new RegExp(`\\b${src.var_name}\\b`).test(context),
        );

        // 직접 source 패턴이 sink 인자에 포함되어 있는지 (변수 없는 직접 flow)
        const has_direct_source = SOURCE_PATTERNS.some((p) => {
          p.regex.lastIndex = 0;
          return p.regex.test(context);
        });

        if (!used_source && !has_direct_source) continue;

        // 샌티타이저 검출
        const sanitizations: string[] = [];
        for (const { regex, name } of SANITIZER_PATTERNS) {
          if (regex.test(context)) sanitizations.push(name);
        }

        const confidence = this.calculate_confidence(
          sanitizations,
          used_source ? 'via_variable' : 'direct',
        );

        flows.push({
          finding_id: uuid(),
          source: {
            file: file_path,
            line: used_source?.line ?? sink_line_num,
            type: used_source?.type ?? 'direct',
            name: used_source?.var_name ?? 'inline',
          },
          sink: {
            file: file_path,
            line: sink_line_num,
            type: pattern.sink_type,
            name: (lines[sink_line_num - 1] ?? '').trim().slice(0, 120),
          },
          sanitizations,
          bypass_feasibility: this.estimate_bypass(sanitizations),
          confidence,
          cwe: pattern.cwe,
          path: used_source
            ? [`${used_source.line}:${used_source.var_name}`, `${sink_line_num}:${pattern.sink_type}`]
            : [`${sink_line_num}:${pattern.sink_type}`],
        });
      }
    }
  }

  private calculate_confidence(sanitizations: string[], flow_type: 'direct' | 'via_variable'): number {
    let base = flow_type === 'direct' ? 0.75 : 0.6;
    if (sanitizations.length > 0) base -= 0.2 * sanitizations.length;
    return Math.max(0.3, Math.min(0.95, base));
  }

  private estimate_bypass(sanitizations: string[]): 'LOW' | 'MEDIUM' | 'HIGH' {
    if (sanitizations.includes('parameterized_query')) return 'LOW';
    if (sanitizations.length >= 2) return 'LOW';
    if (sanitizations.length === 1) return 'MEDIUM';
    return 'HIGH';
  }
}
