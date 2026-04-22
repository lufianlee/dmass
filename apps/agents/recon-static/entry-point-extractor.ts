import fs from 'fs';
import path from 'path';
import type { EntryPoint } from './types';
import { create_logger } from '../shared/logger';

const logger = create_logger('entry-point-extractor');

const CODE_EXTENSIONS = new Set([
  '.js', '.ts', '.jsx', '.tsx', '.mjs', '.cjs',
  '.py', '.rb', '.go', '.java', '.kt', '.php',
]);

const SKIP_DIRS = new Set([
  'node_modules', 'dist', 'build', '.git', 'venv', '.venv',
  'vendor', 'target', '__pycache__', '.next', 'coverage',
]);

// ── 프레임워크별 라우트 패턴 ──────────────────────────────
// 각 패턴은 [regex, method_capture_index, path_capture_index]
interface RoutePattern {
  framework: string;
  regex: RegExp;
  method_group: number;
  path_group: number;
  default_method?: string;
}

const PATTERNS: RoutePattern[] = [
  // Express / Koa / Fastify
  {
    framework: 'express',
    regex: /(?:app|router)\.(get|post|put|patch|delete|all|head|options)\s*\(\s*['"`]([^'"`]+)['"`]/g,
    method_group: 1,
    path_group: 2,
  },
  // NestJS controller decorators
  {
    framework: 'nestjs',
    regex: /@(Get|Post|Put|Patch|Delete|All|Options|Head)\s*\(\s*['"`]?([^'"`)]*)['"`]?\s*\)/g,
    method_group: 1,
    path_group: 2,
  },
  // FastAPI / Flask
  {
    framework: 'fastapi',
    regex: /@(?:app|router)\.(get|post|put|patch|delete|head|options)\s*\(\s*['"]([^'"]+)['"]/g,
    method_group: 1,
    path_group: 2,
  },
  {
    framework: 'flask',
    regex: /@(?:app|bp)\.route\s*\(\s*['"]([^'"]+)['"]\s*(?:,\s*methods\s*=\s*\[([^\]]+)\])?/g,
    method_group: 2,
    path_group: 1,
    default_method: 'GET',
  },
  // Spring Boot
  {
    framework: 'spring',
    regex: /@(RequestMapping|GetMapping|PostMapping|PutMapping|PatchMapping|DeleteMapping)\s*\(\s*(?:value\s*=\s*|path\s*=\s*)?["']([^"']+)["']/g,
    method_group: 1,
    path_group: 2,
  },
  // Rails routes.rb
  {
    framework: 'rails',
    regex: /^\s*(get|post|put|patch|delete)\s+['"]([^'"]+)['"]/gm,
    method_group: 1,
    path_group: 2,
  },
  // Go chi/gin/echo
  {
    framework: 'go',
    regex: /\.(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s*\(\s*["`]([^"`]+)["`]/g,
    method_group: 1,
    path_group: 2,
  },
  // Laravel
  {
    framework: 'laravel',
    regex: /Route::(get|post|put|patch|delete|any)\s*\(\s*['"]([^'"]+)['"]/g,
    method_group: 1,
    path_group: 2,
  },
];

export class EntryPointExtractor {
  async extract_from_directory(root: string): Promise<EntryPoint[]> {
    const entry_points: EntryPoint[] = [];

    try {
      await this.walk(root, entry_points);
      const openapi_points = await this.parse_openapi_spec(root);
      entry_points.push(...openapi_points);
    } catch (err) {
      logger.warn({
        message: '진입점 추출 실패',
        root,
        error: err instanceof Error ? err.message : String(err),
      });
    }

    logger.info({
      message: '진입점 추출 완료',
      root,
      count: entry_points.length,
    });
    return this.dedupe(entry_points);
  }

  private async walk(dir: string, results: EntryPoint[]): Promise<void> {
    let entries: fs.Dirent[];
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }

    for (const entry of entries) {
      const full = path.join(dir, entry.name);

      if (entry.isDirectory()) {
        if (SKIP_DIRS.has(entry.name)) continue;
        if (entry.name.startsWith('.')) continue;
        await this.walk(full, results);
        continue;
      }

      if (!entry.isFile()) continue;
      const ext = path.extname(entry.name).toLowerCase();
      if (!CODE_EXTENSIONS.has(ext)) continue;

      try {
        const content = fs.readFileSync(full, 'utf-8');
        this.extract_from_content(full, content, results);
      } catch {
        // ignore
      }
    }
  }

  private extract_from_content(file_path: string, content: string, out: EntryPoint[]): void {
    const lines = content.split('\n');

    for (const pattern of PATTERNS) {
      pattern.regex.lastIndex = 0;
      let match: RegExpExecArray | null;

      while ((match = pattern.regex.exec(content)) !== null) {
        const method_raw = pattern.method_group > 0 ? match[pattern.method_group] : '';
        const route_path = match[pattern.path_group] ?? '';

        const methods = this.normalize_methods(
          method_raw,
          pattern.framework,
          pattern.default_method,
        );

        const line_num = content.substring(0, match.index).split('\n').length;
        const line_content = lines[line_num - 1] ?? '';

        for (const method of methods) {
          out.push({
            method,
            path: route_path,
            handler_file: file_path,
            handler_line: line_num,
            params: this.infer_params(route_path, line_content),
            auth_required: this.has_auth_hint(content, match.index),
            auth_mechanism: null,
            accepts_file_upload: /multipart|file\s*upload|\bfile\b/i.test(line_content),
          });
        }
      }
    }
  }

  private normalize_methods(raw: string, framework: string, default_method?: string): string[] {
    if (!raw) return [default_method ?? 'GET'];

    // Spring Boot의 GetMapping 등
    const mapping_to_method: Record<string, string> = {
      GetMapping: 'GET',
      PostMapping: 'POST',
      PutMapping: 'PUT',
      PatchMapping: 'PATCH',
      DeleteMapping: 'DELETE',
      RequestMapping: 'GET',
    };
    if (framework === 'spring' && raw in mapping_to_method) {
      return [mapping_to_method[raw]];
    }

    // Flask methods=[...] 형태
    if (framework === 'flask' && raw.includes(',')) {
      return raw
        .split(',')
        .map((s) => s.trim().replace(/['"]/g, '').toUpperCase())
        .filter(Boolean);
    }

    if (raw.toLowerCase() === 'all' || raw.toLowerCase() === 'any') {
      return ['GET', 'POST', 'PUT', 'PATCH', 'DELETE'];
    }

    return [raw.toUpperCase()];
  }

  private infer_params(route_path: string, line_content: string): EntryPoint['params'] {
    const params: EntryPoint['params'] = [];

    // :id 또는 {id} 패턴 (path param)
    const path_param_re = /[:{]([a-zA-Z_][a-zA-Z0-9_]*)[}]?/g;
    let m: RegExpExecArray | null;
    while ((m = path_param_re.exec(route_path)) !== null) {
      params.push({ name: m[1], type: 'string', source: 'path' });
    }

    // query 힌트
    if (/\bquery\b|\.params\b|\.query\b/.test(line_content)) {
      // 구체 파라미터명 추출은 taint analyzer 단계로 넘김
    }

    return params;
  }

  private has_auth_hint(content: string, match_index: number): boolean {
    // 라우트 선언 이전 5줄 내에 auth 힌트 있는지
    const prefix = content.substring(Math.max(0, match_index - 400), match_index);
    return /auth|requireauth|jwtguard|authorize|isauthenticated|protected|verifytoken/i.test(
      prefix,
    );
  }

  private async parse_openapi_spec(root: string): Promise<EntryPoint[]> {
    const candidates = [
      'openapi.yaml', 'openapi.yml', 'openapi.json',
      'swagger.yaml', 'swagger.yml', 'swagger.json',
      'docs/openapi.yaml', 'api/openapi.yaml',
    ];
    for (const rel of candidates) {
      const full = path.join(root, rel);
      if (fs.existsSync(full)) {
        return this.parse_openapi_file(full);
      }
    }
    return [];
  }

  private async parse_openapi_file(file_path: string): Promise<EntryPoint[]> {
    try {
      const content = fs.readFileSync(file_path, 'utf-8');
      const yaml_mod = await import('js-yaml');
      const spec = yaml_mod.load(content) as {
        paths?: Record<string, Record<string, unknown>>;
      };
      if (!spec.paths) return [];

      const results: EntryPoint[] = [];
      for (const [route, methods_obj] of Object.entries(spec.paths)) {
        for (const method of Object.keys(methods_obj ?? {})) {
          if (!/^(get|post|put|patch|delete|head|options)$/i.test(method)) continue;
          results.push({
            method: method.toUpperCase(),
            path: route,
            handler_file: file_path,
            handler_line: 1,
            params: this.infer_params(route, ''),
            auth_required: false,
            auth_mechanism: null,
            accepts_file_upload: false,
          });
        }
      }
      return results;
    } catch (err) {
      logger.warn({
        message: 'OpenAPI 파싱 실패',
        file: file_path,
        error: err instanceof Error ? err.message : String(err),
      });
      return [];
    }
  }

  private dedupe(points: EntryPoint[]): EntryPoint[] {
    const seen = new Set<string>();
    const out: EntryPoint[] = [];
    for (const p of points) {
      const key = `${p.method}:${p.path}:${p.handler_file}`;
      if (!seen.has(key)) {
        seen.add(key);
        out.push(p);
      }
    }
    return out;
  }
}
