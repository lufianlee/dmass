import fs from 'fs';
import path from 'path';
import { create_logger } from './logger';

const logger = create_logger('prompt-manager');

/**
 * prompts/ 디렉토리의 템플릿 파일을 로드하고 {{VAR}} 치환자로 컨텍스트를 주입한다.
 * 또한 `@include(relative/path.txt)` 지시어를 재귀적으로 해석해 공통 블록
 * (agent-identity, scope-enforcement, confidence-rubric 등)을 합성한다.
 *
 * 설계 원칙:
 *  - 순환 include를 탐지해 명시 에러로 실패 (silent skip 금지)
 *  - 치환자 미정의 시 빈 문자열로 대체하되 경고 로그 (prompts 전체가 깨지지 않도록)
 *  - 캐시는 raw 파일 내용 기준 (치환/include는 render 시마다)
 */
export class PromptManager {
  private raw_cache: Map<string, string> = new Map();
  private readonly MAX_INCLUDE_DEPTH = 6;

  constructor(private prompts_root: string) {}

  load(relative_path: string): string {
    const cached = this.raw_cache.get(relative_path);
    if (cached !== undefined) return cached;
    const full = path.join(this.prompts_root, relative_path);
    try {
      const content = fs.readFileSync(full, 'utf-8');
      this.raw_cache.set(relative_path, content);
      return content;
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      throw new Error(`프롬프트 로드 실패: ${relative_path} - ${msg}`);
    }
  }

  /**
   * 주어진 템플릿을 렌더링한다:
   *  1. `@include(...)` 지시어를 재귀적으로 해석 (순환 탐지)
   *  2. `{{VAR}}` 치환자를 vars 맵으로 교체
   *
   * vars에 없는 치환자는 빈 문자열 + 경고. 순환 include는 에러로 throw.
   */
  render(relative_path: string, vars: Record<string, unknown>): string {
    const expanded = this.expand_includes(relative_path, new Set<string>(), 0);
    return this.substitute_vars(expanded, vars, relative_path);
  }

  /**
   * 여러 템플릿을 순차적으로 렌더링해 하나의 시스템 프롬프트로 합성한다.
   * 에이전트별 main 프롬프트가 내부 `@include`만으로 완결되지 않고 추가
   * 파편(예: per-run 동적 블록)을 붙여야 할 때 사용.
   */
  render_all(relative_paths: string[], vars: Record<string, unknown>): string {
    const parts: string[] = [];
    for (const p of relative_paths) {
      try {
        parts.push(this.render(p, vars));
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        logger.error({ message: '프롬프트 렌더 실패, 빈 블록으로 대체', template: p, error: msg });
        parts.push(`<!-- prompt load failed: ${p} -->`);
      }
    }
    return parts.join('\n\n');
  }

  clear_cache(): void {
    this.raw_cache.clear();
  }

  private expand_includes(rel: string, stack: Set<string>, depth: number): string {
    if (depth > this.MAX_INCLUDE_DEPTH) {
      throw new Error(`@include 최대 깊이 초과(${this.MAX_INCLUDE_DEPTH}): ${rel}`);
    }
    if (stack.has(rel)) {
      throw new Error(`@include 순환 감지: ${Array.from(stack).join(' -> ')} -> ${rel}`);
    }
    const template = this.load(rel);
    const next_stack = new Set(stack);
    next_stack.add(rel);
    return template.replace(/@include\(([^)]+)\)\s*/g, (_match, raw_path: string) => {
      const target = raw_path.trim();
      if (!target) {
        logger.warn({ message: '빈 @include 발견', template: rel });
        return '';
      }
      try {
        return this.expand_includes(target, next_stack, depth + 1);
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        // include 실패는 전체 렌더를 망가뜨리지 않도록 주석으로 대체하되 로그에 남긴다.
        logger.error({ message: '@include 실패', parent: rel, target, error: msg });
        return `<!-- include failed: ${target} (${msg}) -->`;
      }
    });
  }

  private substitute_vars(
    content: string,
    vars: Record<string, unknown>,
    template_name: string,
  ): string {
    return content.replace(/\{\{([A-Z_][A-Z0-9_]*)\}\}/g, (_match, name: string) => {
      if (!(name in vars)) {
        logger.warn({ message: '치환자 미정의', template: template_name, name });
        return '';
      }
      const v = vars[name];
      if (v === null || v === undefined) return '';
      if (typeof v === 'string') return v;
      try {
        return JSON.stringify(v);
      } catch {
        return String(v);
      }
    });
  }
}
