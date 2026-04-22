import fs from 'fs';
import yaml from 'js-yaml';
import type { ScopeConfig } from '../../agents/shared/types/scope';
import { expand_env_deep } from '../../agents/shared/utils';
import { create_logger } from '../../agents/shared/logger';

const logger = create_logger('scope-loader');

export class ScopeLoadError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'ScopeLoadError';
  }
}

/**
 * scope.yaml 파일을 읽고 환경변수 치환 후 ScopeConfig로 반환.
 */
export function load_scope(file_path: string): ScopeConfig {
  if (!fs.existsSync(file_path)) {
    throw new ScopeLoadError(`scope 파일을 찾을 수 없습니다: ${file_path}`);
  }

  let raw: unknown;
  try {
    const content = fs.readFileSync(file_path, 'utf-8');
    raw = yaml.load(content);
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    throw new ScopeLoadError(`scope 파싱 실패: ${msg}`);
  }

  if (!raw || typeof raw !== 'object') {
    throw new ScopeLoadError('scope YAML 루트가 객체가 아닙니다');
  }

  // 환경변수 치환
  let expanded: ScopeConfig;
  try {
    expanded = expand_env_deep(raw) as ScopeConfig;
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    throw new ScopeLoadError(`환경변수 치환 실패: ${msg}`);
  }

  validate_scope(expanded);
  logger.info({ message: 'scope 로드 완료', file: file_path });
  return expanded;
}

function validate_scope(scope: ScopeConfig): void {
  if (!scope.scope) {
    throw new ScopeLoadError('scope 섹션이 없습니다');
  }
  if (!Array.isArray(scope.scope.in_scope)) {
    throw new ScopeLoadError('scope.in_scope 는 배열이어야 합니다');
  }
  if (!Array.isArray(scope.scope.out_of_scope)) {
    throw new ScopeLoadError('scope.out_of_scope 는 배열이어야 합니다');
  }
  if (!scope.constraints) {
    throw new ScopeLoadError('constraints 섹션이 없습니다');
  }
  if (typeof scope.constraints.max_requests_per_second !== 'number') {
    throw new ScopeLoadError('constraints.max_requests_per_second 는 숫자여야 합니다');
  }
  if (!scope.auth) {
    // auth 섹션 없으면 기본값 (none)
    scope.auth = { type: 'none' };
  }
}

/**
 * CLI 옵션으로부터 즉석 scope 생성 (scope.yaml 없을 때).
 */
export function create_inline_scope(options: {
  url?: string;
  repo?: string;
  max_rps?: number;
  allow_mutations?: boolean;
}): ScopeConfig {
  const in_scope: string[] = [];
  if (options.url) {
    try {
      const parsed = new URL(options.url);
      in_scope.push(parsed.hostname);
    } catch {
      in_scope.push(options.url);
    }
  }

  return {
    targets: [
      ...(options.url ? [{ url: options.url, label: 'primary' }] : []),
      ...(options.repo ? [{ repo: options.repo, label: 'source' }] : []),
    ],
    scope: {
      in_scope,
      out_of_scope: [],
    },
    constraints: {
      allow_mutations: options.allow_mutations ?? false,
      allow_auth_bypass_attempts: false,
      max_requests_per_second: options.max_rps ?? 5,
      request_timeout_ms: 10_000,
      max_scan_duration_minutes: 60,
    },
    auth: { type: 'none' },
  };
}
