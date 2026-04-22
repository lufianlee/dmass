import { minimatch } from 'minimatch';
import type { ScopeConfig } from '../../agents/shared/types/scope';
import { create_logger } from '../../agents/shared/logger';

const logger = create_logger('scope-guard');

export class ScopeViolationError extends Error {
  constructor(
    public readonly attempted_target: string,
    public readonly reason: string,
  ) {
    super(`스코프 외 타겟: ${attempted_target} (${reason})`);
    this.name = 'ScopeViolationError';
  }
}

/**
 * 모든 네트워크 요청 전 스코프 검증을 강제한다.
 * silent skip 금지 — 위반 시 반드시 throw.
 */
export class ScopeGuard {
  constructor(private scope: ScopeConfig) {}

  /**
   * URL 또는 호스트명을 스코프 규칙에 대해 검증.
   * 통과하지 못하면 ScopeViolationError throw.
   */
  assert_in_scope(target: string): void {
    const host = this.extract_host(target);

    // 1. out_of_scope 우선 확인 (제외 규칙)
    for (const pattern of this.scope.scope.out_of_scope) {
      if (this.matches(host, pattern) || this.matches(target, pattern)) {
        throw new ScopeViolationError(
          target,
          `out_of_scope 패턴과 일치: ${pattern}`,
        );
      }
    }

    // 2. in_scope 허용 리스트 확인
    if (this.scope.scope.in_scope.length === 0) {
      throw new ScopeViolationError(
        target,
        'in_scope 목록이 비어 있음. 스코프 설정 필요.',
      );
    }

    const allowed = this.scope.scope.in_scope.some(
      (pattern) => this.matches(host, pattern) || this.matches(target, pattern),
    );

    if (!allowed) {
      throw new ScopeViolationError(
        target,
        `in_scope 목록의 어떤 패턴과도 일치하지 않음`,
      );
    }
  }

  /**
   * URL이 in_scope에 있는지 boolean 반환 (throw 하지 않음).
   */
  is_in_scope(target: string): boolean {
    try {
      this.assert_in_scope(target);
      return true;
    } catch {
      return false;
    }
  }

  /**
   * 상태 변경 요청이 허용되는지 확인.
   * allow_mutations=false 시 mutation 메소드 차단.
   */
  assert_mutation_allowed(method: string, target: string): void {
    const MUTATION_METHODS = ['POST', 'PUT', 'PATCH', 'DELETE'];
    if (!MUTATION_METHODS.includes(method.toUpperCase())) return;

    if (!this.scope.constraints.allow_mutations) {
      throw new ScopeViolationError(
        target,
        `allow_mutations=false 인데 ${method} 요청 시도됨`,
      );
    }
  }

  private extract_host(target: string): string {
    try {
      if (target.includes('://')) {
        return new URL(target).hostname;
      }
      // URL이 아니면 그대로 반환 (호스트명으로 취급)
      return target.split(':')[0].split('/')[0];
    } catch {
      return target;
    }
  }

  private matches(value: string, pattern: string): boolean {
    // CIDR 패턴(10.0.0.0/24)은 단순 prefix 매칭으로 처리
    // (완전한 CIDR 처리는 ip-cidr 라이브러리 도입 시 교체)
    if (pattern.includes('/')) {
      const [prefix] = pattern.split('/');
      return value.startsWith(prefix.replace(/\.0+$/, ''));
    }

    // glob 패턴 (*.example.com 등)
    if (pattern.includes('*') || pattern.includes('?')) {
      return minimatch(value, pattern, { nocase: true });
    }

    // 정확 일치 또는 서브도메인
    return value === pattern || value.endsWith(`.${pattern}`);
  }

  /**
   * 디버그용: 현재 스코프 규칙 요약
   */
  describe(): string {
    return [
      `in_scope: ${this.scope.scope.in_scope.join(', ') || '(none)'}`,
      `out_of_scope: ${this.scope.scope.out_of_scope.join(', ') || '(none)'}`,
      `allow_mutations: ${this.scope.constraints.allow_mutations}`,
      `max_rps: ${this.scope.constraints.max_requests_per_second}`,
    ].join('\n');
  }

  get_scope_config(): ScopeConfig {
    return this.scope;
  }
}

// 로그는 debug 레벨로만 출력 (호출량 많음)
export function log_scope_check(target: string, allowed: boolean): void {
  logger.debug({ message: 'scope check', target, allowed });
}
