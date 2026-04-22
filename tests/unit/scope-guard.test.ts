import { ScopeGuard, ScopeViolationError } from '../../apps/cli/src/scope-guard';
import type { ScopeConfig } from '../../apps/agents/shared/types/scope';

const base_scope: ScopeConfig = {
  scope: {
    in_scope: ['*.staging.example.com', '10.0.0.0/24'],
    out_of_scope: ['*.prod.example.com'],
  },
  constraints: {
    allow_mutations: false,
    allow_auth_bypass_attempts: true,
    max_requests_per_second: 10,
    request_timeout_ms: 5000,
    max_scan_duration_minutes: 60,
  },
  auth: { type: 'none' },
};

describe('ScopeGuard', () => {
  it('in_scope 패턴 허용', () => {
    const guard = new ScopeGuard(base_scope);
    expect(() => guard.assert_in_scope('https://app.staging.example.com/foo')).not.toThrow();
  });

  it('out_of_scope 우선 차단', () => {
    const guard = new ScopeGuard(base_scope);
    expect(() => guard.assert_in_scope('https://app.prod.example.com/foo')).toThrow(ScopeViolationError);
  });

  it('미등록 타겟 거부', () => {
    const guard = new ScopeGuard(base_scope);
    expect(() => guard.assert_in_scope('https://example.org/foo')).toThrow(ScopeViolationError);
  });

  it('allow_mutations=false 시 POST 차단', () => {
    const guard = new ScopeGuard(base_scope);
    expect(() => guard.assert_mutation_allowed('POST', 'https://app.staging.example.com/users')).toThrow(ScopeViolationError);
  });

  it('GET은 항상 허용', () => {
    const guard = new ScopeGuard(base_scope);
    expect(() => guard.assert_mutation_allowed('GET', 'https://app.staging.example.com/users')).not.toThrow();
  });
});
