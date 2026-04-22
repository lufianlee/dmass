import type { ScanMode } from '../../agents/shared/types/common';

export interface ModeDetectionInput {
  repo_path?: string;
  url?: string;
  explicit_mode?: ScanMode;
}

export class ModeDetectionError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'ModeDetectionError';
  }
}

/**
 * 입력 조합으로 스캔 모드 자동 감지.
 *   --repo만              → whitebox
 *   --url만               → blackbox
 *   --repo + --url        → hybrid
 *   --mode 명시           → 해당 모드 (validation 포함)
 */
export function detect_mode(input: ModeDetectionInput): ScanMode {
  const has_repo = !!input.repo_path;
  const has_url = !!input.url;

  if (input.explicit_mode) {
    validate_explicit_mode(input.explicit_mode, has_repo, has_url);
    return input.explicit_mode;
  }

  if (has_repo && has_url) return 'hybrid';
  if (has_repo) return 'whitebox';
  if (has_url) return 'blackbox';

  throw new ModeDetectionError(
    '모드 감지 불가: --url 또는 --repo 중 하나 이상을 지정해야 합니다',
  );
}

function validate_explicit_mode(mode: ScanMode, has_repo: boolean, has_url: boolean): void {
  switch (mode) {
    case 'whitebox':
      if (!has_repo) {
        throw new ModeDetectionError(
          '--mode whitebox 는 --repo 지정이 필요합니다',
        );
      }
      break;
    case 'blackbox':
      if (!has_url) {
        throw new ModeDetectionError(
          '--mode blackbox 는 --url 지정이 필요합니다',
        );
      }
      break;
    case 'hybrid':
      if (!has_repo || !has_url) {
        throw new ModeDetectionError(
          '--mode hybrid 는 --repo 와 --url 모두 필요합니다',
        );
      }
      break;
  }
}

/**
 * 모드별 활성화 에이전트 리스트.
 */
export function active_agents_for_mode(mode: ScanMode): string[] {
  const base_vuln = [
    'vuln-injection',
    'vuln-auth',
    'vuln-authz',
    'vuln-ssrf',
    'vuln-xss',
  ];
  switch (mode) {
    case 'whitebox':
      return ['recon-static', ...base_vuln, 'exploit-engine', 'validator'];
    case 'blackbox':
      return ['recon-dynamic', ...base_vuln, 'exploit-engine', 'validator'];
    case 'hybrid':
      return [
        'recon-static',
        'recon-dynamic',
        ...base_vuln,
        'exploit-engine',
        'validator',
        'chain-synthesizer',
      ];
  }
}
