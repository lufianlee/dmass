import fs from 'fs';
import path from 'path';
import yaml from 'js-yaml';
import type { VulnCategory } from '../../agents/shared/types/common';
import { create_logger } from '../../agents/shared/logger';

const logger = create_logger('profile-loader');

export interface ScanProfile {
  profile: string;
  description: string;
  settings: {
    max_duration_minutes: number;
    mode: 'blackbox' | 'whitebox' | 'hybrid' | 'auto';
    vulnerability_categories: VulnCategory[];
    skip_exploit: boolean;
    skip_chain_synthesis: boolean;
    ffuf_depth: number;
    sqlmap_level: number;
    max_requests_per_second: number;
  };
}

export function load_profile(name: string, base_dir?: string): ScanProfile {
  const root = base_dir ?? path.join(process.cwd(), 'configs', 'scan-profiles');
  const file = path.join(root, `${name}.yaml`);
  if (!fs.existsSync(file)) {
    throw new Error(`프로파일 파일을 찾을 수 없음: ${file}`);
  }
  try {
    const content = fs.readFileSync(file, 'utf-8');
    const parsed = yaml.load(content) as ScanProfile;
    validate_profile(parsed);
    logger.debug({ message: '프로파일 로드', name, file });
    return parsed;
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    throw new Error(`프로파일 로드 실패: ${msg}`);
  }
}

function validate_profile(p: unknown): void {
  if (!p || typeof p !== 'object') {
    throw new Error('프로파일이 객체가 아닙니다');
  }
  const obj = p as Record<string, unknown>;
  if (typeof obj.profile !== 'string') {
    throw new Error('profile 필드가 없습니다');
  }
  if (!obj.settings || typeof obj.settings !== 'object') {
    throw new Error('settings 섹션이 없습니다');
  }
}
