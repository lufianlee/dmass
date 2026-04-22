import fs from 'fs';
import path from 'path';
import { create_logger } from '../../agents/shared/logger';

const logger = create_logger('workspace');

/**
 * 스캔 워크스페이스 (재개 가능한 실행 단위) 관리.
 * 구조:
 *   workspaces/{name}/
 *     ├── state.json          ← ScanState 직렬화
 *     ├── sessions.json       ← SessionStore 영속화
 *     ├── findings/           ← Finding JSON 파일들
 *     ├── evidence/           ← 스크린샷, HAR, curl 커맨드
 *     ├── checkpoints/        ← 체크포인트 히스토리
 *     └── logs/               ← 에이전트별 로그
 */
export class Workspace {
  constructor(public readonly root: string, public readonly name: string) {}

  get path(): string {
    return path.join(this.root, this.name);
  }

  get state_file(): string {
    return path.join(this.path, 'state.json');
  }

  get sessions_file(): string {
    return path.join(this.path, 'sessions.json');
  }

  get findings_dir(): string {
    return path.join(this.path, 'findings');
  }

  get evidence_dir(): string {
    return path.join(this.path, 'evidence');
  }

  get checkpoints_dir(): string {
    return path.join(this.path, 'checkpoints');
  }

  get logs_dir(): string {
    return path.join(this.path, 'logs');
  }

  ensure_exists(): void {
    const dirs = [
      this.path,
      this.findings_dir,
      this.evidence_dir,
      this.checkpoints_dir,
      this.logs_dir,
    ];
    for (const dir of dirs) {
      try {
        fs.mkdirSync(dir, { recursive: true });
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        throw new Error(`워크스페이스 디렉토리 생성 실패: ${dir} - ${msg}`);
      }
    }
    logger.debug({ message: '워크스페이스 생성', path: this.path });
  }

  exists(): boolean {
    return fs.existsSync(this.path);
  }

  has_state(): boolean {
    return fs.existsSync(this.state_file);
  }

  read_state<T = unknown>(): T | null {
    if (!this.has_state()) return null;
    try {
      const raw = fs.readFileSync(this.state_file, 'utf-8');
      return JSON.parse(raw) as T;
    } catch (err) {
      logger.warn({
        message: 'state.json 읽기 실패',
        error: err instanceof Error ? err.message : String(err),
      });
      return null;
    }
  }

  write_state(state: unknown): void {
    this.ensure_exists();
    try {
      fs.writeFileSync(this.state_file, JSON.stringify(state, null, 2));
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      throw new Error(`state.json 저장 실패: ${msg}`);
    }
  }

  save_finding(finding_id: string, finding: unknown): string {
    this.ensure_exists();
    const file = path.join(this.findings_dir, `${finding_id}.json`);
    fs.writeFileSync(file, JSON.stringify(finding, null, 2));
    return file;
  }

  static default_root(): string {
    return path.join(process.cwd(), 'workspaces');
  }

  static resolve(name: string, root?: string): Workspace {
    return new Workspace(root ?? Workspace.default_root(), name);
  }
}
