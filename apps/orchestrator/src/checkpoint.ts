import fs from 'fs';
import path from 'path';
import type { ScanState } from '../../agents/shared/types/scan-state';
import type { Workspace } from '../../cli/src/workspace';
import { create_logger } from '../../agents/shared/logger';
import { now_iso } from '../../agents/shared/utils';

const logger = create_logger('checkpoint');

export class CheckpointManager {
  constructor(private workspace: Workspace) {}

  /**
   * 체크포인트 저장.
   * - state.json 원자적 쓰기 (tmp → rename)
   * - checkpoints/{timestamp}.json 에 히스토리 보관
   */
  async save(state: ScanState): Promise<string> {
    this.workspace.ensure_exists();

    const updated: ScanState = {
      ...state,
      last_checkpoint: now_iso(),
      checkpoint_count: state.checkpoint_count + 1,
    };

    try {
      // 원자적 쓰기
      const tmp = this.workspace.state_file + '.tmp';
      fs.writeFileSync(tmp, JSON.stringify(updated, null, 2));
      fs.renameSync(tmp, this.workspace.state_file);

      // 히스토리
      const stamp = updated.last_checkpoint.replace(/[:.]/g, '-');
      const history_file = path.join(this.workspace.checkpoints_dir, `${stamp}.json`);
      fs.writeFileSync(history_file, JSON.stringify(updated, null, 2));

      logger.info({
        message: '체크포인트 저장',
        count: updated.checkpoint_count,
        findings: updated.confirmed_findings.length,
        phase: updated.phase,
      });
      return history_file;
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      throw new Error(`체크포인트 저장 실패: ${msg}`);
    }
  }

  /**
   * 최신 체크포인트 복원.
   */
  async restore(): Promise<ScanState | null> {
    if (!this.workspace.has_state()) return null;
    try {
      const raw = fs.readFileSync(this.workspace.state_file, 'utf-8');
      const state = JSON.parse(raw) as ScanState;
      logger.info({
        message: '체크포인트 복원',
        scan_id: state.scan_id,
        phase: state.phase,
        findings: state.confirmed_findings.length,
      });
      return state;
    } catch (err) {
      logger.warn({
        message: '체크포인트 복원 실패',
        error: err instanceof Error ? err.message : String(err),
      });
      return null;
    }
  }

  list_history(): string[] {
    try {
      return fs
        .readdirSync(this.workspace.checkpoints_dir)
        .filter((f) => f.endsWith('.json'))
        .sort();
    } catch {
      return [];
    }
  }
}
