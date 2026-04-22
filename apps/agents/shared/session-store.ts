import fs from 'fs';
import path from 'path';
import type { AuthSession } from './types/auth';
import { create_logger } from './logger';

const logger = create_logger('session-store');

/**
 * 에이전트 간 세션/쿠키 공유 저장소.
 * 인증 핸들러가 쓰고, 모든 에이전트가 세션을 주입받을 때 읽는다.
 */
export class SessionStore {
  private sessions: Map<string, AuthSession> = new Map();
  private readonly persist_path: string | null;

  constructor(workspace_dir?: string) {
    this.persist_path = workspace_dir
      ? path.join(workspace_dir, 'sessions.json')
      : null;
    this.load();
  }

  set(label: string, session: AuthSession): void {
    this.sessions.set(label, session);
    this.persist();
  }

  get(label: string): AuthSession | undefined {
    return this.sessions.get(label);
  }

  all(): Map<string, AuthSession> {
    return new Map(this.sessions);
  }

  labels(): string[] {
    return Array.from(this.sessions.keys());
  }

  remove(label: string): void {
    this.sessions.delete(label);
    this.persist();
  }

  clear(): void {
    this.sessions.clear();
    this.persist();
  }

  private load(): void {
    if (!this.persist_path || !fs.existsSync(this.persist_path)) return;
    try {
      const raw = fs.readFileSync(this.persist_path, 'utf-8');
      const data = JSON.parse(raw) as Record<string, AuthSession>;
      for (const [label, session] of Object.entries(data)) {
        this.sessions.set(label, session);
      }
      logger.debug({
        message: '세션 저장소 로드',
        count: this.sessions.size,
        path: this.persist_path,
      });
    } catch (err) {
      logger.warn({
        message: '세션 저장소 로드 실패',
        error: err instanceof Error ? err.message : String(err),
      });
    }
  }

  private persist(): void {
    if (!this.persist_path) return;
    try {
      const data = Object.fromEntries(this.sessions);
      fs.mkdirSync(path.dirname(this.persist_path), { recursive: true });
      fs.writeFileSync(this.persist_path, JSON.stringify(data, null, 2));
    } catch (err) {
      logger.warn({
        message: '세션 저장소 저장 실패',
        error: err instanceof Error ? err.message : String(err),
      });
    }
  }
}
