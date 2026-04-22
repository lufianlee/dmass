import type { WAFProfile } from '../recon-dynamic/waf-detector';
import { WAFEvasionLayer, type EvasionResult, type PayloadCategory } from './waf-evasion-layer';

export interface AttemptRecord {
  payload: string;
  strategy: string;
  response_status: number;
  was_blocked: boolean;
  response_signature: string;
}

/**
 * 차단 응답을 기록하고 아직 시도하지 않은 우회 전략을 반환한다.
 */
export class WAFFeedbackLoop {
  private attempts: AttemptRecord[] = [];
  private blocked_strategies: Set<string> = new Set();
  private evasion: WAFEvasionLayer;

  constructor(private profile: WAFProfile) {
    this.evasion = new WAFEvasionLayer(profile);
  }

  record_attempt(record: AttemptRecord): void {
    this.attempts.push(record);
    if (record.was_blocked) {
      this.blocked_strategies.add(record.strategy);
    }
  }

  next_variant(payload: string, category: PayloadCategory): EvasionResult | null {
    const variants = this.evasion.generate_evasion_variants(payload, category, 20);
    const remaining = variants.filter((v) => !this.blocked_strategies.has(v.strategy_used));
    return remaining[0] ?? null;
  }

  is_blocked(status: number, body: string): boolean {
    const sig = this.profile.block_response.body_signature;
    const blocked_statuses = [403, 406, 429, 503];

    if (blocked_statuses.includes(status)) {
      if (sig && body.includes(sig.slice(0, 50))) return true;
      if (/access denied|blocked|security|firewall|ray id|request id|support id|incident id/i.test(body)) {
        return true;
      }
    }
    return false;
  }

  get_success_rate(): number {
    if (this.attempts.length === 0) return 0;
    const successes = this.attempts.filter((a) => !a.was_blocked).length;
    return successes / this.attempts.length;
  }

  get_stats() {
    return {
      total: this.attempts.length,
      blocked: this.attempts.filter((a) => a.was_blocked).length,
      bypassed: this.attempts.filter((a) => !a.was_blocked).length,
      blocked_strategies: Array.from(this.blocked_strategies),
      success_rate: this.get_success_rate(),
    };
  }

  reset(): void {
    this.attempts = [];
    this.blocked_strategies.clear();
  }
}
