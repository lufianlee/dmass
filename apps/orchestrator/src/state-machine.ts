import { EventEmitter } from 'events';
import type { ScanPhase, Finding } from '../../agents/shared/types/common';
import { create_logger } from '../../agents/shared/logger';

const logger = create_logger('state-machine');

export type TransitionReason =
  | 'recon_complete'
  | 'confidence_threshold_met'
  | 'no_exploit_flag'
  | 'exploit_complete'
  | 'validation_complete'
  | 'chain_synthesis_complete'
  | 'reporting_complete';

export interface StateTransitionEvent {
  from: ScanPhase;
  to: ScanPhase;
  reason: TransitionReason;
  timestamp: string;
  context: {
    finding_count: number;
    confirmed_count: number;
    validated_count: number;
  };
}

export interface StateMachineOptions {
  /** exploit 진행 최소 confidence */
  exploit_confidence_threshold?: number;
  /** --no-exploit 플래그 */
  skip_exploit?: boolean;
  /** --skip-chain-synthesis 플래그 */
  skip_chain_synthesis?: boolean;
}

/**
 * 스캔 페이즈 상태 머신.
 *
 * 전이 규칙:
 *   INIT → RECON              : 항상
 *   RECON → ANALYSIS          : recon 완료 시
 *   ANALYSIS → EXPLOITATION   : confidence ≥ 임계값 findings 존재 (skip_exploit=false)
 *   ANALYSIS → CHAIN_SYNTHESIS: skip_exploit=true
 *   EXPLOITATION → VALIDATION : exploit 시도 완료
 *   VALIDATION → CHAIN_SYNTHESIS: 항상
 *   CHAIN_SYNTHESIS → REPORTING: chain 분석 완료 (또는 스킵 시 즉시)
 *   REPORTING → DONE          : 보고서 생성 완료
 */
export class StateMachine extends EventEmitter {
  private current_phase: ScanPhase = 'INIT';
  private readonly exploit_threshold: number;
  private readonly skip_exploit: boolean;
  private readonly skip_chain: boolean;

  constructor(options: StateMachineOptions = {}) {
    super();
    this.exploit_threshold = options.exploit_confidence_threshold ?? 0.55;
    this.skip_exploit = options.skip_exploit ?? false;
    this.skip_chain = options.skip_chain_synthesis ?? false;
  }

  get phase(): ScanPhase {
    return this.current_phase;
  }

  set_phase(phase: ScanPhase): void {
    this.current_phase = phase;
  }

  /**
   * 현재 페이즈에서 다음 페이즈로 전이.
   * 반환: 다음 페이즈 (또는 현재 유지).
   */
  advance(findings: Finding[], reason_override?: TransitionReason): ScanPhase {
    const prev = this.current_phase;
    const next = this.compute_next(findings, reason_override);

    if (next !== prev) {
      const reason = reason_override ?? this.infer_reason(prev, next, findings);
      const context = {
        finding_count: findings.length,
        confirmed_count: findings.filter((f) => f.status === 'confirmed').length,
        validated_count: findings.filter((f) => f.status === 'validated').length,
      };
      const event: StateTransitionEvent = {
        from: prev,
        to: next,
        reason,
        timestamp: new Date().toISOString(),
        context,
      };
      logger.info({ message: '페이즈 전이', ...event });
      this.current_phase = next;
      this.emit('transition', event);
    }

    return this.current_phase;
  }

  private compute_next(findings: Finding[], override?: TransitionReason): ScanPhase {
    switch (this.current_phase) {
      case 'INIT':
        return 'RECON';
      case 'RECON':
        return 'ANALYSIS';
      case 'ANALYSIS': {
        if (this.skip_exploit) {
          return this.skip_chain ? 'REPORTING' : 'CHAIN_SYNTHESIS';
        }
        const has_exploitable = findings.some(
          (f) => f.confidence >= this.exploit_threshold,
        );
        return has_exploitable ? 'EXPLOITATION' : (this.skip_chain ? 'REPORTING' : 'CHAIN_SYNTHESIS');
      }
      case 'EXPLOITATION':
        return 'VALIDATION';
      case 'VALIDATION':
        return this.skip_chain ? 'REPORTING' : 'CHAIN_SYNTHESIS';
      case 'CHAIN_SYNTHESIS':
        return 'REPORTING';
      case 'REPORTING':
        return 'DONE';
      case 'DONE':
        return 'DONE';
      default:
        return this.current_phase;
    }
  }

  private infer_reason(from: ScanPhase, to: ScanPhase, findings: Finding[]): TransitionReason {
    if (from === 'RECON') return 'recon_complete';
    if (from === 'ANALYSIS') {
      if (this.skip_exploit) return 'no_exploit_flag';
      return 'confidence_threshold_met';
    }
    if (from === 'EXPLOITATION') return 'exploit_complete';
    if (from === 'VALIDATION') return 'validation_complete';
    if (from === 'CHAIN_SYNTHESIS') return 'chain_synthesis_complete';
    if (from === 'REPORTING') return 'reporting_complete';
    // exhaustive 보증용 기본값
    return 'recon_complete';
  }

  is_done(): boolean {
    return this.current_phase === 'DONE';
  }
}
