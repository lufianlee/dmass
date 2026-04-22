import { sleep } from './utils';

export interface TokenBucketOptions {
  /** 초당 보충되는 토큰 수 (= max_requests_per_second) */
  rate: number;
  /** 최대 저장 가능 토큰 수 (burst) */
  burst: number;
}

/**
 * 표준 Token Bucket 알고리즘.
 * consume() 은 토큰이 사용 가능할 때까지 비동기로 대기한다.
 */
export class TokenBucket {
  private tokens: number;
  private last_refill: number;

  constructor(private options: TokenBucketOptions) {
    if (options.rate <= 0) {
      throw new Error('TokenBucket rate는 0보다 커야 합니다');
    }
    if (options.burst <= 0) {
      throw new Error('TokenBucket burst는 0보다 커야 합니다');
    }
    this.tokens = options.burst;
    this.last_refill = Date.now();
  }

  private refill(): void {
    const now = Date.now();
    const elapsed_sec = (now - this.last_refill) / 1000;
    const new_tokens = elapsed_sec * this.options.rate;
    this.tokens = Math.min(this.options.burst, this.tokens + new_tokens);
    this.last_refill = now;
  }

  /**
   * 토큰 1개가 사용 가능할 때까지 대기 후 소비.
   */
  async consume(count = 1): Promise<void> {
    if (count <= 0) return;

    // eslint-disable-next-line no-constant-condition
    while (true) {
      this.refill();

      if (this.tokens >= count) {
        this.tokens -= count;
        return;
      }

      // 부족한 토큰이 채워질 시간 계산
      const deficit = count - this.tokens;
      const wait_ms = Math.ceil((deficit / this.options.rate) * 1000);
      await sleep(Math.min(wait_ms, 5000));
    }
  }

  /**
   * 즉시 소비 시도 (성공 여부 반환). 대기하지 않음.
   */
  try_consume(count = 1): boolean {
    this.refill();
    if (this.tokens >= count) {
      this.tokens -= count;
      return true;
    }
    return false;
  }

  get current_tokens(): number {
    this.refill();
    return this.tokens;
  }
}
