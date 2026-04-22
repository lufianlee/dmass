import type { LLMClient } from './llm-client';
import { create_logger } from './logger';

const logger = create_logger('llm-reasoner');

/**
 * Tool-use가 필요 없는 단순 LLM 호출을 위한 경량 유틸.
 * Chain/Metacog/Reporter/Validator 등 "한 번 묻고 결과 받기" 패턴에 사용.
 */
export class LLMReasoner {
  constructor(private llm: LLMClient, private agent_name: string) {}

  /**
   * 자유 형식 텍스트 응답.
   */
  async ask(system: string, user: string, max_tokens = 2048): Promise<string> {
    try {
      const resp = await this.llm.complete(
        {
          system,
          messages: [{ role: 'user', content: user }],
          max_tokens,
          temperature: 0.3,
        },
        this.agent_name,
      );
      return resp.content;
    } catch (err) {
      logger.warn({
        message: 'LLM 호출 실패',
        agent: this.agent_name,
        error: err instanceof Error ? err.message : String(err),
      });
      return '';
    }
  }

  /**
   * JSON 응답을 요청하고 파싱.
   * LLM이 ```json``` 블록으로 감쌀 경우 추출.
   */
  async ask_json<T = unknown>(
    system: string,
    user: string,
    max_tokens = 2048,
  ): Promise<T | null> {
    const content = await this.ask(
      system + '\n\n반드시 JSON으로만 응답하세요. 다른 설명 금지.',
      user,
      max_tokens,
    );
    if (!content) return null;
    return this.parse_json<T>(content);
  }

  private parse_json<T>(content: string): T | null {
    // ```json ... ``` 블록 우선
    const fenced = /```(?:json)?\s*([\s\S]*?)```/i.exec(content);
    const candidate = fenced ? fenced[1] : content;
    // 가장 외곽 { } 또는 [ ] 범위 추출
    const trimmed = candidate.trim();
    const start = trimmed.search(/[{[]/);
    if (start === -1) return null;
    const end = Math.max(trimmed.lastIndexOf('}'), trimmed.lastIndexOf(']'));
    if (end === -1 || end < start) return null;
    try {
      return JSON.parse(trimmed.slice(start, end + 1)) as T;
    } catch {
      logger.debug({ message: 'JSON 파싱 실패', snippet: trimmed.slice(0, 200) });
      return null;
    }
  }

  /**
   * 예산 가드 - 한도 근접 시 LLM 호출 스킵.
   */
  can_afford(min_ratio = 0.95): boolean {
    const cost = this.llm.get_cost_summary();
    return cost.total_usd < this.llm.get_budget_limit() * min_ratio;
  }
}
