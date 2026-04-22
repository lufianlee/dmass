import Anthropic from '@anthropic-ai/sdk';
import type {
  ILLMProvider,
  LLMRequest,
  LLMResponse,
  LLMProvider,
  LLMProviderConfig,
  AnthropicModel,
  ToolUse,
} from '../types/llm';
import { create_https_agent, get_tls_settings } from '../tls-config';

// 모델별 가격 (USD per 1M tokens, 2026년 4월 기준)
// 최신 공식 가격표: https://www.anthropic.com/pricing
const ANTHROPIC_PRICING: Record<AnthropicModel, { input: number; output: number }> = {
  'claude-opus-4-7':              { input: 15.00, output: 75.00 },
  'claude-sonnet-4-6':            { input: 3.00,  output: 15.00 },
  'claude-haiku-4-5-20251001':    { input: 0.80,  output: 4.00  },
  'claude-3-5-sonnet-20241022':   { input: 3.00,  output: 15.00 },
  'claude-3-5-haiku-20241022':    { input: 0.80,  output: 4.00  },
};

export class AnthropicProvider implements ILLMProvider {
  private client: Anthropic;
  private model: AnthropicModel;
  private timeout_ms: number;

  constructor(config: LLMProviderConfig) {
    if (!config.anthropic_api_key) {
      throw new Error('ANTHROPIC_API_KEY 가 설정되지 않았습니다');
    }
    const tls = get_tls_settings();
    const needs_custom_agent = tls.insecure || !!tls.ca_bundle_pem;
    this.client = new Anthropic({
      apiKey: config.anthropic_api_key,
      timeout: config.timeout_ms ?? 120_000,
      ...(needs_custom_agent
        ? { httpAgent: create_https_agent({ timeout_ms: config.timeout_ms ?? 120_000 }) }
        : {}),
    });
    this.model = config.anthropic_model ?? 'claude-sonnet-4-6';
    this.timeout_ms = config.timeout_ms ?? 120_000;
  }

  async complete(request: LLMRequest): Promise<LLMResponse> {
    const start = Date.now();

    try {
      const system_prompt =
        request.system ??
        request.messages.find((m) => m.role === 'system')?.content;

      // tool_use / tool_result 블록 포함한 messages 빌드
      const user_messages: Anthropic.MessageParam[] = [];
      for (const m of request.messages) {
        if (m.role === 'system') continue;

        if (m.role === 'assistant' && m.tool_uses && m.tool_uses.length > 0) {
          const blocks: Array<Anthropic.TextBlockParam | Anthropic.ToolUseBlockParam | Anthropic.ToolResultBlockParam> = [];
          if (m.content) blocks.push({ type: 'text', text: m.content });
          for (const tu of m.tool_uses) {
            blocks.push({ type: 'tool_use', id: tu.id, name: tu.name, input: tu.input });
          }
          user_messages.push({ role: 'assistant', content: blocks });
        } else if (m.role === 'user' && m.tool_results && m.tool_results.length > 0) {
          const blocks: Array<Anthropic.TextBlockParam | Anthropic.ToolUseBlockParam | Anthropic.ToolResultBlockParam> = [];
          for (const tr of m.tool_results) {
            blocks.push({
              type: 'tool_result',
              tool_use_id: tr.tool_use_id,
              content: tr.content,
              ...(tr.is_error ? { is_error: true } : {}),
            });
          }
          if (m.content) blocks.push({ type: 'text', text: m.content });
          user_messages.push({ role: 'user', content: blocks });
        } else {
          user_messages.push({
            role: m.role as 'user' | 'assistant',
            content: m.content,
          });
        }
      }

      const tools = request.tools?.map((t) => ({
        name: t.name,
        description: t.description,
        input_schema: t.input_schema,
      }));

      const response = await this.client.messages.create({
        model: this.model,
        max_tokens: request.max_tokens ?? 8192,
        temperature: request.temperature ?? 0.2,
        ...(system_prompt ? { system: system_prompt } : {}),
        messages: user_messages,
        ...(tools ? { tools } : {}),
      });

      let content = '';
      const tool_uses: ToolUse[] = [];
      for (const b of response.content) {
        if (b.type === 'text') {
          content += b.text;
        } else if (b.type === 'tool_use') {
          tool_uses.push({
            id: b.id,
            name: b.name,
            input: (b.input ?? {}) as Record<string, unknown>,
          });
        }
      }

      const finish_reason: LLMResponse['finish_reason'] =
        response.stop_reason === 'tool_use'
          ? 'tool_use'
          : response.stop_reason === 'max_tokens'
          ? 'max_tokens'
          : 'stop';

      return {
        content,
        tool_uses,
        model: this.model,
        provider: 'anthropic',
        usage: {
          input_tokens: response.usage.input_tokens,
          output_tokens: response.usage.output_tokens,
          cost_usd: this.estimate_cost(
            response.usage.input_tokens,
            response.usage.output_tokens,
          ),
        },
        finish_reason,
        latency_ms: Date.now() - start,
      };
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      throw new Error(`Anthropic API 호출 실패: ${message}`);
    }
  }

  get_provider_name(): LLMProvider {
    return 'anthropic';
  }

  get_model_name(): string {
    return this.model;
  }

  estimate_cost(input_tokens: number, output_tokens: number): number {
    const pricing = ANTHROPIC_PRICING[this.model];
    if (!pricing) return 0;
    return (input_tokens * pricing.input + output_tokens * pricing.output) / 1_000_000;
  }
}
