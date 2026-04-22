import OpenAI from 'openai';
import type {
  ILLMProvider,
  LLMRequest,
  LLMResponse,
  LLMProvider,
  LLMProviderConfig,
  OpenAIModel,
} from '../types/llm';
import { create_https_agent, get_tls_settings } from '../tls-config';

// 모델별 가격 (USD per 1M tokens, 2026년 기준)
const OPENAI_PRICING: Record<OpenAIModel, { input: number; output: number }> = {
  'gpt-4o':       { input: 2.50,  output: 10.00 },
  'gpt-4o-mini':  { input: 0.15,  output: 0.60  },
  'o1-preview':   { input: 15.00, output: 60.00 },
  'o1-mini':      { input: 1.10,  output: 4.40  },
  'o3-mini':      { input: 1.10,  output: 4.40  },
};

export class OpenAIProvider implements ILLMProvider {
  private client: OpenAI;
  private model: OpenAIModel;

  constructor(config: LLMProviderConfig) {
    if (!config.openai_api_key) {
      throw new Error('OPENAI_API_KEY 가 설정되지 않았습니다');
    }
    const tls = get_tls_settings();
    const needs_custom_agent = tls.insecure || !!tls.ca_bundle_pem;
    this.client = new OpenAI({
      apiKey: config.openai_api_key,
      timeout: config.timeout_ms ?? 120_000,
      ...(config.openai_base_url ? { baseURL: config.openai_base_url } : {}),
      ...(needs_custom_agent
        ? { httpAgent: create_https_agent({ timeout_ms: config.timeout_ms ?? 120_000 }) }
        : {}),
    });
    this.model = config.openai_model ?? 'gpt-4o';
  }

  async complete(request: LLMRequest): Promise<LLMResponse> {
    const start = Date.now();

    try {
      const messages: OpenAI.ChatCompletionMessageParam[] = [];

      if (request.system) {
        messages.push({ role: 'system', content: request.system });
      }

      for (const msg of request.messages) {
        if (msg.role === 'system' && !request.system) {
          messages.push({ role: 'system', content: msg.content });
        } else if (msg.role === 'user' || msg.role === 'assistant') {
          messages.push({ role: msg.role, content: msg.content });
        }
      }

      // o1/o3 계열은 system role + temperature 미지원
      const is_o_series = this.model.startsWith('o1') || this.model.startsWith('o3');
      const final_messages: OpenAI.ChatCompletionMessageParam[] = is_o_series
        ? messages.map((m) =>
            m.role === 'system'
              ? { role: 'user' as const, content: `[Instructions]\n${m.content as string}` }
              : m,
          )
        : messages;

      const request_params: OpenAI.ChatCompletionCreateParamsNonStreaming = {
        model: this.model,
        messages: final_messages,
        max_tokens: request.max_tokens ?? 8192,
      };

      if (!is_o_series) {
        request_params.temperature = request.temperature ?? 0.2;
      }

      const response = await this.client.chat.completions.create(request_params);

      const choice = response.choices[0];
      const input_tokens = response.usage?.prompt_tokens ?? 0;
      const output_tokens = response.usage?.completion_tokens ?? 0;

      return {
        content: choice.message.content ?? '',
        tool_uses: [],
        model: this.model,
        provider: 'openai',
        usage: {
          input_tokens,
          output_tokens,
          cost_usd: this.estimate_cost(input_tokens, output_tokens),
        },
        finish_reason: choice.finish_reason === 'length' ? 'max_tokens' : 'stop',
        latency_ms: Date.now() - start,
      };
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      throw new Error(`OpenAI API 호출 실패: ${message}`);
    }
  }

  get_provider_name(): LLMProvider {
    return 'openai';
  }

  get_model_name(): string {
    return this.model;
  }

  estimate_cost(input_tokens: number, output_tokens: number): number {
    const pricing = OPENAI_PRICING[this.model];
    if (!pricing) return 0;
    return (input_tokens * pricing.input + output_tokens * pricing.output) / 1_000_000;
  }
}
