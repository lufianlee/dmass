import pRetry from 'p-retry';
import { AnthropicProvider } from './providers/anthropic';
import { OpenAIProvider } from './providers/openai';
import { BedrockProvider } from './providers/bedrock';
import type {
  ILLMProvider,
  LLMRequest,
  LLMResponse,
  LLMProvider,
  LLMProviderConfig,
  AgentProviderRouting,
  CostTracking,
  AnthropicModel,
  OpenAIModel,
  BedrockModel,
} from './types/llm';
import { create_logger } from './logger';

const logger = create_logger('llm-client');

// 프롬프트 길이 상한 (대략적인 토큰 추정 기반)
const DEFAULT_MAX_PROMPT_CHARS = 400_000; // ~100k tokens 상한
const DEFAULT_BUDGET_WARN_RATIO = 0.8;

export interface LLMClientOptions {
  max_budget_usd?: number;
  warn_ratio?: number;
  max_prompt_chars?: number;
  max_retries?: number;
}

export class LLMClient {
  private providers: Map<LLMProvider, ILLMProvider> = new Map();
  private routing: AgentProviderRouting;
  private cost_tracking: CostTracking = {
    total_usd: 0,
    by_provider: { anthropic: 0, openai: 0, bedrock: 0 },
    by_agent: {},
    token_usage: { input_tokens: 0, output_tokens: 0 },
    failed_request_tokens: { input_tokens: 0, output_tokens: 0 },
  };
  private max_budget_usd: number;
  private warn_ratio: number;
  private max_prompt_chars: number;
  private max_retries: number;
  private warned_at_ratio = false;

  constructor(
    configs: LLMProviderConfig[],
    routing: AgentProviderRouting,
    options: LLMClientOptions = {},
  ) {
    this.routing = routing;
    this.max_budget_usd = options.max_budget_usd ?? 30;
    this.warn_ratio = options.warn_ratio ?? DEFAULT_BUDGET_WARN_RATIO;
    this.max_prompt_chars = options.max_prompt_chars ?? DEFAULT_MAX_PROMPT_CHARS;
    this.max_retries = options.max_retries ?? 3;

    for (const config of configs) {
      try {
        switch (config.provider) {
          case 'anthropic':
            this.providers.set('anthropic', new AnthropicProvider(config));
            break;
          case 'openai':
            this.providers.set('openai', new OpenAIProvider(config));
            break;
          case 'bedrock':
            this.providers.set('bedrock', new BedrockProvider(config));
            break;
        }
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        logger.warn({ message: `공급자 ${config.provider} 초기화 실패, 건너뜀`, error: msg });
      }
    }

    if (this.providers.size === 0) {
      throw new Error('최소 하나의 LLM 공급자를 설정해야 합니다');
    }
  }

  // 에이전트명으로 사용할 공급자 자동 선택
  private resolve_provider(agent_name: string): ILLMProvider {
    const routing_key = agent_name as keyof AgentProviderRouting;
    const provider_key: LLMProvider =
      (this.routing[routing_key] as LLMProvider | undefined) ??
      this.routing.default;

    const provider = this.providers.get(provider_key);
    if (provider) return provider;

    // fallback: 설정된 공급자 중 첫 번째
    const [fallback_name, fallback] = this.providers.entries().next().value as [
      LLMProvider,
      ILLMProvider,
    ];
    logger.warn({
      message: `공급자 ${provider_key} 미설정, ${fallback_name}로 fallback`,
      agent: agent_name,
    });
    return fallback;
  }

  // 프롬프트 크기 검증
  private validate_request(request: LLMRequest): void {
    const total_chars =
      (request.system?.length ?? 0) +
      request.messages.reduce((sum, m) => sum + m.content.length, 0);

    if (total_chars > this.max_prompt_chars) {
      throw new Error(
        `프롬프트 길이(${total_chars}자)가 한도(${this.max_prompt_chars}자)를 초과했습니다. ` +
          `컨텍스트 압축이 필요합니다.`,
      );
    }
  }

  // 예산 체크 + 경고
  private check_budget(): void {
    if (this.cost_tracking.total_usd >= this.max_budget_usd) {
      throw new Error(
        `예산 초과: $${this.cost_tracking.total_usd.toFixed(
          4,
        )} / $${this.max_budget_usd}. 스캔이 중단됩니다.`,
      );
    }

    const ratio = this.cost_tracking.total_usd / this.max_budget_usd;
    if (ratio >= this.warn_ratio && !this.warned_at_ratio) {
      this.warned_at_ratio = true;
      logger.warn({
        message: `비용 경고: 예산의 ${(ratio * 100).toFixed(1)}% 사용`,
        used_usd: this.cost_tracking.total_usd.toFixed(4),
        limit_usd: this.max_budget_usd,
      });
    }
  }

  async complete(request: LLMRequest, agent_name: string): Promise<LLMResponse> {
    this.validate_request(request);
    this.check_budget();

    const provider = this.resolve_provider(agent_name);

    // 재시도 로직 + 실패한 요청 토큰 회계
    const response = await pRetry(
      async () => {
        try {
          return await provider.complete(request);
        } catch (err) {
          // 재시도 전 실패 토큰 추정 (rate-limit 시 이미 소비된 토큰 존재)
          // 실패한 호출에서 실제 토큰 사용량은 알 수 없으므로 프롬프트 길이 기반 추정
          const estimated_input = Math.ceil(
            ((request.system?.length ?? 0) +
              request.messages.reduce((s, m) => s + m.content.length, 0)) /
              4,
          );
          this.cost_tracking.failed_request_tokens.input_tokens += estimated_input;
          throw err;
        }
      },
      {
        retries: this.max_retries,
        minTimeout: 1000,
        maxTimeout: 30_000,
        factor: 2,
        onFailedAttempt: (error) => {
          logger.warn({
            message: `LLM 호출 실패 (재시도 ${error.attemptNumber}/${this.max_retries + 1})`,
            agent: agent_name,
            provider: provider.get_provider_name(),
            error: error.message,
          });
        },
      },
    );

    // 성공한 요청의 비용 추적 업데이트
    this.cost_tracking.total_usd += response.usage.cost_usd;
    this.cost_tracking.by_provider[response.provider] += response.usage.cost_usd;
    this.cost_tracking.by_agent[agent_name] =
      (this.cost_tracking.by_agent[agent_name] ?? 0) + response.usage.cost_usd;
    this.cost_tracking.token_usage.input_tokens += response.usage.input_tokens;
    this.cost_tracking.token_usage.output_tokens += response.usage.output_tokens;

    logger.info({
      message: 'LLM 호출 완료',
      agent: agent_name,
      provider: response.provider,
      model: response.model,
      input_tokens: response.usage.input_tokens,
      output_tokens: response.usage.output_tokens,
      cost_usd: response.usage.cost_usd.toFixed(6),
      latency_ms: response.latency_ms,
      total_cost_usd: this.cost_tracking.total_usd.toFixed(4),
    });

    this.check_budget();
    return response;
  }

  get_cost_summary(): CostTracking {
    return {
      total_usd: this.cost_tracking.total_usd,
      by_provider: { ...this.cost_tracking.by_provider },
      by_agent: { ...this.cost_tracking.by_agent },
      token_usage: { ...this.cost_tracking.token_usage },
      failed_request_tokens: { ...this.cost_tracking.failed_request_tokens },
    };
  }

  get_budget_limit(): number {
    return this.max_budget_usd;
  }

  list_available_providers(): LLMProvider[] {
    return Array.from(this.providers.keys());
  }
}

// ── 환경변수에서 자동 설정 생성 ──────────────────────────────
export function create_provider_configs_from_env(): LLMProviderConfig[] {
  const configs: LLMProviderConfig[] = [];

  if (process.env.ANTHROPIC_API_KEY) {
    configs.push({
      provider: 'anthropic',
      anthropic_api_key: process.env.ANTHROPIC_API_KEY,
      anthropic_model:
        (process.env.ANTHROPIC_MODEL as AnthropicModel | undefined) ??
        'claude-sonnet-4-6',
    });
  }

  if (process.env.OPENAI_API_KEY) {
    configs.push({
      provider: 'openai',
      openai_api_key: process.env.OPENAI_API_KEY,
      openai_model:
        (process.env.OPENAI_MODEL as OpenAIModel | undefined) ?? 'gpt-4o',
      openai_base_url: process.env.OPENAI_BASE_URL,
    });
  }

  if (
    process.env.AWS_BEARER_TOKEN_BEDROCK ||
    process.env.AWS_ACCESS_KEY_ID ||
    process.env.AWS_PROFILE ||
    process.env.AWS_ROLE_ARN
  ) {
    configs.push({
      provider: 'bedrock',
      aws_access_key_id: process.env.AWS_ACCESS_KEY_ID,
      aws_secret_access_key: process.env.AWS_SECRET_ACCESS_KEY,
      aws_session_token: process.env.AWS_SESSION_TOKEN,
      aws_region: process.env.AWS_REGION ?? 'us-east-1',
      aws_profile: process.env.AWS_PROFILE,
      bedrock_model:
        (process.env.BEDROCK_MODEL as BedrockModel | undefined) ??
        // Bedrock에서 확인된 최신 Claude Sonnet 계열.
        // 크로스리전 추론 프로파일 사용 시 BEDROCK_CROSS_REGION=true 로 prefix 자동 부착.
        'anthropic.claude-sonnet-4-5-20250929-v1:0',
      bedrock_cross_region_inference: process.env.BEDROCK_CROSS_REGION === 'true',
    });
  }

  if (configs.length === 0) {
    throw new Error(
      '사용 가능한 LLM 공급자가 없습니다.\n' +
        'ANTHROPIC_API_KEY, OPENAI_API_KEY, 또는 AWS 자격증명을 설정하세요.',
    );
  }

  return configs;
}

export function create_routing_from_env(): AgentProviderRouting {
  const default_provider =
    (process.env.DMASS_LLM_PROVIDER as LLMProvider | undefined) ?? 'anthropic';

  const coerce = (v: string | undefined): LLMProvider | undefined =>
    v === 'anthropic' || v === 'openai' || v === 'bedrock' ? v : undefined;

  return {
    recon_static: coerce(process.env.DMASS_PROVIDER_RECON_STATIC),
    recon_dynamic: coerce(process.env.DMASS_PROVIDER_RECON_DYNAMIC),
    vuln_analysis: coerce(process.env.DMASS_PROVIDER_VULN),
    exploit_engine: coerce(process.env.DMASS_PROVIDER_EXPLOIT),
    chain_synthesizer: coerce(process.env.DMASS_PROVIDER_CHAIN),
    metacog: coerce(process.env.DMASS_PROVIDER_METACOG),
    reporter: coerce(process.env.DMASS_PROVIDER_REPORTER),
    default: default_provider,
  };
}
