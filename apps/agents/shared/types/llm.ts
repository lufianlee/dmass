// ── LLM 공급자 정의 ───────────────────────────────────────
export type LLMProvider = 'anthropic' | 'openai' | 'bedrock';

// 실제로 존재하는 Anthropic 모델 ID
// 최신 권장: Claude 4.X 계열 (Opus 4.7 / Sonnet 4.6 / Haiku 4.5)
// Legacy (3.5 계열)은 deprecation 경로에 있으므로 신규 구성에서는 피할 것.
export type AnthropicModel =
  | 'claude-opus-4-7'
  | 'claude-sonnet-4-6'
  | 'claude-haiku-4-5-20251001'
  // ── legacy (하위호환 fallback용, 신규 추가 금지) ──
  | 'claude-3-5-sonnet-20241022'
  | 'claude-3-5-haiku-20241022';

export type OpenAIModel =
  | 'gpt-4o'
  | 'gpt-4o-mini'
  | 'o1-preview'
  | 'o1-mini'
  | 'o3-mini';

// Bedrock 모델 ID는 리전별 inference profile 접두어(us/eu/ap)가 자주 붙고
// AWS가 계속 추가·deprecate하므로 literal union으로 고정하지 않고 string으로 허용.
// 대표 실존 모델은 아래 상수에 등록해 autocomplete/가격 조회 지원.
export type BedrockModel = string;

// 크로스리전 추론 프로파일(권장) 순서대로 정렬. 첫 항목이 최신 Claude Sonnet.
// Claude 4.X 계열의 Bedrock 정식 출시 ID는 AWS 공식 발표를 따르며, 여기에는
// 현재까지 확인된 실존 ID만 등록한다. 신규 ID가 승인되면 리스트 상단에 추가.
export const BEDROCK_KNOWN_MODELS = [
  // ── Claude 4.X 계열 크로스리전 추론 프로파일 ──
  'us.anthropic.claude-sonnet-4-5-20250929-v1:0',   // 최신 Sonnet (Bedrock 기준)
  'us.anthropic.claude-opus-4-1-20250805-v1:0',     // Opus
  'us.anthropic.claude-sonnet-4-20250514-v1:0',     // 이전 Sonnet
  'us.anthropic.claude-3-5-haiku-20241022-v1:0',    // Haiku (저비용)
  // ── 직접 invocation (리전 프리픽스 없음) ──
  'anthropic.claude-sonnet-4-5-20250929-v1:0',
  'anthropic.claude-opus-4-1-20250805-v1:0',
  'anthropic.claude-sonnet-4-20250514-v1:0',
  'anthropic.claude-3-5-haiku-20241022-v1:0',
  'anthropic.claude-3-haiku-20240307-v1:0',         // legacy 저비용 fallback
  // ── 비-Anthropic 대안 ──
  'amazon.nova-pro-v1:0',
  'amazon.nova-lite-v1:0',
  'amazon.nova-micro-v1:0',
  'meta.llama3-70b-instruct-v1:0',
  'meta.llama3-1-70b-instruct-v1:0',
] as const;

export type LLMModel = AnthropicModel | OpenAIModel | BedrockModel;

export interface LLMProviderConfig {
  provider: LLMProvider;
  // Anthropic
  anthropic_api_key?: string;
  anthropic_model?: AnthropicModel;
  // OpenAI
  openai_api_key?: string;
  openai_model?: OpenAIModel;
  openai_base_url?: string;
  // Bedrock
  aws_access_key_id?: string;
  aws_secret_access_key?: string;
  aws_session_token?: string;
  aws_region?: string;
  aws_profile?: string;
  bedrock_model?: BedrockModel;
  bedrock_cross_region_inference?: boolean;
  // 공통
  max_tokens?: number;
  temperature?: number;
  timeout_ms?: number;
  max_retries?: number;
}

// ── 에이전트별 공급자 라우팅 ──────────────────────────────
export interface AgentProviderRouting {
  recon_static?: LLMProvider;
  recon_dynamic?: LLMProvider;
  vuln_analysis?: LLMProvider;
  exploit_engine?: LLMProvider;
  chain_synthesizer?: LLMProvider;
  metacog?: LLMProvider;
  reporter?: LLMProvider;
  default: LLMProvider;
}

// ── 비용 추적 ──────────────────────────────────────────────
export interface CostTracking {
  total_usd: number;
  by_provider: Record<LLMProvider, number>;
  by_agent: Record<string, number>;
  token_usage: {
    input_tokens: number;
    output_tokens: number;
  };
  failed_request_tokens: {
    input_tokens: number;
    output_tokens: number;
  };
}

// ── Tool Use 타입 ─────────────────────────────────────────
export interface ToolSchema {
  name: string;
  description: string;
  input_schema: {
    type: 'object';
    properties: Record<string, unknown>;
    required?: string[];
  };
}

export interface ToolUse {
  id: string;
  name: string;
  input: Record<string, unknown>;
}

export interface ToolResult {
  tool_use_id: string;
  content: string;
  is_error?: boolean;
}

// ── LLM 요청/응답 ──────────────────────────────────────────
export interface LLMMessage {
  role: 'system' | 'user' | 'assistant';
  content: string;
  tool_uses?: ToolUse[];
  tool_results?: ToolResult[];
}

export interface LLMRequest {
  messages: LLMMessage[];
  max_tokens?: number;
  temperature?: number;
  system?: string;
  tools?: ToolSchema[];
}

export interface LLMResponse {
  content: string;
  tool_uses: ToolUse[];
  model: string;
  provider: LLMProvider;
  usage: {
    input_tokens: number;
    output_tokens: number;
    cost_usd: number;
  };
  finish_reason: 'stop' | 'max_tokens' | 'tool_use' | 'error';
  latency_ms: number;
}

export interface ILLMProvider {
  complete(request: LLMRequest): Promise<LLMResponse>;
  get_provider_name(): LLMProvider;
  get_model_name(): string;
  estimate_cost(input_tokens: number, output_tokens: number): number;
}
