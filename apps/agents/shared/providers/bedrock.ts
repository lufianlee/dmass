import {
  BedrockRuntimeClient,
  ConverseCommand,
  type Message as BedrockMessage,
} from '@aws-sdk/client-bedrock-runtime';
import { fromEnv, fromIni } from '@aws-sdk/credential-providers';
import { NodeHttpHandler } from '@smithy/node-http-handler';
import { create_https_agent, get_tls_settings } from '../tls-config';

// @aws-sdk/types는 client-bedrock-runtime의 peerDep이지만 명시적 타입 선언으로 직접 의존 제거
type AwsCredentialIdentityProvider = ReturnType<typeof fromEnv>;
import type {
  ILLMProvider,
  LLMRequest,
  LLMResponse,
  LLMProvider,
  LLMProviderConfig,
  BedrockModel,
  ToolUse,
} from '../types/llm';

// Bedrock 모델별 가격 (USD per 1K tokens, 2026년 4월 기준).
// 크로스리전 추론 프로파일(us./eu./ap.) ID도 동일 가격으로 등록해 calculate_cost가
// 프리픽스 변형을 놓치지 않도록 한다.
const BEDROCK_PRICING: Record<string, { input: number; output: number }> = {
  // ── Claude 4.X 계열 (direct invocation) ──
  'anthropic.claude-sonnet-4-5-20250929-v1:0':      { input: 0.003,  output: 0.015  },
  'anthropic.claude-opus-4-1-20250805-v1:0':        { input: 0.015,  output: 0.075  },
  'anthropic.claude-sonnet-4-20250514-v1:0':        { input: 0.003,  output: 0.015  },
  'anthropic.claude-3-5-haiku-20241022-v1:0':       { input: 0.0008, output: 0.004  },
  'anthropic.claude-3-haiku-20240307-v1:0':         { input: 0.00025,output: 0.00125},
  // ── Claude 4.X 계열 (크로스리전 추론 프로파일) ──
  'us.anthropic.claude-sonnet-4-5-20250929-v1:0':   { input: 0.003,  output: 0.015  },
  'us.anthropic.claude-opus-4-1-20250805-v1:0':     { input: 0.015,  output: 0.075  },
  'us.anthropic.claude-sonnet-4-20250514-v1:0':     { input: 0.003,  output: 0.015  },
  'us.anthropic.claude-3-5-haiku-20241022-v1:0':    { input: 0.0008, output: 0.004  },
  'eu.anthropic.claude-sonnet-4-5-20250929-v1:0':   { input: 0.003,  output: 0.015  },
  'eu.anthropic.claude-3-5-haiku-20241022-v1:0':    { input: 0.0008, output: 0.004  },
  'ap.anthropic.claude-sonnet-4-5-20250929-v1:0':   { input: 0.003,  output: 0.015  },
  // ── 비-Anthropic 대안 ──
  'amazon.nova-pro-v1:0':                           { input: 0.0008, output: 0.0032 },
  'amazon.nova-lite-v1:0':                          { input: 0.00006,output: 0.00024},
  'amazon.nova-micro-v1:0':                         { input: 0.000035,output: 0.00014},
  'meta.llama3-70b-instruct-v1:0':                  { input: 0.00099,output: 0.00099},
  'meta.llama3-1-70b-instruct-v1:0':                { input: 0.00099,output: 0.00099},
};

export class BedrockProvider implements ILLMProvider {
  private client: BedrockRuntimeClient;
  private model: BedrockModel;

  constructor(config: LLMProviderConfig) {
    const region = config.aws_region ?? process.env.AWS_REGION ?? 'us-east-1';

    // 자격증명 우선순위:
    // 1. AWS_BEARER_TOKEN_BEDROCK (API 키 방식) - SDK가 자동 감지
    //    이 경우 명시적 credentials 설정을 생략하고 SDK 기본 체인에 위임
    // 2. 명시적 access key + secret
    // 3. aws_profile (IAM 역할)
    // 4. 환경변수 (fromEnv)
    const has_bearer_token = !!process.env.AWS_BEARER_TOKEN_BEDROCK;

    // TLS 설정: insecure 모드 또는 커스텀 CA bundle이 지정된 경우
    // 기본 NodeHttp2Handler 대신 NodeHttpHandler(HTTP/1.1)로 전환해
    // https.Agent의 rejectUnauthorized / ca 옵션을 주입할 수 있게 한다.
    const tls = get_tls_settings();
    const needs_custom_agent = tls.insecure || !!tls.ca_bundle_pem;
    const request_timeout = config.timeout_ms ?? 120_000;

    const client_options: {
      region: string;
      credentials?:
        | { accessKeyId: string; secretAccessKey: string; sessionToken?: string }
        | AwsCredentialIdentityProvider;
      requestHandler?: NodeHttpHandler | { requestTimeout: number };
    } = {
      region,
      requestHandler: needs_custom_agent
        ? new NodeHttpHandler({
            httpsAgent: create_https_agent({ timeout_ms: request_timeout }),
            requestTimeout: request_timeout,
            connectionTimeout: Math.min(request_timeout, 10_000),
          })
        : { requestTimeout: request_timeout },
    };

    if (has_bearer_token) {
      // SDK가 AWS_BEARER_TOKEN_BEDROCK 자동 감지 - credentials 명시 안 함
    } else if (config.aws_access_key_id && config.aws_secret_access_key) {
      client_options.credentials = {
        accessKeyId: config.aws_access_key_id,
        secretAccessKey: config.aws_secret_access_key,
        ...(config.aws_session_token ? { sessionToken: config.aws_session_token } : {}),
      };
    } else if (config.aws_profile) {
      client_options.credentials = fromIni({ profile: config.aws_profile });
    } else {
      client_options.credentials = fromEnv();
    }

    this.client = new BedrockRuntimeClient(client_options);

    // 크로스리전 추론 프로파일: 모델 ID에 리전 프리픽스 추가
    // 예: us.anthropic.claude-sonnet-4-5-20250929-v1:0
    // 이미 region prefix(us./eu./ap.)가 포함된 ID면 중복 부착 방지.
    const base_model =
      config.bedrock_model ?? 'anthropic.claude-sonnet-4-5-20250929-v1:0';
    const has_region_prefix = /^(us|eu|ap|apac)\./.test(base_model);
    if (config.bedrock_cross_region_inference && !has_region_prefix) {
      const region_prefix = region.split('-')[0];
      this.model = `${region_prefix}.${base_model}` as BedrockModel;
    } else {
      this.model = base_model;
    }
  }

  async complete(request: LLMRequest): Promise<LLMResponse> {
    const start = Date.now();

    try {
      const system_content =
        request.system ??
        request.messages.find((m) => m.role === 'system')?.content;

      // messages 변환: tool_use/tool_result 블록 포함
      const converse_messages: BedrockMessage[] = [];
      for (const m of request.messages) {
        if (m.role === 'system') continue;

        const content_blocks: Array<Record<string, unknown>> = [];

        if (m.role === 'assistant' && m.tool_uses && m.tool_uses.length > 0) {
          if (m.content) content_blocks.push({ text: m.content });
          for (const tu of m.tool_uses) {
            content_blocks.push({
              toolUse: {
                toolUseId: tu.id,
                name: tu.name,
                input: tu.input,
              },
            });
          }
        } else if (m.role === 'user' && m.tool_results && m.tool_results.length > 0) {
          for (const tr of m.tool_results) {
            content_blocks.push({
              toolResult: {
                toolUseId: tr.tool_use_id,
                content: [{ text: tr.content }],
                ...(tr.is_error ? { status: 'error' } : {}),
              },
            });
          }
          if (m.content) content_blocks.push({ text: m.content });
        } else {
          content_blocks.push({ text: m.content });
        }

        converse_messages.push({
          role: m.role as 'user' | 'assistant',
          content: content_blocks as unknown as BedrockMessage['content'],
        });
      }

      // toolConfig 구성 (AWS SDK discriminated union 때문에 unknown 경유)
      const tool_config = request.tools && request.tools.length > 0
        ? ({
            tools: request.tools.map((t) => ({
              toolSpec: {
                name: t.name,
                description: t.description,
                inputSchema: { json: t.input_schema as unknown as Record<string, unknown> },
              },
            })),
          } as unknown)
        : undefined;

      const command = new ConverseCommand({
        modelId: this.model,
        messages: converse_messages,
        ...(system_content ? { system: [{ text: system_content }] } : {}),
        inferenceConfig: {
          maxTokens: request.max_tokens ?? 8192,
          temperature: request.temperature ?? 0.2,
        },
        ...(tool_config ? { toolConfig: tool_config as ConstructorParameters<typeof ConverseCommand>[0]['toolConfig'] } : {}),
      });

      const response = await this.client.send(command);

      // 응답에서 text + toolUse 추출
      let content = '';
      const tool_uses: ToolUse[] = [];
      const blocks = response.output?.message?.content ?? [];
      for (const b of blocks) {
        if (b.text) {
          content += b.text;
        }
        if (b.toolUse) {
          tool_uses.push({
            id: b.toolUse.toolUseId ?? '',
            name: b.toolUse.name ?? '',
            input: (b.toolUse.input as Record<string, unknown>) ?? {},
          });
        }
      }

      const input_tokens = response.usage?.inputTokens ?? 0;
      const output_tokens = response.usage?.outputTokens ?? 0;

      const finish_reason: LLMResponse['finish_reason'] =
        response.stopReason === 'tool_use'
          ? 'tool_use'
          : response.stopReason === 'max_tokens'
          ? 'max_tokens'
          : 'stop';

      return {
        content,
        tool_uses,
        model: this.model,
        provider: 'bedrock',
        usage: {
          input_tokens,
          output_tokens,
          cost_usd: this.estimate_cost(input_tokens, output_tokens),
        },
        finish_reason,
        latency_ms: Date.now() - start,
      };
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      throw new Error(`Bedrock API 호출 실패: ${message}`);
    }
  }

  get_provider_name(): LLMProvider {
    return 'bedrock';
  }

  get_model_name(): string {
    return this.model;
  }

  estimate_cost(input_tokens: number, output_tokens: number): number {
    // 크로스리전 접두어 제거 후 가격표 조회
    const base_id = this.model.replace(/^(us|eu|ap)\./, '');
    const pricing = BEDROCK_PRICING[base_id];
    if (!pricing) return 0;
    return (input_tokens * pricing.input + output_tokens * pricing.output) / 1000;
  }
}
