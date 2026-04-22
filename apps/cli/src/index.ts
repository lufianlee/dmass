#!/usr/bin/env node
/* eslint-disable no-console */
import { Command } from 'commander';
import path from 'path';
import { detect_mode, active_agents_for_mode, ModeDetectionError } from './mode-router';
import { load_scope, create_inline_scope } from './scope-loader';
import { load_profile } from './profile-loader';
import { Orchestrator } from '../../orchestrator/src/orchestrator';
import {
  create_provider_configs_from_env,
  LLMClient,
  create_routing_from_env,
} from '../../agents/shared/llm-client';
import { create_logger } from '../../agents/shared/logger';
import type { ScanMode } from '../../agents/shared/types/common';
import type { ScopeConfig } from '../../agents/shared/types/scope';

const logger = create_logger('cli');

const program = new Command();

program
  .name('dmass')
  .description('DMASS v2.0 - Dual-Mode Autonomous Security Scanner')
  .version('2.0.0');

program
  .option('--url <url>', '블랙박스 타겟 URL')
  .option('--repo <path>', '화이트박스 소스 경로 또는 git URL')
  .option('--mode <mode>', 'auto|whitebox|blackbox|hybrid (기본: auto)')
  .option('--profile <profile>', 'quick|standard|deep|compliance (기본: standard)', 'standard')
  .option('--scope <file>', 'scope.yaml 경로')
  .option('--workspace <name>', '워크스페이스 이름')
  .option('--output <dir>', '결과 출력 디렉토리')
  .option('--max-budget <usd>', '최대 API 비용 (달러)', (v) => parseFloat(v), 30.0)
  .option('--dry-run', '실행 계획만 출력, 실제 실행 안함', false)
  .option('--no-exploit', '취약점 분석만, exploit 시도 안함')
  .option('--no-chain-synthesis', '체인 합성 스킵')
  .option('--simulate-only', 'mutation/race condition 등 파괴적 공격 시뮬레이션만 (실행 안함)', false)
  .option('--resume', '이전 워크스페이스 이어서 실행', false)
  .option('--burp', 'Burp Suite 프록시 연동 (127.0.0.1:8080)', false)
  .option('--oob', 'OOB 서버 시작 (blind 취약점 탐지용)', false)
  .option('--provider <p>', 'LLM 공급자: anthropic|openai|bedrock')
  .option('--model <m>', '사용할 모델명')
  .option('--list-providers', '사용 가능한 LLM 공급자 목록 출력')
  .option(
    '--insecure-tls',
    'LLM/스캔 대상 HTTPS 호출의 인증서 검증 비활성화 (dev/MITM 프록시 환경 전용, 프로덕션 금지)',
    false,
  )
  .option(
    '--tls-ca-bundle <path>',
    '추가 CA 번들 파일 경로 (사내 CA 인증서 등). --insecure-tls보다 우선 권장.',
  )
  .option('--verbose', '디버그 로그 출력', false)
  .action(async (options: CLIOptions) => {
    if (options.verbose) {
      process.env.DMASS_LOG_LEVEL = 'debug';
    }

    // TLS 옵션 반영: CLI 플래그 → 환경변수 (tls-config.ts가 읽는 표준 위치)
    if (options.insecureTls) {
      process.env.DMASS_TLS_INSECURE = 'true';
    }
    if (options.tlsCaBundle) {
      process.env.DMASS_TLS_CA_BUNDLE = options.tlsCaBundle;
    }

    if (options.listProviders) {
      list_providers();
      return;
    }

    try {
      await run_scan(options);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      logger.error({ message: '스캔 실패', error: msg });
      console.error(`\nERROR: ${msg}`);
      process.exit(1);
    }
  });

interface CLIOptions {
  url?: string;
  repo?: string;
  mode?: string;
  profile: string;
  scope?: string;
  workspace?: string;
  output?: string;
  maxBudget: number;
  dryRun: boolean;
  exploit: boolean; // --no-exploit 시 false
  chainSynthesis: boolean;
  simulateOnly: boolean;
  resume: boolean;
  burp: boolean;
  oob: boolean;
  provider?: string;
  model?: string;
  listProviders?: boolean;
  insecureTls: boolean;
  tlsCaBundle?: string;
  verbose: boolean;
}

function list_providers(): void {
  try {
    const configs = create_provider_configs_from_env();
    const routing = create_routing_from_env();
    const client = new LLMClient(configs, routing);
    const providers = client.list_available_providers();
    console.log('사용 가능한 LLM 공급자:');
    for (const p of providers) {
      console.log(`  - ${p}`);
    }
    console.log(`기본 공급자 (routing.default): ${routing.default}`);
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    console.error(`공급자 목록 조회 실패: ${msg}`);
    process.exit(1);
  }
}

async function run_scan(options: CLIOptions): Promise<void> {
  // 1. 모드 감지
  let mode: ScanMode;
  try {
    mode = detect_mode({
      repo_path: options.repo,
      url: options.url,
      explicit_mode: options.mode as ScanMode | undefined,
    });
  } catch (err) {
    if (err instanceof ModeDetectionError) {
      throw err;
    }
    throw err;
  }

  // 2. 공급자 오버라이드 환경변수 적용
  if (options.provider) {
    process.env.DMASS_LLM_PROVIDER = options.provider;
  }
  if (options.model) {
    // 공급자별로 다른 env 변수에 매핑
    const provider = options.provider ?? process.env.DMASS_LLM_PROVIDER ?? 'anthropic';
    const model_env: Record<string, string> = {
      anthropic: 'ANTHROPIC_MODEL',
      openai: 'OPENAI_MODEL',
      bedrock: 'BEDROCK_MODEL',
    };
    const key = model_env[provider];
    if (key) process.env[key] = options.model;
  }

  // 3. 스코프 로드 (scope.yaml 우선, 없으면 CLI 옵션으로 즉석 생성)
  let scope: ScopeConfig;
  if (options.scope) {
    scope = load_scope(options.scope);
  } else {
    scope = create_inline_scope({
      url: options.url,
      repo: options.repo,
      allow_mutations: false,
    });
  }

  if (options.simulateOnly) {
    scope.constraints.simulate_only = true;
  }

  // 4. 프로파일 적용 (max_rps, skip_flags 등)
  try {
    const profile = load_profile(options.profile);
    if (profile.settings.max_requests_per_second) {
      scope.constraints.max_requests_per_second = Math.min(
        scope.constraints.max_requests_per_second,
        profile.settings.max_requests_per_second,
      );
    }
    logger.info({
      message: '프로파일 적용',
      name: options.profile,
      categories: profile.settings.vulnerability_categories.length,
    });
  } catch (err) {
    logger.warn({
      message: '프로파일 로드 실패 (기본값 사용)',
      error: err instanceof Error ? err.message : String(err),
    });
  }

  // 5. Orchestrator 생성 및 실행
  const workspace_name =
    options.workspace ??
    `scan-${new Date().toISOString().replace(/[:.]/g, '-')}`;

  const orchestrator = new Orchestrator({
    mode,
    target: {
      url: options.url,
      repo_path: options.repo,
    },
    scope,
    workspace_name,
    workspace_root: options.output ?? undefined,
    profile: options.profile,
    skip_exploit: !options.exploit,
    skip_chain_synthesis: !options.chainSynthesis,
    max_budget_usd: options.maxBudget,
    dry_run: options.dryRun,
    use_burp_proxy: options.burp,
    resume: options.resume,
    start_oob_server: options.oob,
  });

  // Dry-run 시 활성 에이전트 목록 출력
  if (options.dryRun) {
    console.log('\n=== DMASS Dry Run 계획 ===');
    console.log(`모드: ${mode}`);
    console.log(`워크스페이스: ${workspace_name}`);
    console.log(`타겟: ${JSON.stringify({ url: options.url, repo: options.repo })}`);
    console.log(`프로파일: ${options.profile}`);
    console.log(`최대 비용: $${options.maxBudget}`);
    console.log(`활성 에이전트:`);
    for (const a of active_agents_for_mode(mode)) {
      console.log(`  - ${a}`);
    }
    console.log(`\n스코프:`);
    console.log(`  in_scope: ${scope.scope.in_scope.join(', ') || '(none)'}`);
    console.log(`  out_of_scope: ${scope.scope.out_of_scope.join(', ') || '(none)'}`);
    console.log(`  max_rps: ${scope.constraints.max_requests_per_second}`);
    console.log(`  allow_mutations: ${scope.constraints.allow_mutations}`);
    console.log();
  }

  const result = await orchestrator.run();

  // 요약
  if (!options.dryRun) {
    console.log('\n=== 스캔 요약 ===');
    console.log(`스캔 ID: ${result.scan_id}`);
    console.log(`최종 페이즈: ${result.phase}`);
    console.log(`실행 시간: ${result.execution_time_seconds.toFixed(1)}초`);
    console.log(`발견된 취약점: ${result.confirmed_findings.length}`);
    console.log(`체인 후보: ${result.chain_candidates.length}`);
    console.log(`API 비용: $${result.cost_tracking.total_usd.toFixed(4)}`);
    console.log(`워크스페이스: ${path.resolve(process.cwd(), 'workspaces', workspace_name)}`);
  }
}

program.parseAsync(process.argv).catch((err) => {
  const msg = err instanceof Error ? err.message : String(err);
  console.error(`CLI 오류: ${msg}`);
  process.exit(1);
});
