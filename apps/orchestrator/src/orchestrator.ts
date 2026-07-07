import { v4 as uuid } from 'uuid';
import path from 'path';
import { TaskTree } from './task-tree';
import { StateMachine } from './state-machine';
import { ContextManager } from './context-manager';
import { CheckpointManager } from './checkpoint';
import { AgentSpawner, type AgentDependencies } from './agent-spawner';
import { Workspace } from '../../cli/src/workspace';
import { ScopeGuard } from '../../cli/src/scope-guard';
import { LLMClient, create_provider_configs_from_env, create_routing_from_env } from '../../agents/shared/llm-client';
import { RequestCoordinator } from '../../agents/shared/request-coordinator';
import { SessionStore } from '../../agents/shared/session-store';
import { PromptManager } from '../../agents/shared/prompt-manager';
import { InjectionProbe } from '../../agents/shared/injection-probe';
import { OOBServer } from '../../../tools/oob-server';
import { create_logger } from '../../agents/shared/logger';
import { now_iso } from '../../agents/shared/utils';
import type { ScanMode, ScanPhase, Finding, HttpRequest, TargetConfig } from '../../agents/shared/types/common';
import type { ScanState, ScanInterruption, CompressedState } from '../../agents/shared/types/scan-state';
import type { ScopeConfig } from '../../agents/shared/types/scope';
import { ReconDynamicAgent, type ReconDynamicResult } from '../../agents/recon-dynamic';
import { ReconStaticAgent } from '../../agents/recon-static';
import { LLMDrivenInjectionAgent, type InjectionTarget as LLMInjectionTarget } from '../../agents/vuln-injection/llm-index';
import { LLMDrivenAuthzAgent, type AuthzTarget as LLMAuthzTarget } from '../../agents/vuln-authz/llm-index';
import { LLMDrivenSSRFAgent, type SSRFTarget as LLMSSRFTarget } from '../../agents/vuln-ssrf/llm-index';
import { LLMDrivenXSSAgent, type XSSTarget as LLMXSSTarget } from '../../agents/vuln-xss/llm-index';
import { VulnMiscAgent, type MiscTarget } from '../../agents/vuln-misc';
import { VulnCacheAgent, type CacheTarget } from '../../agents/vuln-cache';
import { ChainSynthesizerAgent } from '../../agents/chain-synthesizer';
import { MetacogAgent } from '../../agents/metacog';
import { ReporterAgent } from '../../agents/reporter';
import type { AgentOutput } from '../../agents/shared/types/common';

const logger = create_logger('orchestrator');

export interface OrchestratorOptions {
  mode: ScanMode;
  target: TargetConfig;
  scope: ScopeConfig;
  workspace_name: string;
  workspace_root?: string;
  profile?: string;
  skip_exploit?: boolean;
  skip_chain_synthesis?: boolean;
  max_budget_usd?: number;
  dry_run?: boolean;
  use_burp_proxy?: boolean;
  resume?: boolean;
  prompts_root?: string;
  start_oob_server?: boolean;
}

export class Orchestrator {
  private state: ScanState;
  private task_tree: TaskTree;
  private state_machine: StateMachine;
  private context_manager: ContextManager;
  private checkpoint: CheckpointManager;
  private spawner: AgentSpawner;
  private llm: LLMClient;
  private coordinator: RequestCoordinator;
  private scope_guard: ScopeGuard;
  private session_store: SessionStore;
  private prompt_manager: PromptManager;
  private injection_probe: InjectionProbe;
  private oob_server: OOBServer | null = null;
  private workspace: Workspace;
  private started_at: number = Date.now();

  constructor(private opts: OrchestratorOptions) {
    this.workspace = Workspace.resolve(opts.workspace_name, opts.workspace_root);
    this.workspace.ensure_exists();

    this.scope_guard = new ScopeGuard(opts.scope);
    this.session_store = new SessionStore(this.workspace.path);
    this.prompt_manager = new PromptManager(
      opts.prompts_root ?? path.join(process.cwd(), 'prompts'),
    );
    this.injection_probe = new InjectionProbe();

    // LLM 클라이언트
    const llm_configs = create_provider_configs_from_env();
    const routing = create_routing_from_env();
    this.llm = new LLMClient(llm_configs, routing, {
      max_budget_usd: opts.max_budget_usd,
    });

    // Request Coordinator
    this.coordinator = new RequestCoordinator(
      this.scope_guard,
      { on_interruption: this.handle_interruption.bind(this) },
      { use_burp_proxy: opts.use_burp_proxy },
    );

    // Task Tree + 상태 머신
    this.task_tree = new TaskTree();
    this.state_machine = new StateMachine({
      skip_exploit: opts.skip_exploit,
      skip_chain_synthesis: opts.skip_chain_synthesis,
    });
    this.context_manager = new ContextManager();
    this.checkpoint = new CheckpointManager(this.workspace);

    // 초기 상태 구성 (또는 resume)
    if (opts.resume) {
      const restored = this.checkpoint['workspace'].read_state<ScanState>();
      if (restored) {
        this.state = restored;
        this.state_machine.set_phase(restored.phase);
        logger.info({ message: '워크스페이스 재개', name: opts.workspace_name, phase: restored.phase });
      } else {
        logger.warn({
          message: 'resume 요청되었으나 저장된 상태 없음. 새 스캔으로 시작.',
        });
        this.state = this.build_initial_state();
      }
    } else {
      this.state = this.build_initial_state();
    }

    // Agent Spawner
    this.spawner = new AgentSpawner(this.build_agent_deps());
  }

  private build_initial_state(): ScanState {
    const configs = create_provider_configs_from_env();
    return {
      scan_id: uuid(),
      mode: this.opts.mode,
      target: this.opts.target,
      phase: 'INIT',
      task_tree: this.task_tree.get_root(),
      context_budget_used: 0,
      execution_time_seconds: 0,
      checkpoint_count: 0,
      session_cookies: { cookies: [] },
      confirmed_findings: [],
      chain_candidates: [],
      llm_provider: configs[0],
      agent_routing: create_routing_from_env(),
      cost_tracking: this.llm.get_cost_summary(),
      started_at: now_iso(),
      last_checkpoint: now_iso(),
    };
  }

  private build_agent_deps(): AgentDependencies {
    return {
      llm: this.llm,
      coordinator: this.coordinator,
      scope_guard: this.scope_guard,
      session_store: this.session_store,
      prompt_manager: this.prompt_manager,
      injection_probe: this.injection_probe,
      oob_server: this.oob_server,
      workspace_path: this.workspace.path,
    };
  }

  async run(): Promise<ScanState> {
    this.started_at = Date.now();

    if (this.opts.dry_run) {
      return this.dry_run_summary();
    }

    // OOB 서버 시작 (선택)
    if (this.opts.start_oob_server) {
      try {
        this.oob_server = OOBServer.from_env();
        await this.oob_server.start();
        this.spawner = new AgentSpawner(this.build_agent_deps());
      } catch (err) {
        logger.warn({
          message: 'OOB 서버 시작 실패 (비활성 상태로 계속)',
          error: err instanceof Error ? err.message : String(err),
        });
        this.oob_server = null;
      }
    }

    try {
      await this.run_phases();
    } finally {
      // 종료 처리
      await this.finalize();
    }

    return this.state;
  }

  /**
   * 페이즈 루프.
   * 실제 에이전트 구현체는 Phase 4 이후에서 주입됨.
   * 현재는 상태 머신 + 체크포인트 + 비용 추적만 검증.
   */
  private async run_phases(): Promise<void> {
    let safety_counter = 0;
    const MAX_TRANSITIONS = 20;

    while (!this.state_machine.is_done() && safety_counter++ < MAX_TRANSITIONS) {
      const current = this.state_machine.phase;
      logger.info({ message: '페이즈 시작', phase: current });

      try {
        await this.execute_phase(current);
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        logger.error({ message: '페이즈 실행 실패', phase: current, error: msg });
      }

      // 상태 갱신
      this.state.phase = this.state_machine.phase;
      this.state.task_tree = this.task_tree.get_root();
      this.state.cost_tracking = this.llm.get_cost_summary();
      this.state.execution_time_seconds = (Date.now() - this.started_at) / 1000;

      // 체크포인트 저장
      await this.checkpoint.save(this.state);

      // 페이즈 전이
      this.state_machine.advance(this.state.confirmed_findings);
    }

    logger.info({
      message: '스캔 완료',
      phase: this.state_machine.phase,
      findings: this.state.confirmed_findings.length,
      duration_sec: this.state.execution_time_seconds,
    });
  }

  private recon_result: ReconDynamicResult | null = null;

  private async execute_phase(phase: ScanPhase): Promise<void> {
    const ctx: CompressedState = {
      scan_id: this.state.scan_id,
      phase,
      task_tree_summary: this.task_tree.summarize(),
      finding_summary: '',
      current_objective: `${phase} 단계`,
      tokens_estimate: 0,
    };

    switch (phase) {
      case 'INIT':
        this.task_tree.update_node(this.task_tree.get_root().id, {
          status: 'confirmed',
          description: `DMASS 스캔: mode=${this.opts.mode}, target=${JSON.stringify(this.opts.target)}`,
        });
        break;

      case 'RECON': {
        const outputs: AgentOutput[] = [];

        if (this.opts.mode === 'whitebox' || this.opts.mode === 'hybrid') {
          if (this.opts.target.repo_path) {
            const agent = new ReconStaticAgent(this.opts.target.repo_path);
            const output = await this.spawner.spawn(agent, ctx);
            outputs.push(output);
          }
        }

        if (this.opts.mode === 'blackbox' || this.opts.mode === 'hybrid') {
          if (this.opts.target.url) {
            const agent = new ReconDynamicAgent(this.opts.target.url);
            const output = await this.spawner.spawn(agent, ctx);
            outputs.push(output);
            this.recon_result = agent.result;
          }
        }

        this.absorb_findings(outputs);
        break;
      }

      case 'ANALYSIS': {
        const outputs: AgentOutput[] = [];

        // Recon 결과에서 테스트 타겟 구성 → LLM-주도 에이전트로 전달
        const target_url = this.opts.target.url;
        if (target_url && this.recon_result) {
          const waf_vendor = this.recon_result.waf.vendor;

          // 인젝션: LLM이 SQLi/NoSQLi/SSTI/CMDi/XXE/HTTP Smuggling/GraphQL 모두 진단
          const inj_targets = this.build_llm_injection_targets(target_url, this.recon_result);
          const injection = new LLMDrivenInjectionAgent(inj_targets, waf_vendor);
          outputs.push(await this.spawner.spawn(injection, ctx, 180_000));

          // 인가: IDOR/BFLA/Mass Assignment/Path Traversal
          const authz_targets = this.build_llm_authz_targets(target_url, this.recon_result);
          if (authz_targets.length > 0) {
            const authz = new LLMDrivenAuthzAgent(authz_targets);
            outputs.push(await this.spawner.spawn(authz, ctx, 180_000));
          }

          // SSRF: Direct + Blind + Cloud Metadata
          const ssrf_targets = this.build_llm_ssrf_targets(target_url, this.recon_result);
          if (ssrf_targets.length > 0) {
            const ssrf = new LLMDrivenSSRFAgent(ssrf_targets);
            outputs.push(await this.spawner.spawn(ssrf, ctx, 180_000));
          }

          // XSS: Reflected/Stored/DOM (컨텍스트별)
          const xss_targets = this.build_llm_xss_targets(target_url, this.recon_result);
          if (xss_targets.length > 0) {
            const xss = new LLMDrivenXSSAgent(xss_targets, waf_vendor);
            outputs.push(await this.spawner.spawn(xss, ctx, 180_000));
          }

          // Misc (결정론): CORS, Clickjacking, Host Header - LLM 비용 절약
          const misc_targets: MiscTarget[] = [
            {
              request: { method: 'GET', url: target_url, headers: {} },
              check_clickjacking: true,
              check_cors: true,
              check_host_header: true,
              check_backup_files: false,
            },
          ];
          const misc = new VulnMiscAgent(misc_targets);
          outputs.push(await this.spawner.spawn(misc, ctx));

          // 캐시 공격(결정론): Web Cache Deception / unkeyed 헤더 포이즈닝 / Next.js CVE-2025-49826.
          // recon 엔드포인트 + 루트를 대상으로 GET 비파괴 프로빙.
          const cache_urls = new Set<string>([target_url]);
          for (const ep of this.recon_result.endpoints.slice(0, 5)) cache_urls.add(ep.url);
          const cache_targets: CacheTarget[] = [...cache_urls].map((url) => ({
            request: { method: 'GET', url, headers: {} },
          }));
          const cache = new VulnCacheAgent(cache_targets);
          outputs.push(await this.spawner.spawn(cache, ctx));
        }

        this.absorb_findings(outputs);
        break;
      }

      case 'EXPLOITATION': {
        // --no-exploit 플래그 시 상태머신에서 이미 스킵됨
        logger.info({ message: 'EXPLOITATION 페이즈 - quick 프로파일에서는 자동 스킵' });
        break;
      }

      case 'VALIDATION': {
        const metacog = new MetacogAgent({ confirmed_findings: this.state.confirmed_findings });
        const output = await this.spawner.spawn(metacog, ctx);
        this.absorb_findings([output]);
        break;
      }

      case 'CHAIN_SYNTHESIS': {
        const chain = new ChainSynthesizerAgent(this.state.confirmed_findings);
        const output = await this.spawner.spawn(chain, ctx);
        this.absorb_findings([output]);
        this.state.chain_candidates.push(...chain.chain_candidates);
        break;
      }

      case 'REPORTING': {
        const reporter = new ReporterAgent(this.state);
        await this.spawner.spawn(reporter, ctx);
        break;
      }

      case 'DONE':
        break;

      default:
        logger.warn({ message: '알 수 없는 페이즈', phase });
    }
  }

  private absorb_findings(outputs: AgentOutput[]): void {
    for (const o of outputs) {
      for (const f of o.findings) {
        this.state.confirmed_findings.push(f);
        try {
          this.workspace.save_finding(f.id, f);
        } catch (err) {
          logger.warn({
            message: 'finding 저장 실패',
            id: f.id,
            error: err instanceof Error ? err.message : String(err),
          });
        }
      }
    }
  }

  private build_llm_injection_targets(target_url: string, recon: ReconDynamicResult): LLMInjectionTarget[] {
    const targets: LLMInjectionTarget[] = [];
    for (const ep of recon.endpoints) {
      if (ep.url.includes('/graphql') || ep.url.includes('/graphiql')) {
        targets.push({
          request: { method: 'POST', url: ep.url, headers: { 'Content-Type': 'application/json' }, body: '{"query":"{__typename}"}' },
          params: [],
          is_graphql: true,
        });
      }
    }
    for (const ep of recon.endpoints) {
      try {
        const url = new URL(ep.url);
        const params = Array.from(url.searchParams.keys()).map((name) => ({
          name,
          value: url.searchParams.get(name) ?? '',
          location: 'query' as const,
        }));
        if (params.length > 0) {
          targets.push({ request: { method: ep.method, url: ep.url, headers: {} }, params });
        }
      } catch {
        // ignore
      }
    }
    if (targets.length === 0) {
      try {
        const u = new URL(target_url);
        u.searchParams.set('q', 'test');
        targets.push({
          request: { method: 'GET', url: u.toString(), headers: {} },
          params: [{ name: 'q', value: 'test', location: 'query' }],
        });
      } catch {
        // ignore
      }
    }
    return targets.slice(0, 15); // LLM 컨텍스트 절약
  }

  private build_llm_authz_targets(target_url: string, recon: ReconDynamicResult): LLMAuthzTarget[] {
    void target_url;
    const targets: LLMAuthzTarget[] = [];
    for (const ep of recon.endpoints) {
      const id_match = /\/(\d+)(?=\/|$)/.exec(ep.url);
      if (id_match) {
        targets.push({
          request: { method: ep.method, url: ep.url, headers: {} },
          id_param_name: 'id',
          resource_id: id_match[1],
        });
      }
      if (/\/admin\b/i.test(ep.url)) {
        targets.push({
          request: { method: ep.method, url: ep.url, headers: {} },
          admin_endpoint: true,
        });
      }
      if (/\/ftp\/|\/files\//i.test(ep.url)) {
        targets.push({
          request: { method: ep.method, url: ep.url, headers: {} },
          file_param: 'path',
        });
      }
    }
    return targets.slice(0, 10);
  }

  private build_llm_ssrf_targets(target_url: string, recon: ReconDynamicResult): LLMSSRFTarget[] {
    void target_url;
    const targets: LLMSSRFTarget[] = [];
    const url_keywords = ['url', 'uri', 'link', 'src', 'dest', 'redirect', 'callback', 'target', 'path'];
    for (const ep of recon.endpoints) {
      try {
        const url = new URL(ep.url);
        for (const key of Array.from(url.searchParams.keys())) {
          if (url_keywords.some((k) => key.toLowerCase().includes(k))) {
            targets.push({
              request: { method: ep.method, url: ep.url, headers: {} },
              url_param: key,
              baseline_value: url.searchParams.get(key) ?? '',
            });
          }
        }
      } catch {
        // ignore
      }
    }
    return targets.slice(0, 8);
  }

  private build_llm_xss_targets(target_url: string, recon: ReconDynamicResult): LLMXSSTarget[] {
    const targets: LLMXSSTarget[] = [];
    for (const ep of recon.endpoints) {
      try {
        const url = new URL(ep.url);
        const params = Array.from(url.searchParams.keys());
        for (const p of params) {
          targets.push({
            request: { method: ep.method, url: ep.url, headers: {} },
            param_name: p,
          });
        }
      } catch {
        // ignore
      }
    }
    if (targets.length === 0) {
      try {
        const u = new URL(target_url);
        u.searchParams.set('q', 'test');
        targets.push({
          request: { method: 'GET', url: u.toString(), headers: {} },
          param_name: 'q',
        });
      } catch {
        // ignore
      }
    }
    return targets.slice(0, 10);
  }

  private async handle_interruption(
    event: ScanInterruption,
  ): Promise<'CONTINUE' | 'PAUSE' | 'ABORT'> {
    logger.warn({ message: '스캔 중단 이벤트', event });

    switch (event.type) {
      case 'RATE_LIMITED':
        return 'CONTINUE';
      case 'IP_BLOCKED': {
        // 체크포인트 저장 후 일시 중단
        this.state.cost_tracking = this.llm.get_cost_summary();
        await this.checkpoint.save(this.state);
        return 'PAUSE';
      }
      case 'BUDGET_NEAR_LIMIT':
        logger.warn({ message: '비용 경고', current: event.current_usd, limit: event.limit_usd });
        return 'CONTINUE';
      case 'BUDGET_EXCEEDED':
        await this.checkpoint.save(this.state);
        return 'ABORT';
      case 'SCOPE_DRIFT':
        return 'CONTINUE';
      case 'AUTH_EXPIRED':
        return 'CONTINUE';
      case 'WAF_HARD_BLOCK':
        await this.checkpoint.save(this.state);
        return 'PAUSE';
      default:
        return 'CONTINUE';
    }
  }

  private async finalize(): Promise<void> {
    try {
      this.state.cost_tracking = this.llm.get_cost_summary();
      this.state.execution_time_seconds = (Date.now() - this.started_at) / 1000;
      await this.checkpoint.save(this.state);
    } catch (err) {
      logger.warn({
        message: '종료 처리 실패',
        error: err instanceof Error ? err.message : String(err),
      });
    }

    if (this.oob_server) {
      try {
        await this.oob_server.stop();
      } catch (err) {
        logger.warn({
          message: 'OOB 서버 중단 실패',
          error: err instanceof Error ? err.message : String(err),
        });
      }
    }
  }

  private dry_run_summary(): ScanState {
    logger.info({
      message: 'DRY RUN — 실제 스캔 실행 없음',
      mode: this.opts.mode,
      target: this.opts.target,
      workspace: this.workspace.name,
      scope_summary: this.scope_guard.describe(),
      budget_usd: this.opts.max_budget_usd,
      llm_providers: this.llm.list_available_providers(),
    });
    return this.state;
  }

  record_finding(finding: Finding): void {
    this.state.confirmed_findings.push(finding);
    this.workspace.save_finding(finding.id, finding);
    this.task_tree.expand_from_finding(this.task_tree.get_root().id, finding);
  }

  get current_state(): ScanState {
    return this.state;
  }

  get context_health() {
    return this.context_manager.check_health(this.state);
  }
}
