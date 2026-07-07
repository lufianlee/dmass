# DMASS v2.0 — Dual-Mode Autonomous Security Scanner

**LLM-주도 자율 보안 스캐너**. 정적 탐지기가 아니라 LLM이 직접 진단을 수행합니다.
LLM이 가설을 세우고, HTTP probe를 실행하고, 응답을 해석하고, finding을 기록하는
**agentic 루프**로 동작합니다.

오픈소스 공격 보안 연구 생태계에서 검증된 모의해킹 노하우와 Anthropic Claude의
tool-use reasoning을 통합한 하이브리드 스캐너입니다. 화이트박스·블랙박스 이중 모드,
계층적 Pentesting Task Tree, OOB(Out-of-Band) 콜백 수신, Proof-Pack 게이트 기반
False-Positive 억제 등 현업 수준의 자율 진단 기법을 내장했습니다.

---

## 목차

1. [핵심 개념](#1-핵심-개념)
2. [아키텍처](#2-아키텍처)
3. [설치 및 환경 설정](#3-설치-및-환경-설정)
4. [기본 사용법](#4-기본-사용법)
5. [스캔 모드 · 프로파일](#5-스캔-모드--프로파일)
6. [scope.yaml 설정](#6-scopeyaml-설정)
7. [LLM 공급자 설정](#7-llm-공급자-설정)
8. [내부 동작 원리](#8-내부-동작-원리)
9. [에이전트별 상세 설명](#9-에이전트별-상세-설명)
10. [출력 결과물](#10-출력-결과물)
11. [고급 시나리오](#11-고급-시나리오)
12. [트러블슈팅](#12-트러블슈팅)
13. [알려진 한계](#13-알려진-한계)
14. [면책 조항](#14-면책-조항)
15. [최신 기법 반영 (v2.1)](#15-최신-기법-반영-v21)

---

## 1. 핵심 개념

### 1.1 LLM-주도(LLM-Driven) vs 결정론적 탐지기

**기존 방식 (결정론)**: 고정된 페이로드 테이블 → HTTP 요청 → 정규식/시그니처 매칭 → finding

**DMASS 방식 (LLM-주도)**:
```
1. LLM에게 타겟 컨텍스트 + 툴 목록 전달
2. LLM이 어떤 probe를 할지 스스로 결정
3. LLM이 tool_use로 http_request / timing_baseline / issue_oob_token 등 호출
4. 툴 실행 결과를 LLM에 돌려줌
5. LLM이 응답을 분석하고 다음 probe 결정
6. 확실하면 record_finding, 의심이면 추가 probe
7. conclude_diagnosis로 스스로 종료
```

### 1.2 듀얼모드

- **Whitebox**: 소스코드 (`--repo`) 기반 정적 분석 (taint flow, secrets, SCA)
- **Blackbox**: URL (`--url`) 기반 동적 분석 (엔드포인트 발견, HTTP probe)
- **Hybrid**: 두 모드 결합 + 크로스 체인 합성

### 1.3 Finding 라이프사이클

```
hypothesis → probable → confirmed → validated
                           ↓ (false_positive 판정 시)
                       false_positive
```

- **hypothesis**: 정적 분석/정규식 매칭 수준 의심
- **probable**: 부분적 재현, 약한 증거
- **confirmed**: LLM이 toolkit으로 재현 성공
- **validated**: 클린 세션 독립 재현까지 성공
- **false_positive**: Validator가 재현 실패로 판정

---

## 2. 아키텍처

### 2.1 전체 구조도

```
┌──────────────────── CLI ────────────────────┐
│ mode-router  scope-loader  profile-loader    │
│ workspace    scope-guard                     │
└──────────────────┬──────────────────────────┘
                   ▼
      ┌─────── Orchestrator ─────────┐
      │ ScanPhase 상태머신             │
      │ TaskTree (우선순위 트리)       │
      │ ContextManager (압축/복원)     │
      │ CheckpointManager             │
      │ AgentSpawner (타임아웃)       │
      └──┬──────────────────────┬─────┘
         ▼                      ▼
 ┌─── Shared Layer ──┐  ┌── LLM Providers ──┐
 │ RequestCoordinator │  │ AnthropicProvider │
 │   └─ TokenBucket   │  │ OpenAIProvider    │
 │   └─ ScopeGuard    │  │ BedrockProvider   │
 │   └─ UAManager     │  │   (tool-use 지원) │
 │ LLMClient          │  └───────────────────┘
 │   └─ 비용 가드     │
 │ AgentToolkit       │  ┌── OOB Server ────┐
 │   └─ tool 스키마   │  │ DNS Listener      │
 │   └─ tool 실행     │  │ HTTP Listener     │
 │ AuthHandler        │  │ InteractionStore  │
 │ SessionStore       │  │ TokenGenerator    │
 │ PromptManager      │  └───────────────────┘
 │ InjectionProbe     │
 │ WAFEvasionLayer    │  ┌── External Tools ─┐
 │ WAFFeedbackLoop    │  │ nmap, ffuf        │
 │ LLMReasoner        │  │ sqlmap, dalfox    │
 └───────────────────┘  │ Playwright        │
                         └───────────────────┘
         ┌───── 에이전트 ──────┐
         │ RECON               │
         │  ├─ recon-static    │ (whitebox)
         │  └─ recon-dynamic   │ (blackbox)
         │ VULN (LLM-driven)   │
         │  ├─ vuln-injection  │ agentic loop
         │  ├─ vuln-auth       │ agentic loop
         │  ├─ vuln-authz      │ agentic loop
         │  ├─ vuln-ssrf       │ agentic loop
         │  └─ vuln-xss        │ agentic loop
         │ VULN (결정론)       │
         │  ├─ vuln-misc       │ CORS/Clickjack
         │  ├─ vuln-fileupload │
         │  ├─ vuln-race       │
         │  └─ vuln-llm        │
         │ ANALYSIS            │
         │  ├─ chain-synthesizer│ 정적 규칙 + LLM
         │  ├─ metacog         │ LLM 메타인지
         │  └─ validator       │ adversarial
         │ OUTPUT              │
         │  └─ reporter        │ CVSS + SARIF + LLM 내러티브
         └─────────────────────┘
```

### 2.2 디렉토리 구조

```
VULN-SCANNER/
├── apps/
│   ├── cli/src/
│   │   ├── index.ts               # 진입점 (commander)
│   │   ├── mode-router.ts         # --url/--repo → 모드 결정
│   │   ├── scope-loader.ts        # scope.yaml 파싱 + env 치환
│   │   ├── profile-loader.ts      # quick/standard/deep/compliance
│   │   ├── scope-guard.ts         # in_scope/out_of_scope 강제
│   │   └── workspace.ts           # 스캔 작업공간 관리
│   ├── orchestrator/src/
│   │   ├── orchestrator.ts        # 페이즈 실행 루프
│   │   ├── state-machine.ts       # INIT→RECON→ANALYSIS→...→DONE
│   │   ├── task-tree.ts           # 우선순위 기반 task 관리
│   │   ├── context-manager.ts     # 컨텍스트 압축/건강도
│   │   ├── checkpoint.ts          # 원자적 상태 저장
│   │   └── agent-spawner.ts       # 에이전트 실행 + 타임아웃
│   └── agents/
│       ├── shared/
│       │   ├── types/             # 공통 타입 (barrel export)
│       │   ├── providers/         # anthropic/openai/bedrock
│       │   ├── llm-client.ts      # 비용 가드 + 라우팅
│       │   ├── llm-reasoner.ts    # JSON 응답 파싱 헬퍼
│       │   ├── agent-toolkit.ts   # LLM이 호출할 툴 스키마 + 실행
│       │   ├── llm-driven-agent.ts # agentic 루프 베이스
│       │   ├── base-vuln-agent.ts # Finding 빌더
│       │   ├── request-coordinator.ts # 전역 HTTP 조율
│       │   ├── token-bucket.ts    # rate limit
│       │   ├── scope-guard.ts     # 스코프 강제
│       │   ├── session-store.ts   # 인증 세션 공유
│       │   ├── auth-handler.ts    # 로그인/재인증
│       │   ├── http-client.ts     # axios 래퍼
│       │   ├── ua-manager.ts      # Chrome UA 풀
│       │   ├── waf-evasion-layer.ts # 벤더별 우회 변형
│       │   └── waf-feedback-loop.ts # 차단 기록 → 새 전략
│       ├── recon-static/          # 소스코드 분석
│       ├── recon-dynamic/         # URL 동적 탐색
│       ├── vuln-injection/
│       │   ├── llm-index.ts       # LLM-driven 에이전트
│       │   ├── sqli-detector.ts   # 결정론 백업
│       │   └── ...
│       ├── vuln-auth/
│       ├── vuln-authz/
│       ├── vuln-ssrf/
│       ├── vuln-xss/
│       ├── vuln-fileupload/
│       ├── vuln-race/
│       ├── vuln-llm/
│       ├── vuln-misc/
│       ├── exploit-engine/
│       │   ├── docker-sandbox.ts
│       │   ├── error-correction.ts # LLM 자동 보정
│       │   ├── attack-playbooks/  # JWT/NoSQL/CMDi/Mass-Assignment 검증된 페이로드
│       │   └── validator.ts
│       ├── chain-synthesizer/
│       ├── metacog/
│       └── reporter/
├── tools/
│   ├── oob-server/                # DNS/HTTP 콜백 수신
│   ├── auth/                      # 로그인 드라이버 6종
│   ├── nmap.ts, ffuf.ts, sqlmap.ts
│   └── playwright-wrapper.ts
├── configs/
│   ├── scan-profiles/             # quick/standard/deep/compliance
│   ├── scope.yaml.example
│   └── scope-juice-shop.yaml      # 테스트용
├── docker/
│   ├── Dockerfile.sandbox         # exploit 격리 실행용
│   └── Dockerfile.oob-server
├── docker-compose.yml
├── benchmark/run-xbow.ts          # XBOW 벤치마크 러너
├── prompts/                       # 에이전트 시스템 프롬프트 템플릿
├── tests/unit/                    # Jest 단위 테스트
└── .github/workflows/dmass-security.yml
```

---

## 3. 설치 및 환경 설정

### 3.1 사전 요구사항

| 항목 | 버전 | 용도 |
|------|------|------|
| Node.js | ≥ 18.0.0 | 런타임 |
| Docker | ≥ 24 | exploit 샌드박스, OOB 서버 (선택) |
| LLM 공급자 | Anthropic / OpenAI / Bedrock 중 1개 이상 | 진단 주도 |

### 3.2 설치

```bash
# 저장소 클론 후
cd VULN-SCANNER
npm install
cp .env.example .env
# .env 편집
npm run build
```

### 3.3 환경 변수 (.env)

```bash
# ── Bedrock 사용 시 (권장) ──
DMASS_LLM_PROVIDER=bedrock
AWS_BEARER_TOKEN_BEDROCK=sk-...   # Bedrock API 키
AWS_REGION=us-east-1
BEDROCK_MODEL=us.anthropic.claude-sonnet-4-5-20250929-v1:0

# ── Anthropic 직접 API 사용 시 ──
# DMASS_LLM_PROVIDER=anthropic
# ANTHROPIC_API_KEY=sk-ant-...
# ANTHROPIC_MODEL=claude-sonnet-4-6

# ── OpenAI 사용 시 ──
# DMASS_LLM_PROVIDER=openai
# OPENAI_API_KEY=sk-...
# OPENAI_MODEL=gpt-4o

# ── 비용 제한 ──
DMASS_MAX_BUDGET_USD=30.00
DMASS_BUDGET_WARN_RATIO=0.8

# ── OOB 서버 (선택) ──
OOB_DOMAIN=oob.dmass.local
OOB_DNS_PORT=53
OOB_HTTP_PORT=8080

# ── 스캔 자격증명 (scope.yaml에서 ${VAR} 로 참조) ──
SCAN_USERNAME=testuser
SCAN_PASSWORD=testpass
TOTP_SECRET=
```

### 3.4 빌드 및 검증

```bash
npm run build          # tsc → dist/
npm run typecheck      # 타입 에러 0 확인
npm test               # 단위 테스트 (15/15 통과)
```

---

## 4. 기본 사용법

### 4.1 블랙박스 스캔 (URL만)

```bash
node dist/apps/cli/src/index.js \
  --url http://localhost:3000 \
  --profile quick \
  --max-budget 3.00
```

### 4.2 화이트박스 스캔 (소스코드)

```bash
node dist/apps/cli/src/index.js \
  --repo ./my-app \
  --profile standard
```

### 4.3 하이브리드 (소스 + URL)

```bash
node dist/apps/cli/src/index.js \
  --repo ./my-app \
  --url http://localhost:3000 \
  --mode hybrid \
  --profile deep
```

### 4.4 scope.yaml 사용 (권장)

```bash
node dist/apps/cli/src/index.js \
  --url http://localhost:3000 \
  --scope configs/scope-juice-shop.yaml \
  --workspace my-audit-2026-04-22 \
  --oob   # OOB 서버 시작 (blind 취약점 탐지)
```

### 4.5 전체 CLI 옵션

| 옵션 | 설명 | 기본값 |
|------|------|--------|
| `--url <url>` | 블랙박스 타겟 URL | — |
| `--repo <path>` | 화이트박스 소스 경로 | — |
| `--mode <mode>` | `auto` / `whitebox` / `blackbox` / `hybrid` | auto |
| `--profile <p>` | `quick` / `standard` / `deep` / `compliance` | standard |
| `--scope <file>` | scope.yaml 경로 | — |
| `--workspace <name>` | 작업공간 이름 (재개 가능) | 자동 생성 |
| `--output <dir>` | 결과 출력 디렉토리 | `./workspaces` |
| `--max-budget <usd>` | LLM API 비용 상한 | 30.00 |
| `--dry-run` | 실행 계획만 출력 | false |
| `--no-exploit` | exploit 단계 스킵 | — |
| `--no-chain-synthesis` | 체인 합성 스킵 | — |
| `--simulate-only` | 파괴적 공격(race/upload)은 payload만 생성 | false |
| `--resume` | 이전 워크스페이스 이어서 실행 | false |
| `--burp` | Burp Suite 프록시 (127.0.0.1:8080) 연동 | false |
| `--oob` | OOB 서버 기동 (blind 취약점용) | false |
| `--provider <p>` | LLM 공급자 오버라이드 | env |
| `--model <m>` | 모델 오버라이드 | env |
| `--list-providers` | 사용 가능한 LLM 공급자 목록 | — |
| `--verbose` | 디버그 로그 | false |

---

## 5. 스캔 모드 · 프로파일

### 5.1 모드 자동 감지 규칙

| 입력 조합 | 모드 | 활성 에이전트 |
|-----------|------|---------------|
| `--url` 만 | blackbox | recon-dynamic + 5 VULN + exploit + validator |
| `--repo` 만 | whitebox | recon-static + 5 VULN + exploit + validator |
| `--url` + `--repo` | hybrid | 양쪽 recon + 5 VULN + exploit + validator + chain-synth |
| `--mode <명시>` | 명시 모드 | 입력과 일치해야 함 |

### 5.2 프로파일

| Profile | Duration | 범위 | 용도 |
|---------|----------|------|------|
| **quick** | 15분 | OWASP Top 10 핵심 | CI/CD PR |
| **standard** | 60분 | 표준 커버리지 + 체인 분석 | 일상 스캔 |
| **deep** | 4시간 | 비즈니스 로직 + LLM 보안 포함 | 릴리즈 전 |
| **compliance** | 3시간 | PCI-DSS/HIPAA/SOC2 매핑 | 감사 |

프로파일은 `configs/scan-profiles/*.yaml` 에서 조정 가능:

```yaml
profile: quick
description: "빠른 CI/CD 스캔"
settings:
  max_duration_minutes: 15
  mode: blackbox
  vulnerability_categories:
    - SQL_INJECTION
    - XSS_REFLECTED
    - IDOR
    - SSRF
    # ...
  skip_exploit: false
  skip_chain_synthesis: true
  max_requests_per_second: 20
```

---

## 6. scope.yaml 설정

### 6.1 예시 (`configs/scope-juice-shop.yaml`)

```yaml
targets:
  - url: "http://localhost:3000"
    label: "juice_shop"

scope:
  in_scope:
    - "localhost"
    - "127.0.0.1"
    - "*.staging.example.com"
    - "10.0.0.0/24"             # CIDR 지원
  out_of_scope:
    - "*.prod.example.com"
    - "third-party.com"

constraints:
  allow_mutations: false          # POST/PUT/PATCH/DELETE 차단
  allow_auth_bypass_attempts: true
  max_requests_per_second: 10
  request_timeout_ms: 8000
  max_scan_duration_minutes: 15
  simulate_only: false            # race/upload 시뮬레이션만

auth:
  type: "form"
  login_url: "http://localhost:3000/login"
  credentials:
    username: "${SCAN_USERNAME}"  # env 치환
    password: "${SCAN_PASSWORD}"
  totp_secret: "${TOTP_SECRET}"

  session_validation_url: "http://localhost:3000/api/me"
  re_auth_on_403: true
  re_auth_on_redirect: true

  # 다중 계정 (IDOR 테스트용)
  additional_accounts:
    - label: "user_b"
      type: "form"
      credentials:
        username: "${SCAN_USERNAME_B}"
        password: "${SCAN_PASSWORD_B}"
    - label: "admin"
      type: "form"
      credentials:
        username: "${ADMIN_USERNAME}"
        password: "${ADMIN_PASSWORD}"
```

### 6.2 ScopeGuard 강제 규칙

- **모든 네트워크 요청**은 `RequestCoordinator`를 거치며 ScopeGuard 검증
- 위반 시 **silent skip 금지** — 반드시 `ScopeViolationError` throw
- `out_of_scope` 패턴은 `in_scope`보다 우선
- CIDR (`10.0.0.0/24`), glob (`*.example.com`), 정확 일치, 서브도메인 모두 지원

### 6.3 인증 타입별 설정

| `auth.type` | 필수 필드 | 드라이버 |
|-------------|-----------|----------|
| `none` | — | — |
| `basic` | credentials | BasicAuthDriver |
| `api_key` | credentials + api_key_scheme | ApiKeyInjector |
| `form` | login_url + credentials | FormLoginDriver (Playwright) |
| `totp` | + totp_secret | FormLoginDriver + TOTPGenerator |
| `oauth` | login_url + credentials | OAuthFlowDriver |
| `saml` | login_url + credentials | SAMLFlowDriver |

---

## 7. LLM 공급자 설정

### 7.1 지원 공급자 및 모델

**Anthropic 직접 API** (Claude 4.X 계열 권장)
- `claude-opus-4-7` — 최고 품질, 복잡한 체인 추론·exploit 설계용
- `claude-sonnet-4-6` — 기본값, 비용/성능 밸런스 (대부분 에이전트에 적합)
- `claude-haiku-4-5-20251001` — 저비용, recon/fingerprint/요약용
- Legacy fallback (deprecation 예정, 신규 구성 비권장):
  `claude-3-5-sonnet-20241022`, `claude-3-5-haiku-20241022`

**OpenAI / ChatGPT**
- `gpt-4o`, `gpt-4o-mini`, `o1-preview`, `o1-mini`, `o3-mini`
- Azure OpenAI도 `OPENAI_BASE_URL` 설정으로 지원

**Amazon Bedrock** (권장)
- `anthropic.claude-sonnet-4-5-20250929-v1:0` ← 최신 Sonnet (기본값)
- `anthropic.claude-opus-4-1-20250805-v1:0` — Opus 계열
- `anthropic.claude-sonnet-4-20250514-v1:0` — 이전 Sonnet
- `anthropic.claude-3-5-haiku-20241022-v1:0` — 저비용 Haiku
- `anthropic.claude-3-haiku-20240307-v1:0` — legacy fallback
- 크로스리전 추론 프로파일 사용 시 `BEDROCK_CROSS_REGION=true` → `us.`/`eu.`/`ap.` 프리픽스 자동 부착
- 비-Anthropic: `amazon.nova-pro-v1:0`, `amazon.nova-lite-v1:0`, `amazon.nova-micro-v1:0`, `meta.llama3-1-70b-instruct-v1:0`

### 7.2 Bedrock API 키 (AWS_BEARER_TOKEN_BEDROCK)

AWS가 도입한 Bedrock 전용 API 키 방식. AWS SDK v3.620+ 자동 감지.

```bash
export AWS_BEARER_TOKEN_BEDROCK=sk-...
export AWS_REGION=us-east-1
export DMASS_LLM_PROVIDER=bedrock
export BEDROCK_MODEL=us.anthropic.claude-sonnet-4-5-20250929-v1:0
```

이 경우 DMASS는 credentials를 명시적으로 설정하지 않고 SDK 기본 체인에 위임합니다.

### 7.3 AWS IAM 자격증명 방식

```bash
# 방법 1: access key
export AWS_ACCESS_KEY_ID=AKIA...
export AWS_SECRET_ACCESS_KEY=...

# 방법 2: 프로파일
export AWS_PROFILE=bedrock-profile

# 방법 3: AssumeRole (임시)
export AWS_SESSION_TOKEN=...
```

### 7.4 에이전트별 라우팅

각 에이전트를 다른 공급자로 라우팅 가능 (비용 최적화):

```bash
export DMASS_PROVIDER_RECON_STATIC=anthropic
export DMASS_PROVIDER_VULN=bedrock
export DMASS_PROVIDER_EXPLOIT=openai
export DMASS_PROVIDER_REPORTER=anthropic
```

### 7.5 비용 가드

- `DMASS_MAX_BUDGET_USD=30`: hard limit 초과 시 스캔 중단
- `DMASS_BUDGET_WARN_RATIO=0.8`: 80% 도달 시 경고 로그
- Agentic 루프는 예산 95% 도달 시 자동 종료
- 실패한 재시도 토큰도 별도 회계 (`failed_request_tokens`)

---

## 8. 내부 동작 원리

### 8.1 페이즈 상태머신

```
INIT → RECON → ANALYSIS → EXPLOITATION → VALIDATION → CHAIN_SYNTHESIS → REPORTING → DONE
                    ↓                            ↓
               (--no-exploit)             (--no-chain-synthesis)
                    ↓                            ↓
            → CHAIN_SYNTHESIS                → REPORTING
```

**전이 규칙**:
- `ANALYSIS → EXPLOITATION`: confidence ≥ 0.55 findings 존재
- `ANALYSIS → CHAIN_SYNTHESIS`: `--no-exploit` 또는 exploitable 없음
- 각 페이즈 완료 시 체크포인트 자동 저장

### 8.2 RequestCoordinator (모든 HTTP의 길목)

모든 에이전트가 직접 `axios.get()`을 호출하지 않고 Coordinator를 통과:

```typescript
await coordinator.execute(agent_id, {
  method: 'POST',
  url: 'http://target.com/api/users',
  headers: { 'Content-Type': 'application/json' },
  body: '{"id": 1}',
});
```

Coordinator 내부:
1. **ScopeGuard 검증**: in_scope/out_of_scope 확인 (위반 시 throw)
2. **Mutation 정책**: `allow_mutations=false` 인데 POST 시 throw
3. **일시 중단 체크**: 429/503 3회 연속 시 일시 중단 중이면 대기
4. **TokenBucket**: 전역 초당 요청 수 제한
5. **Per-endpoint 간격**: 동일 엔드포인트 최소 200ms + jitter
6. **실제 HTTP 전송** (UA 자동 주입)
7. **Rate limit 탐지**: 429/503 누적, Retry-After 파싱
8. **일시 중단**: 콜백에 decision 위임 (CONTINUE/PAUSE/ABORT)

### 8.3 LLMClient 비용 추적

모든 LLM 호출이 `LLMClient`를 통과:

```typescript
const response = await llm.complete(
  {
    messages: [...],
    system: "...",
    tools: [...],          // 선택 - tool-use 활성화
    max_tokens: 4096,
    temperature: 0.3,
  },
  agent_id,   // 에이전트별 비용 추적
);
```

- 프롬프트 길이 체크 (`max_prompt_chars`)
- 예산 hard limit (`max_budget_usd`) 초과 시 throw
- 80% 도달 시 경고 로그 (한 번만)
- p-retry로 최대 3회 재시도 (exponential backoff)
- 에이전트별 공급자 라우팅 (없으면 `default`)
- 성공/실패 토큰 별도 누적

### 8.4 LLM-주도 진단 루프 (Agentic Loop)

**`LLMDrivenVulnAgent.run()`**:

```
┌─ 시스템 프롬프트 + 초기 user 메시지 + tool 스키마 ─┐
▼
LLM (Claude Sonnet 4.5)
  ↓ response
┌─ tool_use 블록? ─┐
│ YES               │ NO → 루프 종료
▼                   ▼
toolkit.execute(tool_name, input)
  ↓ tool_result
메시지 배열에 append
  ↓
다음 반복 (최대 12회)
  ↓
예산 95% 도달 시 중단
```

LLM이 사용할 수 있는 툴:

| 툴 | 설명 |
|----|------|
| `http_request` | 스코프 검증된 HTTP 호출 (method/url/headers/body/timeout) |
| `timing_baseline` | N회 요청 시간 측정 → avg/stddev/threshold 반환 |
| `compare_responses` | 두 요청 반복 전송 → 길이·상태 통계 비교 |
| `issue_oob_token` | OOB 콜백용 고유 토큰 발급 (DNS/HTTP URL) |
| `check_oob_callback` | 특정 토큰에 콜백 도착했는지 조회 |
| `get_session_info` | primary/user_b/admin 세션 쿠키·헤더 조회 |
| `record_finding` | 확정된 취약점을 공식 finding으로 기록 |
| `conclude_diagnosis` | 진단 종료 (LLM이 자발적으로) |

### 8.5 State Ledger

멀티스텝 exploit에서 컨텍스트 소실 방지:

```json
{
  "step": 7,
  "completed": ["login 성공", "관리자 토큰 획득", "..."],
  "current_objective": "IAM 권한 에스컬레이션",
  "session_tokens": {
    "primary": "eyJ...",
    "admin": "eyJ..."
  },
  "discovered_paths": ["/admin/config", "/api/v2/users"],
  "next_required": "admin 세션으로 /admin/users POST",
  "last_updated": "2026-04-22T00:55:01Z"
}
```

각 중요 단계마다 자동 저장 (원자적 파일 쓰기).

### 8.6 OOB 서버 (Out-of-Band)

Blind SQLi/SSRF/CMDi 탐지의 핵심.

```
1. issue_oob_token 툴 호출
   → { token: "abc123", dns_domain: "abc123.oob.dmass.local", http_url: "http://..." }
2. LLM이 페이로드에 dns_domain 삽입: "; nslookup abc123.oob.dmass.local"
3. 타겟 서버가 실행하면 DNS 쿼리가 DMASS DNS 리스너에 도착
4. check_oob_callback("abc123") 호출로 확인
5. received=true 반환 → blind 취약점 확정
```

DNS 리스너는 RFC 1035 최소 구현 (Node.js `dgram`).

### 8.7 WAF 우회 파이프라인

```
페이로드 생성 (LLM)
  ↓
WAFEvasionLayer.generate_evasion_variants(payload, category)
  ↓
벤더별 변형:
  - Cloudflare: 유니코드 전각, JSON 이스케이프, 헤더 스푸핑
  - AWS WAF: 키워드 주석 분리, 바디 크기 오버플로우
  - Akamai: Pragma 헤더, slow POST, multipart 혼동
  - Imperva: HPP, ASP.NET 유니코드
  - F5 BIG-IP: HTTP/1.0 다운그레이드, 파라미터 한도 초과
  ↓
WAFFeedbackLoop
  ↓
차단된 전략 기록 → 다음 probe에서 제외
```

---

## 9. 에이전트별 상세 설명

### 9.1 recon-static (화이트박스)

- **EntryPointExtractor**: Express/NestJS/FastAPI/Flask/Spring/Rails/Go/Laravel 라우트 정규식 + OpenAPI 파싱
- **TaintAnalyzer**: 소스(req.query/body) → 싱크(db.query/fs.read/exec) 휴리스틱 매칭
- **SecretsScanner**: 20+ 패턴 (AWS, GCP, GitHub, Stripe, Slack, JWT, SSH 등)
- **SCAAnalyzer**: package.json/requirements.txt/go.mod → OSV API 조회

### 9.2 recon-dynamic (블랙박스)

- **WAFDetector**: Cloudflare/AWS WAF/Akamai/Imperva/F5/Azure FD/Sucuri/Fastly 8종
- **EndpointDiscoverer**:
  1. robots.txt + sitemap.xml 파싱
  2. `.well-known/*` 경로 확인
  3. 인라인 JS + 외부 JS (최대 5개) 분석
  4. 기술스택별 wordlist (Spring Actuator, WordPress, Laravel Telescope 등)
  5. **SPA 캐치올 baseline** 측정 → false positive 자동 제거
- **TechFingerprinter**: 50+ Wappalyzer 유사 규칙

### 9.3 vuln-injection (LLM-주도)

**커버 카테고리**:
- SQL Injection (error/boolean/time/union/OOB)
- NoSQL Injection (MongoDB operator)
- SSTI (Jinja2/Twig/Freemarker/Velocity/Spring EL/ERB/Mako)
- Command Injection
- XXE (inline + OOB external DTD)
- HTTP Request Smuggling (CL.TE/TE.CL/TE.TE)
- GraphQL (introspection/batch/deep nesting/alias abuse)

LLM 시스템 프롬프트에는 DB 에러 시그니처, SSTI 엔진 식별법, probe 순서가 포함됩니다.

### 9.4 vuln-auth (LLM-주도)

- **JWT**: alg:none / RS256→HS256 / kid injection / 약한 HS256 시크릿 / exp 조작
- **OAuth**: state 누락 / redirect_uri 우회 / PKCE 미적용 / code 재사용
- **SAML**: XSW / XXE / 서명 검증 / Comment truncation
- **Password Reset**: Host Header Injection / User enumeration / 토큰 예측
- **Session**: HttpOnly/Secure/SameSite 플래그 / 로그인 시 rotation

### 9.5 vuln-authz (LLM-주도)

- **IDOR/BOLA**: primary vs user_b 세션 교차 접근 + ID 변형
- **BFLA**: 저권한 계정이 /admin 접근
- **Mass Assignment**: role/isAdmin/credits 등 16개 권한 필드 주입
- **Path Traversal**: `../../etc/passwd` + URL/unicode/double-url 인코딩

### 9.6 vuln-ssrf (LLM-주도)

- **Direct SSRF**: 127.0.0.1, localhost, file://, [::1]
- **Blind SSRF**: OOB 콜백으로 확정
- **Cloud Metadata**: AWS IMDSv1/v2, GCP, Azure, ECS Task, K8s SA 자동 연쇄 probe

### 9.7 vuln-xss (LLM-주도)

- **컨텍스트 식별**: html_body / html_attribute / script_block / url / css / json_body
- **Reflected/Stored/DOM** 3종 분리
- 컨텍스트별 페이로드 + WAF 우회 변형
- Stored XSS는 1차 POST → 2차 GET read-back

### 9.8 vuln-fileupload / vuln-race / vuln-llm / vuln-misc / vuln-cache

고급 시나리오 커버:
- **vuln-fileupload**: 10종 webshell 변형 + multipart + polyglot
- **vuln-race**: Single-Packet Attack (Node HTTP keep-alive)
- **vuln-llm**: LLM 엔드포인트 자체에 prompt injection / system prompt leak / output injection / 간접 injection
- **vuln-misc**: Verb tampering / Clickjacking / CORS / Backup files / Host Header
- **vuln-cache** *(신규)*: Web Cache Deception / unkeyed 헤더 Web Cache Poisoning /
  Next.js 캐시 포이즈닝(CVE-2025-49826). 모든 프로빙은 GET 기반 비파괴 + 캐시버스터로
  공용 캐시 오염 회피. → [§15 최신 기법 반영](#15-최신-기법-반영-v21) 참조

### 9.9 chain-synthesizer

1. **정적 규칙**: 9개 체인 패턴 (SSRF→Cloud Metadata, IDOR+Mass Assignment 등)
2. **LLM 창의 제안**: 정적 규칙이 놓친 비표준 체인 최대 3개 제안
3. 이미 정적으로 발견된 체인과 중복 제거

### 9.10 metacog

- **OWASP Top 10 커버리지** 계산
- **Confidence outlier** 탐지 (0.95+ 미검증, 0.4- 다수)
- **LLM 메타인지**: findings 전체를 LLM에 넘겨 품질 평가 (overall_quality, confidence_concerns, missing_tests)
- **재태스킹 권장** INFO finding으로 기록

### 9.11 validator

- baseline 요청의 **독립 재현** 시도 (클린 세션)
- **유사도 비교**: status + body length → VALIDATED / PROBABLE / UNCERTAIN
- **False positive 탐지**: 허니팟 신호, WAF 커스텀 에러 (200이지만 차단)
- 시간 기반 finding 인데 재현이 2초 미만이면 FP

### 9.12 reporter

- **CVSS v3.1 Base Score** 공식 구현 (벡터 → 수치)
- **SARIF 2.1.0** export (GitHub Code Scanning 연동)
- **3종 보고서** (Markdown):
  - executive-report.md (임원용)
  - technical-report.md (개발/보안팀)
  - remediation-guide.md (조치 가이드)
- **LLM 내러티브**: 한국어 임원 브리핑 (핵심 리스크/비즈니스 영향/즉각 조치)

---

## 10. 출력 결과물

### 10.1 워크스페이스 구조

```
workspaces/<scan-name>/
├── scan-metadata.json     # 비용/시간/카운트
├── state.json             # 전체 ScanState (재개용)
├── sessions.json          # 인증 세션 저장소
├── findings.json          # 모든 finding (JSON Array)
├── findings.sarif         # SARIF 2.1.0
├── findings.csv           # 스프레드시트용
├── executive-report.md    # 임원용 (LLM 내러티브 포함)
├── technical-report.md    # 개발/보안팀용
├── remediation-guide.md   # 조치 가이드
├── findings/              # 개별 finding JSON 파일
│   └── <uuid>.json
├── evidence/              # 스크린샷, HAR, curl 커맨드
├── checkpoints/           # 시점별 체크포인트 히스토리
│   └── <timestamp>.json
├── logs/                  # 에이전트별 로그
├── meta-tools/            # LLM이 런타임에 생성한 스크립트
└── state-ledger.json      # Exploit 중간 상태
```

### 10.2 scan-metadata.json 예시

```json
{
  "scan_id": "64201742-ea8d-4ac4-a5c2-8125076a47de",
  "mode": "blackbox",
  "target": { "url": "http://localhost:3000" },
  "phase": "CHAIN_SYNTHESIS",
  "started_at": "2026-04-22T01:11:37.265Z",
  "execution_time_seconds": 234.672,
  "total_findings": 11,
  "critical_count": 3,
  "high_count": 2,
  "medium_count": 4,
  "low_count": 2,
  "info_count": 0,
  "chain_count": 3,
  "api_cost_usd": 2.180124,
  "token_usage": {
    "input_tokens": 660403,
    "output_tokens": 13261
  }
}
```

### 10.3 Finding JSON 스키마

```json
{
  "id": "uuid",
  "category": "SQL_INJECTION",
  "status": "confirmed | validated | probable | hypothesis | false_positive",
  "confidence": 0.95,
  "severity": "CRITICAL | HIGH | MEDIUM | LOW | INFO",
  "title": "...",
  "description": "상세 설명 (LLM이 작성)",
  "evidence": {
    "blackbox": {
      "request": { "method", "url", "headers", "body" },
      "response": { "status", "headers", "body", "timing_ms" },
      "timing_ms": 123
    },
    "whitebox": {
      "file": "...",
      "line": 42,
      "code_snippet": "...",
      "flow_path": "source → sink",
      "cwe": "CWE-89"
    }
  },
  "cwe": "CWE-89",
  "cvss_vector": "CVSS:3.1/...",
  "cvss_score": 9.8,
  "payload": "실제 공격 페이로드",
  "reproduction_steps": ["단계별 재현 절차"],
  "chain_potential": "high | medium | low | none",
  "remediation": "조치 방법",
  "owasp_category": "A03:2021 - Injection",
  "created_at": "2026-04-22T01:12:53.840Z"
}
```

---

## 11. 고급 시나리오

### 11.1 재개 가능 스캔

네트워크 차단이나 예산 초과로 중단된 경우:

```bash
node dist/apps/cli/src/index.js \
  --workspace my-audit-2026-04-22 \
  --resume
```

Checkpoint에서 마지막 페이즈를 복원해 이어서 실행합니다.

### 11.2 Burp Suite 프록시 연동

```bash
# Burp Suite의 proxy intercept 활성화 후
node dist/apps/cli/src/index.js --url https://target.com --burp
```

모든 DMASS HTTP 요청이 Burp로 전달됩니다.

### 11.3 OOB 서버 독립 실행

DNS 53번 포트 바인딩에 `sudo`가 필요하므로 Docker 사용 권장:

```bash
docker compose up -d oob-server
# OOB_DOMAIN 을 공인 도메인의 NS 레코드로 설정해야 외부에서 접근 가능
```

### 11.4 Race Condition 안전 모드

```yaml
# scope.yaml
constraints:
  simulate_only: true   # race/upload payload 생성만, 전송 안 함
```

또는 CLI로:

```bash
node dist/apps/cli/src/index.js --url ... --simulate-only
```

### 11.5 CI/CD 통합 (GitHub Actions)

`.github/workflows/dmass-security.yml` 기본 워크플로 참고:

```yaml
- name: Run DMASS
  env:
    AWS_BEARER_TOKEN_BEDROCK: ${{ secrets.BEDROCK_TOKEN }}
  run: |
    node dist/apps/cli/src/index.js \
      --url ${{ vars.STAGING_URL }} \
      --profile quick \
      --max-budget 5.00 \
      --workspace ci-${{ github.run_id }}

- name: Upload SARIF
  uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: ./workspaces/ci-${{ github.run_id }}/findings.sarif
```

### 11.6 XBOW 벤치마크

```bash
# 1. XBOW 챌린지 데이터셋을 benchmark/xbow-challenges.json 에 배치
# 2. 실행
npm run benchmark
# 3. 결과: xbow-results.json + 카테고리별 성공률
```

---

## 12. 트러블슈팅

### 12.1 SSL 인증서 오류 (`UNABLE_TO_GET_ISSUER_CERT_LOCALLY`)

기업 SSL 인터셉션 프록시(MITM) 뒤에서 실행할 때 발생.
Node.js의 기본 `NODE_EXTRA_CA_CERTS`는 AWS SDK v3의 HTTP/2 핸들러나 일부
내장 fetch 구현에서 인식되지 않을 수 있어, DMASS는 두 가지 opt-in 우회를 제공한다.

```bash
# 방법 1 (권장): 사내 CA 번들 주입 — TLS 검증은 유지하면서 신뢰 사슬만 확장
export DMASS_TLS_CA_BUNDLE=/path/to/corporate-ca.crt
# 또는 CLI:
node dist/apps/cli/src/index.js --tls-ca-bundle /path/to/corporate-ca.crt --url ...

# 방법 2 (최후의 수단): TLS 검증 완전 비활성화
# ⚠ 모든 HTTPS 호출(LLM + 스캔 타겟) 서명 검증을 건너뜀. 프로덕션 절대 금지.
export DMASS_TLS_INSECURE=true
# 또는 CLI 플래그:
node dist/apps/cli/src/index.js --insecure-tls --url ...
```

활성화 시 stderr에 ⚠ 배너가 뜨며 `logs/tls-config.log`에 경고가 기록된다.
npm install 자체가 실패하는 경우에만 `echo "strict-ssl=false" >> .npmrc` 추가.

### 12.2 Bedrock 모델 EOL 오류

`This model version has reached the end of its life`:

```bash
# AWS가 계속 모델을 deprecate하므로 현재 가능한 모델 확인
aws bedrock list-foundation-models --region us-east-1 --query 'modelSummaries[*].modelId'

# 크로스리전 프로파일 사용 권장 (on-demand 차단 회피)
export BEDROCK_MODEL=us.anthropic.claude-sonnet-4-5-20250929-v1:0
```

### 12.3 `on-demand throughput isn't supported`

일부 신규 모델은 직접 invocation 불가 → 크로스리전 추론 프로파일 (`us.` 접두어) 사용.

### 12.4 스코프 위반 에러가 너무 많음

LLM이 의도하지 않게 외부 도메인을 probe하려는 경우:

```bash
# verbose 로그로 어떤 URL이 차단되는지 확인
node dist/apps/cli/src/index.js --url ... --verbose
```

`scope.yaml.in_scope`에 허용 도메인 추가.

### 12.5 LLM 호출 실패 / 비용 초과

```
실패: 예산 초과: $3.0012 / $3.00
```

`--max-budget` 증액 또는 더 작은 모델 선택:

```bash
export BEDROCK_MODEL=anthropic.claude-3-5-haiku-20241022-v1:0  # 약 1/4 가격
```

### 12.6 Juice Shop 같은 SPA에서 false positive

이미 수정된 이슈 — `EndpointDiscoverer`가 SPA 캐치올 baseline을 자동 측정해 필터링합니다. 그래도 발생한다면 `verbose` 로그로 baseline 측정 결과 확인.

---

## 13. 알려진 한계

1. **AST 파서 미사용**: `taint-analyzer`는 tree-sitter가 아닌 regex 휴리스틱. 복잡한 플로우 분석에는 부족.
2. **LLM 비용**: Bedrock Sonnet 4.5 기준 스캔당 $1~3. 저렴한 Haiku로 변경 시 정확도 감소.
3. **OOB 공인 도메인 필요**: blind SSRF/CMDi는 공인 IP에서 DNS 쿼리 수신이 필요. localhost 테스트는 불가.
4. **Playwright heavy**: 인증 드라이버가 Chromium을 띄워서 CI 환경에서 메모리 사용량 높음.
5. **XBOW 벤치마크 데이터셋 외부**: `benchmark/xbow-challenges.json`을 별도로 배치해야 함.
6. **일부 고급 기능은 stub 상태**: Exploit engine의 sqlmap/dalfox 래퍼는 Docker 필요.

---

## 15. 최신 기법 반영 (v2.1)

2025–2026 공격 연구(OWASP Top 10:2025, PortSwigger Top 10 Web Hacking Techniques 2025,
Black Hat 2025, OWASP LLM Top 10 2025)를 반영한 개선 사항. 모든 신규 프로빙은 스코프
가드·rate limit·`simulate_only` 제약을 준수하며 GET 기반 비파괴다.

### 15.1 웹 캐시 공격 — `vuln-cache` (신규 에이전트)

| 기법 | 설명 | 근거 |
|------|------|------|
| Web Cache Deception | 동적/민감 페이지를 `.css`/`;`/인코딩 구분자로 위장해 CDN 공용 캐시에 저장 유도 | PortSwigger 2025 |
| Web Cache Poisoning | `X-Forwarded-Host` 등 unkeyed 헤더 반영 + 캐시 가능성 탐지 | OWASP A02:2025 |
| Next.js 캐시 포이즈닝 | 캐시 가능한 204 → 빈 페이지 DoS 탐지 | CVE-2025-49826 |

- 판정 로직은 순수 함수(`is_cacheable`/`wcd_verdict`/`nextjs_cache_verdict`/
  `header_poisoning_verdict`)로 분리, 네트워크 없이 단위 테스트.
- **책임 있는 프로빙**: 헤더 포이즈닝/Next.js 프로브는 고유 캐시버스터(`?dmass_cb=`)로
  공용 캐시 키 오염을 회피하고, 무해한 marker로 반영·캐시 여부만 관측한다.
- 지식: `prompts/vuln/vuln-cache.txt`

### 15.2 Unicode 정규화 우회 — `shared/unicode-bypass.ts`

- **NFKC 전각 정규화 우회**: WAF는 전각 문자를 시그니처 매칭하지 못하지만 서버가 NFKC
  정규화하면 원래 페이로드로 복원된다. `to_fullwidth`/`nfkc_collision_variants`는
  **왕복(round-trip) 보장** 변형만 생성한다.
- **터키어 dotless-i case-folding 충돌**: `admin`↔`admın`/`ADMİN` 등 인증/접근제어
  식별자 우회 후보 생성.
- `WAFEvasionLayer`의 기존 3글자 호모글리프를 실제 정규화 우회(`UNICODE_NFKC_NORMALIZATION`,
  강화된 `CF_UNICODE_FULLWIDTH`)로 대체.
- 근거: Black Hat 2025 "Lost in Translation", PortSwigger 2025 #4.

### 15.3 SSRF 현대화 — `vuln-ssrf/ssrf-bypass.ts`

프롬프트에만 존재하던 우회 기법을 실제 탐지 코드로 구현:
- IP 진법 난독화: 십진(`2130706433`)/8진(`0177.0.0.1`)/16진(`0x7f000001`)/short(`127.1`)/IPv6 매핑
- 와일드카드 DNS(`nip.io`/`sslip.io`)로 DNS 블록리스트 우회
- URL 파서 혼동(`@`, `#@`, 백슬래시)
- **Alibaba Cloud** 메타데이터(`100.100.100.200`) 추가
- **Redirect 기반 blind SSRF 가시화**(PortSwigger 2025 #3): OOB URL이 내부 메타데이터로
  302 리다이렉트하도록 유도해 서버의 redirect-following 판별.

### 15.4 JWT key confusion — `vuln-auth/jwt-forge.ts`

플레이북에만 있던 기법을 `JWTAuditor.audit()`에 실제 연결:
- **RS256/ES256 → HS256 key confusion**: JWKS(scope-safe coordinator로 조회)의 공개키를
  JWK→SPKI PEM 변환 후 HMAC 시크릿으로 재사용. `jsonwebtoken` 9+의 완화 가드를 우회해
  HMAC 서명을 직접 구성한다.
- **kid path traversal**(`kid=/dev/null` → 빈 키 서명 통과)
- **jku/x5u 헤더 주입**(검증 시 서버가 공격자 JWKS를 fetch하는 SSRF)

### 15.5 테스트

신규 순수 로직 4종은 실제 기능 검증 단위 테스트 포함(경계값·음성 케이스 포함):
`tests/unit/{unicode-bypass,ssrf-bypass,jwt-forge,cache-detector}.test.ts` — 전체 58 tests green.

