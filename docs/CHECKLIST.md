# DMASS 구현 체크리스트

CLAUDE.md에서 제기된 모든 개선 사항과 재편된 Phase별 완료 현황.

## 치명적 오류 수정 (사용자 검토 결과)

- [x] **실존 모델 ID로 교체 (2026년 4월 기준 최신)**
  - Anthropic 권장: `claude-opus-4-7`, `claude-sonnet-4-6`, `claude-haiku-4-5-20251001`
  - Anthropic legacy (fallback): `claude-3-5-sonnet-20241022`, `claude-3-5-haiku-20241022`
  - Bedrock 기본값: `anthropic.claude-sonnet-4-5-20250929-v1:0` (4.X 계열 Sonnet)
  - Bedrock 추가 지원: `anthropic.claude-opus-4-1-20250805-v1:0`, `anthropic.claude-sonnet-4-20250514-v1:0`, `anthropic.claude-3-5-haiku-20241022-v1:0`
  - 크로스리전 프로파일 `us./eu./ap.` 자동 프리픽스 지원 (가격표에도 등록됨)

- [x] **AuthConfig 완전 정의** (`apps/agents/shared/types/auth.ts`)
  - `additional_accounts`, `oauth_provider`, `oauth_client_id`, `oauth_client_secret`
  - `api_key_scheme`, `api_key_header_name`, `api_key_query_param`
  - `session_validation_url`, `re_auth_on_403`, `re_auth_on_redirect`

- [x] **미정의 심볼 구현**
  - `TokenBucket` → `apps/agents/shared/token-bucket.ts`
  - `sleep`, `jitter`, `stats`, `now_iso`, `expand_env` → `apps/agents/shared/utils.ts`
  - `logger`, `create_logger` → `apps/agents/shared/logger.ts`
  - `ScopeGuard`, `ScopeViolationError` → `apps/cli/src/scope-guard.ts`

- [x] **Phase 순서 재편**
  - RequestCoordinator(구 12-1)와 OOB 서버(구 11-1)를 Phase 2로 이동
  - Phase 3 이전에 모든 안전망 구축

- [x] **Barrel exports 구조화**
  - `apps/agents/shared/types/index.ts` 로 타입 단일 진입점
  - 순환 의존 방지를 위해 `auth.ts`, `llm.ts`, `scope.ts`, `scan-state.ts` 분리

## 설계 개선

- [x] **LLM 비용 통제 강화**
  - 80% 경고 (`warn_ratio`), hard limit (`max_budget_usd`)
  - 프롬프트 길이 상한 (`max_prompt_chars`)
  - 재시도 실패 토큰 별도 회계 (`failed_request_tokens`)

- [x] **에이전트 간 상태 공유 계약**
  - `AgentDependencies` 인터페이스 정의
  - `BaseAgent` / `BaseVulnAgent` 공통 베이스
  - `SessionStore`, `StateLedger`, `TaskTree` 공유 저장소

- [x] **순환 의존 제거**
  - `auth-handler.ts` ↔ `tools/auth/*` 순환 제거
  - 타입은 `shared/types/auth.ts`로 분리, 드라이버만 tools 아래

- [x] **Race condition 안전장치**
  - `scope.constraints.simulate_only` 플래그
  - CLI `--simulate-only` 옵션
  - VulnRaceAgent에서 simulate_only 체크

## 재편된 Phase 완료 현황

- [x] **Phase 0**: 스캐폴딩 + 완전한 타입
- [x] **Phase 1**: 멀티 공급자 LLM 클라이언트 (3개 공급자, 비용 가드)
- [x] **Phase 2**: RequestCoordinator + ScopeGuard + OOB 서버 (DNS/HTTP)
- [x] **Phase 3**: CLI + 오케스트레이터 + 상태머신 + Task Tree + Checkpoint
- [x] **Phase 4**: Recon (Static: AST 대체 휴리스틱, Taint, Secrets, SCA / Dynamic: 엔드포인트 발견, 기술스택, WAF)
- [x] **Phase 5**: 5개 VULN 에이전트 (Injection, Auth, Authz, SSRF, XSS)
- [x] **Phase 6**: Exploit Engine + Validator + Attack Playbooks (JWT/NoSQL/CMDi/Mass-Assign) + Blind exploit + State ledger
- [x] **Phase 7**: Chain Synthesizer + Metacog + Reporter (CVSS, SARIF, 3종 보고서)
- [x] **Phase 8**: 고급 모듈 (LLM 보안, 파일 업로드, Race, Misc, 인증 드라이버 일괄)
- [x] **Phase 9**: Docker 인프라 + CI/CD (GitHub Actions) + XBOW 벤치마크 러너

## 알려진 제약

- **SSL 인증서 이슈**로 `npm install`이 로컬 환경에서 매우 느림. 네트워크 환경 문제 해결 후 `npm run typecheck` 로 검증 가능.
- AST 파서는 `tree-sitter` 대신 regex 기반 휴리스틱 사용 (tree-sitter wasm 번들 도입 시 정확도 향상 가능).
- XBOW 챌린지 파일 (`benchmark/xbow-challenges.json`) 은 외부 데이터셋이므로 벤치마크 실행 전 별도 배치 필요.
- Redaction layer는 **사용자 의도에 따라 의도적으로 구현하지 않음** (로그에 prompt/response 원문 기록 허용).

## 다음 단계 권장

1. `npm install` 완료 후 `npm run typecheck` 로 타입 에러 0 확인
2. `npm test` 로 단위 테스트 통과 확인
3. `docker compose up oob-server` 로 OOB 서버 격리 기동
4. Juice Shop 또는 crAPI 타겟으로 통합 테스트 실행
5. XBOW 챌린지 데이터셋 배치 후 `npm run benchmark` 실행
