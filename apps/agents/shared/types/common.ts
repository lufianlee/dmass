// ── 스캔 모드 ──────────────────────────────────────────────
export type ScanMode = 'whitebox' | 'blackbox' | 'hybrid';

export type ScanPhase =
  | 'INIT'
  | 'RECON'
  | 'ANALYSIS'
  | 'EXPLOITATION'
  | 'VALIDATION'
  | 'CHAIN_SYNTHESIS'
  | 'REPORTING'
  | 'DONE';

// ── 취약점 카테고리 ────────────────────────────────────────
export type VulnCategory =
  | 'SQL_INJECTION'
  | 'NOSQL_INJECTION'
  | 'COMMAND_INJECTION'
  | 'SSTI'
  | 'XXE'
  | 'HTTP_SMUGGLING'
  | 'PROTOTYPE_POLLUTION'
  | 'GRAPHQL_INJECTION'
  | 'LDAP_INJECTION'
  | 'XPATH_INJECTION'
  | 'EMAIL_INJECTION'
  | 'HOST_HEADER_INJECTION'
  | 'BROKEN_AUTH'
  | 'JWT_VULNERABILITY'
  | 'OAUTH_ABUSE'
  | 'SAML_ATTACK'
  | 'PASSWORD_RESET_FLAW'
  | 'SESSION_MANAGEMENT'
  | 'DEFAULT_CREDENTIALS'
  | 'ACCOUNT_ENUMERATION'
  | 'IDOR'
  | 'BOLA'
  | 'BFLA'
  | 'MASS_ASSIGNMENT'
  | 'PATH_TRAVERSAL'
  | 'FILE_UPLOAD'
  | 'SSRF'
  | 'BLIND_SSRF'
  | 'CLOUD_METADATA_EXPOSURE'
  | 'XSS_REFLECTED'
  | 'XSS_STORED'
  | 'XSS_DOM'
  | 'DESERIALIZATION'
  | 'RACE_CONDITION'
  | 'CORS_MISCONFIGURATION'
  | 'CSP_WEAK'
  | 'WEBSOCKET_VULNERABILITY'
  | 'CACHE_POISONING'
  | 'SECRETS_EXPOSURE'
  | 'VULNERABLE_DEPENDENCY'
  | 'BUSINESS_LOGIC'
  | 'CLICKJACKING'
  | 'INFORMATION_DISCLOSURE'
  | 'OPEN_REDIRECT'
  | 'SUBDOMAIN_TAKEOVER'
  | 'TLS_WEAK'
  | 'IAC_MISCONFIGURATION'
  | 'LLM_PROMPT_INJECTION'
  | 'LLM_INDIRECT_INJECTION'
  | 'LLM_SYSTEM_PROMPT_LEAKAGE'
  | 'LLM_OUTPUT_INJECTION'
  | 'LLM_RAG_POISONING'
  | 'VERB_TAMPERING'
  | 'BACKUP_FILE_EXPOSURE'
  | 'SECURITY_HEADER_MISSING'
  | 'ATTACK_CHAIN';

export type FindingStatus =
  | 'hypothesis'
  | 'confirmed'
  | 'validated'
  | 'false_positive'
  | 'probable';

export type Severity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFO';

// ── HTTP 요청/응답 구조 ────────────────────────────────────
export interface HttpRequest {
  method: string;
  url: string;
  headers: Record<string, string>;
  body?: string;
}

export interface HttpResponse {
  status: number;
  headers: Record<string, string>;
  body: string;
  timing_ms: number;
}

// ── 증거 구조 ──────────────────────────────────────────────
export interface WhiteboxEvidence {
  file: string;
  line: number;
  code_snippet: string;
  flow_path: string;
  cwe: string;
}

export interface BlackboxEvidence {
  request: HttpRequest;
  response: HttpResponse;
  timing_ms: number;
  screenshot_path?: string;
  har_path?: string;
  curl_command?: string;
}

// ── Finding ────────────────────────────────────────────────
export interface Finding {
  id: string;
  category: VulnCategory;
  status: FindingStatus;
  confidence: number;
  severity: Severity;
  title: string;
  description: string;
  evidence: {
    whitebox?: WhiteboxEvidence;
    blackbox?: BlackboxEvidence;
  };
  cwe: string;
  cvss_vector: string;
  cvss_score: number;
  payload: string;
  reproduction_steps: string[];
  chain_potential: 'none' | 'low' | 'medium' | 'high';
  remediation: string;
  owasp_category: string;
  created_at: string;
}

// ── 쿠키 저장소 ────────────────────────────────────────────
export interface CookieJar {
  cookies: Array<{
    name: string;
    value: string;
    domain: string;
    path: string;
    httponly: boolean;
    secure: boolean;
  }>;
}

// ── 체인 후보 ──────────────────────────────────────────────
export interface ChainCandidate {
  id: string;
  component_finding_ids: string[];
  chain_type: string;
  estimated_severity: Severity;
  escalation_path: string[];
  validated: boolean;
}

// ── Task-Tree ──────────────────────────────────────────────
export interface TaskNode {
  id: string;
  phase: ScanPhase;
  description: string;
  status: 'pending' | 'active' | 'blocked' | 'confirmed' | 'failed' | 'false_positive';
  confidence: number;
  evidence: Finding[];
  next_actions: string[];
  blocking_reason?: string;
  parent_id?: string;
  children: TaskNode[];
  priority_score: number;
  created_at: string;
  updated_at: string;
}

// ── 상태 레저 (멀티스텝 보존) ──────────────────────────────
export interface StateLedger {
  step: number;
  completed: string[];
  current_objective: string;
  session_tokens: Record<string, string>;
  discovered_paths: string[];
  next_required: string;
  last_updated: string;
}

// ── 에이전트 출력 ──────────────────────────────────────────
export interface AgentOutput {
  agent_id: string;
  phase: ScanPhase;
  reasoning: string;
  findings: Finding[];
  coverage_assessment: {
    tested_categories: VulnCategory[];
    untested_categories: VulnCategory[];
  };
  next_actions: string[];
  confidence_distribution: Record<string, number>;
  execution_time_ms: number;
}

// ── 타겟 설정 ──────────────────────────────────────────────
export interface TargetConfig {
  url?: string;
  repo_path?: string;
  cloud_provider?: 'aws' | 'gcp' | 'azure' | 'unknown';
  label?: string;
}
