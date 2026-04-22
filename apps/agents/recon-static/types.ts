export interface EntryPoint {
  method: string;
  path: string;
  handler_file: string;
  handler_line: number;
  params: Array<{
    name: string;
    type: string;
    source: 'path' | 'query' | 'body' | 'header' | 'cookie';
  }>;
  auth_required: boolean;
  auth_mechanism: string | null;
  accepts_file_upload: boolean;
}

export interface TaintFlow {
  finding_id: string;
  source: {
    file: string;
    line: number;
    type: string; // 'request_param', 'request_body', 'header', 'cookie', 'db_value'
    name: string;
  };
  sink: {
    file: string;
    line: number;
    type: string; // 'SQL_SINK', 'CMD_SINK', 'FILE_SINK', etc.
    name: string;
  };
  sanitizations: string[];
  bypass_feasibility: 'LOW' | 'MEDIUM' | 'HIGH';
  confidence: number;
  cwe: string;
  path: string[];
}

export interface SecretFinding {
  file: string;
  line: number;
  kind: string;
  snippet: string;
  confidence: number;
  liveness_verified: boolean | null;
}

export interface SCAFinding {
  package_name: string;
  installed_version: string;
  ecosystem: string;
  cve_id: string;
  severity: string;
  reachable: boolean;
  entry_path: string | null;
  description: string;
}

export interface BusinessInvariant {
  id: string;
  statement: string;
  evidence_location: { file: string; line: number };
  invariant_type:
    | 'ownership'
    | 'monetary'
    | 'state_machine'
    | 'rate_limit'
    | 'privilege'
    | 'data_isolation'
    | 'temporal';
  violation_scenario: string;
  test_payloads: string[];
  owasp_category: string;
}
