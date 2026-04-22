import fs from 'fs';
import path from 'path';
import type { SecretFinding } from './types';
import { create_logger } from '../shared/logger';

const logger = create_logger('secrets-scanner');

// ── Regex 패턴 (실전 빈출) ────────────────────────────────
const SECRET_PATTERNS: Record<string, RegExp> = {
  aws_access_key:     /\bAKIA[0-9A-Z]{16}\b/g,
  aws_secret_key:     /(?<![A-Za-z0-9])[A-Za-z0-9/+=]{40}(?![A-Za-z0-9/+=])/g,
  github_token:       /\bghp_[A-Za-z0-9]{36}\b/g,
  github_pat:         /\bgithub_pat_[A-Za-z0-9_]{82}\b/g,
  github_oauth:       /\bgho_[A-Za-z0-9]{36}\b/g,
  gcp_api_key:        /\bAIza[0-9A-Za-z\-_]{35}\b/g,
  jwt:                /\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*\b/g,
  private_key:        /-----BEGIN (RSA |EC |DSA |OPENSSH |)?PRIVATE KEY-----/g,
  slack_token:        /\bxox[baprs]-[A-Za-z0-9-]{10,48}\b/g,
  stripe_live:        /\bsk_live_[A-Za-z0-9]{24,}\b/g,
  stripe_test:        /\bsk_test_[A-Za-z0-9]{24,}\b/g,
  stripe_publishable: /\bpk_(?:live|test)_[A-Za-z0-9]{24,}\b/g,
  generic_api_key:    /[aA][pP][iI][_\-]?[kK][eE][yY]\s*[=:]\s*['"]?[A-Za-z0-9_\-]{16,}['"]?/g,
  generic_password:   /[pP]ass(?:word|wd)?\s*[=:]\s*['"][^\s'"]{8,}['"]/g,
  square_access:      /\bsq0atp-[A-Za-z0-9\-_]{22}\b/g,
  mailchimp:          /\b[a-f0-9]{32}-us[0-9]{1,2}\b/g,
  twilio_sid:         /\bAC[a-f0-9]{32}\b/g,
  sendgrid:           /\bSG\.[A-Za-z0-9\-_]{22}\.[A-Za-z0-9\-_]{43}\b/g,
  heroku:             /\bheroku[a-z0-9]{32}\b/gi,
  connection_string:  /(?:mongodb|mysql|postgres(?:ql)?|redis|rediss|amqp|amqps):\/\/[^\s'"]{8,}/g,
};

// False positive 패턴 (무시)
const IGNORE_PATTERNS = [
  /example\.com/i,
  /your[\-_]?(api|key|secret|token)/i,
  /placeholder|dummy|sample|test123|changeme/i,
  /\$\{[A-Z_]+\}/, // env placeholder
  /XXXX+/,
  /\bnull\b|\bundefined\b/i,
];

const SCAN_EXTENSIONS = new Set([
  '.js', '.ts', '.jsx', '.tsx', '.mjs', '.cjs',
  '.py', '.rb', '.go', '.java', '.kt', '.scala',
  '.php', '.cs', '.cpp', '.c', '.h', '.hpp',
  '.json', '.yaml', '.yml', '.toml', '.ini',
  '.env', '.env.local', '.env.production', '.env.development',
  '.md', '.txt', '.conf', '.config',
  '.pem', '.key', '.crt',
]);

const SKIP_DIRECTORIES = new Set([
  'node_modules', 'dist', 'build', '.git', 'venv', '.venv',
  'vendor', 'target', '__pycache__', '.next', '.nuxt',
  'coverage', '.pytest_cache',
]);

const MAX_FILE_SIZE = 5 * 1024 * 1024; // 5MB

export class SecretsScanner {
  async scan_directory(root: string): Promise<SecretFinding[]> {
    const findings: SecretFinding[] = [];

    try {
      await this.walk(root, findings);
    } catch (err) {
      logger.warn({
        message: 'secrets 스캔 중 오류',
        root,
        error: err instanceof Error ? err.message : String(err),
      });
    }

    logger.info({ message: 'Secrets 스캔 완료', root, count: findings.length });
    return findings;
  }

  private async walk(dir: string, findings: SecretFinding[]): Promise<void> {
    let entries: fs.Dirent[];
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }

    for (const entry of entries) {
      const full = path.join(dir, entry.name);

      if (entry.isDirectory()) {
        if (SKIP_DIRECTORIES.has(entry.name)) continue;
        if (entry.name.startsWith('.') && entry.name !== '.env') continue;
        await this.walk(full, findings);
        continue;
      }

      if (!entry.isFile()) continue;

      const ext = path.extname(entry.name).toLowerCase();
      const is_env = entry.name.startsWith('.env') || ext === '.env';
      if (!SCAN_EXTENSIONS.has(ext) && !is_env) continue;

      try {
        const stat = fs.statSync(full);
        if (stat.size > MAX_FILE_SIZE) continue;

        const content = fs.readFileSync(full, 'utf-8');
        this.scan_content(full, content, findings);
      } catch {
        // 파일 읽기 실패는 무시
      }
    }
  }

  scan_content(file_path: string, content: string, findings: SecretFinding[]): void {
    const lines = content.split('\n');

    for (const [kind, pattern] of Object.entries(SECRET_PATTERNS)) {
      pattern.lastIndex = 0; // global regex 상태 초기화
      let match: RegExpExecArray | null;
      while ((match = pattern.exec(content)) !== null) {
        const snippet = match[0];
        if (this.is_false_positive(snippet)) continue;

        const offset = match.index;
        const line_num = content.substring(0, offset).split('\n').length;
        const line_content = lines[line_num - 1] ?? '';

        findings.push({
          file: file_path,
          line: line_num,
          kind,
          snippet: this.redact(snippet, line_content),
          confidence: this.score_confidence(kind, snippet, line_content),
          liveness_verified: null,
        });
      }
    }
  }

  private is_false_positive(snippet: string): boolean {
    return IGNORE_PATTERNS.some((p) => p.test(snippet));
  }

  private redact(snippet: string, _line: string): string {
    // 로그/보고서에 전체 노출하지 않도록 중간만 남기고 마스킹
    if (snippet.length <= 8) return snippet;
    return `${snippet.slice(0, 4)}...${snippet.slice(-4)}`;
  }

  private score_confidence(kind: string, snippet: string, line: string): number {
    // AWS 키, GitHub 토큰 등 엄격한 패턴은 confidence 높음
    const strict_patterns = [
      'aws_access_key', 'github_token', 'github_pat', 'github_oauth',
      'gcp_api_key', 'private_key', 'stripe_live', 'slack_token',
    ];
    if (strict_patterns.includes(kind)) return 0.95;

    // generic/password 패턴은 더 낮은 confidence
    if (kind.startsWith('generic_')) {
      if (line.includes('example') || line.includes('test')) return 0.3;
      return 0.65;
    }

    // JWT는 형태만으로는 시크릿인지 불명 (exp 검증 등 추가 필요)
    if (kind === 'jwt') return 0.7;

    return 0.8;
  }
}
