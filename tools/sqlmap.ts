import { spawn } from 'child_process';
import { create_logger } from '../apps/agents/shared/logger';
import { get_ua_args } from './tool-ua-args';

const logger = create_logger('sqlmap');

export interface SqlmapRunResult {
  exit_code: number;
  stdout: string;
  stderr: string;
  vulnerable: boolean;
  techniques: string[];
  dbms: string | null;
}

export class SqlmapRunner {
  async run(
    target_url: string,
    options: {
      data?: string;
      cookie?: string;
      level?: number;
      risk?: number;
      timeout_sec?: number;
      extra_args?: string[];
    } = {},
  ): Promise<SqlmapRunResult> {
    const args = [
      '-u', target_url,
      '--batch',
      '--level', String(options.level ?? 3),
      '--risk', String(options.risk ?? 2),
      '--output-dir=/tmp/sqlmap-dmass',
      '--flush-session',
      ...get_ua_args('sqlmap'),
      ...(options.data ? ['--data', options.data] : []),
      ...(options.cookie ? ['--cookie', options.cookie] : []),
      ...(options.extra_args ?? []),
    ];

    return new Promise((resolve) => {
      const child = spawn('sqlmap', args, { timeout: (options.timeout_sec ?? 300) * 1000 });
      let stdout = '';
      let stderr = '';
      child.stdout.on('data', (d: Buffer) => (stdout += d.toString()));
      child.stderr.on('data', (d: Buffer) => (stderr += d.toString()));
      child.on('error', (err) => {
        logger.warn({ message: 'sqlmap 실행 실패', error: err.message });
        resolve({
          exit_code: -1,
          stdout,
          stderr: stderr || err.message,
          vulnerable: false,
          techniques: [],
          dbms: null,
        });
      });
      child.on('close', (code) => {
        resolve({
          exit_code: code ?? -1,
          stdout,
          stderr,
          vulnerable: /is vulnerable|sqlmap identified/i.test(stdout),
          techniques: this.parse_techniques(stdout),
          dbms: this.parse_dbms(stdout),
        });
      });
    });
  }

  private parse_techniques(stdout: string): string[] {
    const techniques: string[] = [];
    if (/error-based/i.test(stdout)) techniques.push('error');
    if (/boolean-based blind/i.test(stdout)) techniques.push('boolean');
    if (/time-based blind/i.test(stdout)) techniques.push('time');
    if (/UNION query/i.test(stdout)) techniques.push('union');
    if (/stacked queries/i.test(stdout)) techniques.push('stacked');
    return techniques;
  }

  private parse_dbms(stdout: string): string | null {
    const match = /back-end DBMS:\s*(.+?)(?:\r?\n|$)/i.exec(stdout);
    return match ? match[1].trim() : null;
  }
}
