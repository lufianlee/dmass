import { spawn } from 'child_process';
import { create_logger } from '../apps/agents/shared/logger';
import { get_ua_args } from './tool-ua-args';

const logger = create_logger('ffuf');

export interface FFUFResult {
  input: Record<string, string>;
  position: number;
  status: number;
  length: number;
  words: number;
  lines: number;
  content_type?: string;
  redirectlocation?: string;
  url: string;
}

export class FFUFRunner {
  async run(
    target_url: string,
    wordlist_path: string,
    options: {
      match_status?: string;
      max_rps?: number;
      timeout_sec?: number;
      extra_args?: string[];
    } = {},
  ): Promise<FFUFResult[]> {
    const args = [
      '-u', target_url,
      '-w', wordlist_path,
      '-mc', options.match_status ?? '200,301,302,403,405',
      '-rate', String(options.max_rps ?? 20),
      '-timeout', '10',
      '-of', 'json',
      ...get_ua_args('ffuf'),
      ...(options.extra_args ?? []),
    ];

    return new Promise((resolve) => {
      const child = spawn('ffuf', args, { timeout: (options.timeout_sec ?? 300) * 1000 });
      let stdout = '';
      let stderr = '';
      child.stdout.on('data', (d: Buffer) => (stdout += d.toString()));
      child.stderr.on('data', (d: Buffer) => (stderr += d.toString()));
      child.on('error', (err) => {
        logger.warn({ message: 'ffuf 실행 실패', error: err.message });
        resolve([]);
      });
      child.on('close', () => {
        try {
          const match = stdout.match(/\{[\s\S]*\}/);
          if (!match) {
            logger.debug({ message: 'ffuf 출력에 JSON 없음', stderr: stderr.slice(0, 200) });
            resolve([]);
            return;
          }
          const parsed = JSON.parse(match[0]) as { results?: FFUFResult[] };
          resolve(parsed.results ?? []);
        } catch (err) {
          logger.warn({
            message: 'ffuf JSON 파싱 실패',
            error: err instanceof Error ? err.message : String(err),
          });
          resolve([]);
        }
      });
    });
  }
}
