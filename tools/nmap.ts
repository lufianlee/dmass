import { spawn } from 'child_process';
import xml2js from 'xml2js';
import { create_logger } from '../apps/agents/shared/logger';

const logger = create_logger('nmap');

export interface NmapPort {
  port: number;
  protocol: 'tcp' | 'udp';
  state: string;
  service: string;
  version: string;
  scripts: Record<string, string>;
}

export interface NmapResult {
  host: string;
  ports: NmapPort[];
  os_guess: string | null;
  raw_xml: string;
}

export class NmapRunner {
  async scan(host: string, options: { timeout_sec?: number; dry_run?: boolean } = {}): Promise<NmapResult> {
    const args = ['-sV', '-sC', '-p-', '--open', '--script', 'vuln', '-oX', '-', host];
    if (options.dry_run) {
      logger.info({ message: 'nmap dry-run', command: `nmap ${args.join(' ')}` });
      return { host, ports: [], os_guess: null, raw_xml: '' };
    }

    const xml = await new Promise<string>((resolve, reject) => {
      const child = spawn('nmap', args, { timeout: (options.timeout_sec ?? 300) * 1000 });
      let stdout = '';
      let stderr = '';
      child.stdout.on('data', (d: Buffer) => (stdout += d.toString()));
      child.stderr.on('data', (d: Buffer) => (stderr += d.toString()));
      child.on('error', (err) => reject(new Error(`nmap 실행 실패: ${err.message}`)));
      child.on('close', (code) => {
        if (code === 0 || stdout.includes('</nmaprun>')) {
          resolve(stdout);
        } else {
          reject(new Error(`nmap exit ${code}: ${stderr.slice(0, 200)}`));
        }
      });
    });

    return this.parse(xml, host);
  }

  private async parse(xml: string, host: string): Promise<NmapResult> {
    try {
      const parser = new xml2js.Parser({ explicitArray: false });
      const parsed = (await parser.parseStringPromise(xml)) as {
        nmaprun?: {
          host?: {
            ports?: { port?: unknown };
            os?: { osmatch?: unknown };
          };
        };
      };

      const host_data = parsed.nmaprun?.host;
      const ports_raw = host_data?.ports?.port;
      const ports_array = Array.isArray(ports_raw) ? ports_raw : ports_raw ? [ports_raw] : [];

      const ports: NmapPort[] = [];
      for (const p of ports_array) {
        const port_obj = p as {
          $: { portid: string; protocol: string };
          state: { $: { state: string } };
          service?: { $: { name?: string; version?: string } };
          script?: Array<{ $: { id: string; output: string } }> | { $: { id: string; output: string } };
        };
        const scripts: Record<string, string> = {};
        const script_list = Array.isArray(port_obj.script) ? port_obj.script : port_obj.script ? [port_obj.script] : [];
        for (const s of script_list) {
          scripts[s.$.id] = s.$.output;
        }
        ports.push({
          port: parseInt(port_obj.$.portid, 10),
          protocol: port_obj.$.protocol as 'tcp' | 'udp',
          state: port_obj.state.$.state,
          service: port_obj.service?.$.name ?? '',
          version: port_obj.service?.$.version ?? '',
          scripts,
        });
      }

      const os_match_raw = host_data?.os?.osmatch;
      const os_match = Array.isArray(os_match_raw) ? os_match_raw[0] : os_match_raw;
      const os_guess = (os_match as { $?: { name?: string } } | undefined)?.$?.name ?? null;

      return { host, ports, os_guess, raw_xml: xml };
    } catch (err) {
      logger.warn({
        message: 'nmap XML 파싱 실패',
        error: err instanceof Error ? err.message : String(err),
      });
      return { host, ports: [], os_guess: null, raw_xml: xml };
    }
  }
}
