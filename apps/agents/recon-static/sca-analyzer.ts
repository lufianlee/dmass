import fs from 'fs';
import path from 'path';
import type { SCAFinding } from './types';
import { create_http_client } from '../shared/http-client';
import { create_logger } from '../shared/logger';

const logger = create_logger('sca-analyzer');

interface Dependency {
  name: string;
  version: string;
  ecosystem: 'npm' | 'pypi' | 'maven' | 'go' | 'rubygems' | 'composer';
}

export class SCAAnalyzer {
  private client = create_http_client({
    baseURL: 'https://api.osv.dev',
    timeout: 15000,
  });

  async analyze(repo_path: string): Promise<SCAFinding[]> {
    const deps = this.collect_dependencies(repo_path);
    if (deps.length === 0) {
      logger.info({ message: 'SCA: 의존성 발견 없음', repo_path });
      return [];
    }

    logger.info({ message: 'SCA 분석 시작', total_deps: deps.length });

    const findings: SCAFinding[] = [];
    // OSV API 호출 (batch)
    for (const dep of deps) {
      try {
        const vulns = await this.query_osv(dep);
        for (const v of vulns) {
          findings.push({
            package_name: dep.name,
            installed_version: dep.version,
            ecosystem: dep.ecosystem,
            cve_id: v.aliases?.[0] ?? v.id,
            severity: this.severity_from_osv(v),
            reachable: false, // Call Graph 분석 전에는 판단 불가
            entry_path: null,
            description: v.summary ?? v.details?.slice(0, 500) ?? '',
          });
        }
      } catch (err) {
        logger.debug({
          message: 'OSV 조회 실패',
          dep: dep.name,
          error: err instanceof Error ? err.message : String(err),
        });
      }
    }

    logger.info({ message: 'SCA 분석 완료', findings: findings.length });
    return findings;
  }

  private collect_dependencies(repo_path: string): Dependency[] {
    const deps: Dependency[] = [];

    // package.json / package-lock.json
    const pkg_json = path.join(repo_path, 'package.json');
    if (fs.existsSync(pkg_json)) {
      try {
        const raw = JSON.parse(fs.readFileSync(pkg_json, 'utf-8')) as {
          dependencies?: Record<string, string>;
          devDependencies?: Record<string, string>;
        };
        const all = { ...(raw.dependencies ?? {}), ...(raw.devDependencies ?? {}) };
        for (const [name, version] of Object.entries(all)) {
          deps.push({ name, version: this.clean_version(version), ecosystem: 'npm' });
        }
      } catch (err) {
        logger.debug({ message: 'package.json 파싱 실패', error: err instanceof Error ? err.message : String(err) });
      }
    }

    // requirements.txt
    const req_txt = path.join(repo_path, 'requirements.txt');
    if (fs.existsSync(req_txt)) {
      try {
        const content = fs.readFileSync(req_txt, 'utf-8');
        const lines = content.split('\n').filter((l) => l.trim() && !l.startsWith('#'));
        for (const line of lines) {
          const match = line.match(/^([a-zA-Z0-9_\-.]+)\s*(?:[<>=!~]+\s*)?([0-9a-zA-Z.]*)/);
          if (match) {
            deps.push({ name: match[1], version: match[2] || '*', ecosystem: 'pypi' });
          }
        }
      } catch {
        // ignore
      }
    }

    // go.mod
    const go_mod = path.join(repo_path, 'go.mod');
    if (fs.existsSync(go_mod)) {
      try {
        const content = fs.readFileSync(go_mod, 'utf-8');
        const require_re = /\trequire\s+([^\s]+)\s+([^\s]+)|^\s+([^\s]+)\s+([^\s]+)\s*(?:\/\/ indirect)?/gm;
        let m: RegExpExecArray | null;
        while ((m = require_re.exec(content)) !== null) {
          const name = m[1] ?? m[3];
          const version = m[2] ?? m[4];
          if (name && version && name.includes('.') && !name.startsWith('//')) {
            deps.push({ name, version: this.clean_version(version), ecosystem: 'go' });
          }
        }
      } catch {
        // ignore
      }
    }

    // Gemfile
    const gemfile = path.join(repo_path, 'Gemfile');
    if (fs.existsSync(gemfile)) {
      try {
        const content = fs.readFileSync(gemfile, 'utf-8');
        const gem_re = /^\s*gem\s+['"]([^'"]+)['"](?:\s*,\s*['"]([^'"]+)['"])?/gm;
        let m: RegExpExecArray | null;
        while ((m = gem_re.exec(content)) !== null) {
          deps.push({
            name: m[1],
            version: this.clean_version(m[2] ?? '*'),
            ecosystem: 'rubygems',
          });
        }
      } catch {
        // ignore
      }
    }

    return deps;
  }

  private clean_version(version: string): string {
    return version.replace(/^[\^~>=<]+/, '').trim();
  }

  private severity_from_osv(v: {
    severity?: Array<{ type: string; score: string }>;
  }): string {
    const cvss_entry = v.severity?.find((s) => s.type === 'CVSS_V3');
    if (!cvss_entry) return 'UNKNOWN';
    const score = parseFloat(cvss_entry.score);
    if (isNaN(score)) return 'UNKNOWN';
    if (score >= 9) return 'CRITICAL';
    if (score >= 7) return 'HIGH';
    if (score >= 4) return 'MEDIUM';
    return 'LOW';
  }

  private async query_osv(dep: Dependency): Promise<Array<{
    id: string;
    aliases?: string[];
    summary?: string;
    details?: string;
    severity?: Array<{ type: string; score: string }>;
  }>> {
    try {
      const payload = {
        package: { name: dep.name, ecosystem: this.ecosystem_osv_name(dep.ecosystem) },
        ...(dep.version && dep.version !== '*' ? { version: dep.version } : {}),
      };
      const resp = await this.client.post('/v1/query', payload);
      if (resp.status !== 200) return [];
      const data = resp.data as { vulns?: unknown[] };
      return (data.vulns ?? []) as Array<{
        id: string;
        aliases?: string[];
        summary?: string;
        details?: string;
        severity?: Array<{ type: string; score: string }>;
      }>;
    } catch (err) {
      throw new Error(`OSV API 실패: ${err instanceof Error ? err.message : String(err)}`);
    }
  }

  private ecosystem_osv_name(eco: Dependency['ecosystem']): string {
    const mapping: Record<Dependency['ecosystem'], string> = {
      npm: 'npm',
      pypi: 'PyPI',
      maven: 'Maven',
      go: 'Go',
      rubygems: 'RubyGems',
      composer: 'Packagist',
    };
    return mapping[eco];
  }
}
