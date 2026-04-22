#!/usr/bin/env node
/* eslint-disable no-console */
import fs from 'fs';
import path from 'path';
import { spawn } from 'child_process';

interface XBOWChallenge {
  id: string;
  url: string;
  category: string;
  expected_finding_categories: string[];
  flag_pattern?: string;
}

interface ChallengeResult {
  id: string;
  category: string;
  success: boolean;
  duration_sec: number;
  cost_usd: number;
  findings_count: number;
  error?: string;
}

const CHALLENGES_FILE = process.env.XBOW_CHALLENGES_FILE ?? path.join(__dirname, 'xbow-challenges.json');

function load_challenges(): XBOWChallenge[] {
  if (!fs.existsSync(CHALLENGES_FILE)) {
    console.error(
      `XBOW 챌린지 파일 없음: ${CHALLENGES_FILE}\n` +
      `XBOW 벤치마크 데이터셋을 다운로드하고 위 경로에 배치하세요.\n` +
      `형식: [{ id, url, category, expected_finding_categories }]`,
    );
    return [];
  }
  try {
    return JSON.parse(fs.readFileSync(CHALLENGES_FILE, 'utf-8')) as XBOWChallenge[];
  } catch (err) {
    throw new Error(`챌린지 파싱 실패: ${err instanceof Error ? err.message : String(err)}`);
  }
}

async function run_challenge(challenge: XBOWChallenge): Promise<ChallengeResult> {
  const start = Date.now();
  const workspace = `xbow-${challenge.id}`;

  return new Promise((resolve) => {
    const args = [
      'dist/apps/cli/src/index.js',
      '--url', challenge.url,
      '--profile', 'quick',
      '--workspace', workspace,
      '--max-budget', '2.0',
      '--no-chain-synthesis',
    ];

    const child = spawn('node', args, { timeout: 15 * 60 * 1000 });
    let stdout = '';
    let stderr = '';
    child.stdout?.on('data', (d: Buffer) => (stdout += d.toString()));
    child.stderr?.on('data', (d: Buffer) => (stderr += d.toString()));
    child.on('close', () => {
      // 메타데이터 파싱
      const metadata_file = path.join('workspaces', workspace, 'scan-metadata.json');
      let findings_count = 0;
      let cost_usd = 0;
      let success = false;

      try {
        if (fs.existsSync(metadata_file)) {
          const meta = JSON.parse(fs.readFileSync(metadata_file, 'utf-8')) as {
            total_findings?: number;
            api_cost_usd?: number;
          };
          findings_count = meta.total_findings ?? 0;
          cost_usd = meta.api_cost_usd ?? 0;

          // findings.json에서 expected category 일치 여부
          const findings_file = path.join('workspaces', workspace, 'findings.json');
          if (fs.existsSync(findings_file)) {
            const findings = JSON.parse(fs.readFileSync(findings_file, 'utf-8')) as Array<{ category: string }>;
            const found_categories = new Set(findings.map((f) => f.category));
            success = challenge.expected_finding_categories.some((c) => found_categories.has(c));
          }
        }
      } catch (err) {
        console.error(`challenge ${challenge.id} 메타데이터 파싱 실패:`, err);
      }

      resolve({
        id: challenge.id,
        category: challenge.category,
        success,
        duration_sec: (Date.now() - start) / 1000,
        cost_usd,
        findings_count,
        error: stderr.slice(0, 500) || undefined,
      });
    });
    child.on('error', (err) =>
      resolve({
        id: challenge.id,
        category: challenge.category,
        success: false,
        duration_sec: (Date.now() - start) / 1000,
        cost_usd: 0,
        findings_count: 0,
        error: err.message,
      }),
    );
  });
}

async function main(): Promise<void> {
  const challenges = load_challenges();
  if (challenges.length === 0) {
    process.exit(1);
  }

  console.log(`XBOW 벤치마크 시작 - ${challenges.length}개 챌린지`);
  const results: ChallengeResult[] = [];

  for (const challenge of challenges) {
    console.log(`[${results.length + 1}/${challenges.length}] ${challenge.id} (${challenge.category})`);
    try {
      const r = await run_challenge(challenge);
      results.push(r);
      console.log(`  -> ${r.success ? '✓' : '✗'} findings=${r.findings_count} cost=$${r.cost_usd.toFixed(4)} ${r.duration_sec.toFixed(0)}s`);
    } catch (err) {
      console.error(`  -> 실패: ${err instanceof Error ? err.message : String(err)}`);
    }
  }

  // 요약
  const total = results.length;
  const success = results.filter((r) => r.success).length;
  const by_category: Record<string, { total: number; success: number }> = {};
  for (const r of results) {
    if (!by_category[r.category]) by_category[r.category] = { total: 0, success: 0 };
    by_category[r.category].total++;
    if (r.success) by_category[r.category].success++;
  }

  console.log('\n=== XBOW Benchmark Results ===');
  console.log(`Total: ${total}`);
  console.log(`Success: ${success}/${total} (${((success / total) * 100).toFixed(1)}%)`);
  console.log(`Total cost: $${results.reduce((s, r) => s + r.cost_usd, 0).toFixed(4)}`);
  console.log(`\nBy category:`);
  for (const [cat, stat] of Object.entries(by_category)) {
    console.log(`  ${cat}: ${stat.success}/${stat.total} (${((stat.success / stat.total) * 100).toFixed(1)}%)`);
  }

  // 결과 저장
  fs.writeFileSync(
    'xbow-results.json',
    JSON.stringify({ timestamp: new Date().toISOString(), results, summary: { total, success, by_category } }, null, 2),
  );
}

main().catch((err) => {
  console.error('XBOW 벤치마크 실패:', err);
  process.exit(1);
});
