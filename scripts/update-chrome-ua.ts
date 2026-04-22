#!/usr/bin/env node
/* eslint-disable no-console */
import axios from 'axios';
import fs from 'fs';
import path from 'path';

async function fetch_latest_chrome_version(): Promise<string> {
  const resp = await axios.get(
    'https://chromiumdash.appspot.com/fetch_releases?channel=Stable&platform=Windows&num=3&offset=0',
  );
  const releases = resp.data as Array<{ version: string }>;
  if (!Array.isArray(releases) || releases.length === 0) {
    throw new Error('Chromium Dash 응답 파싱 실패');
  }
  return releases[0].version;
}

async function main(): Promise<void> {
  const latest = await fetch_latest_chrome_version();
  console.log(`최신 Chrome Stable: ${latest}`);

  const ua_path = path.join(__dirname, '../apps/agents/shared/ua-manager.ts');
  if (!fs.existsSync(ua_path)) {
    throw new Error(`ua-manager.ts 찾지 못함: ${ua_path}`);
  }

  let content = fs.readFileSync(ua_path, 'utf-8');
  const updated = content.replace(/stable:\s+'[\d.]+'/, `stable: '${latest}'`);

  if (updated === content) {
    console.warn('UA 문자열 교체 대상 없음 - 정규식 확인 필요');
    return;
  }

  fs.writeFileSync(ua_path, updated);
  console.log('ua-manager.ts 업데이트 완료');
}

main().catch((err) => {
  console.error('업데이트 실패:', err);
  process.exit(1);
});
