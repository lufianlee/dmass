// Chrome 버전 데이터 (2026년 4월 기준 최신 Stable 채널)
// 업데이트 명령: npm run update-ua
const CHROME_VERSIONS = {
  stable: '135.0.7049.100',
  prev1: '134.0.6998.178',
  prev2: '133.0.6943.141',
};

// 플랫폼별 실제 브라우저 UA 풀 (실제 사용자 트래픽 비율 가중치)
export const UA_POOL: Array<{ ua: string; weight: number; platform: string }> = [
  {
    ua: `Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/${CHROME_VERSIONS.stable} Safari/537.36`,
    weight: 35,
    platform: 'Windows',
  },
  {
    ua: `Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/${CHROME_VERSIONS.prev1} Safari/537.36`,
    weight: 10,
    platform: 'Windows',
  },
  {
    ua: `Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/${CHROME_VERSIONS.stable} Safari/537.36 Edg/135.0.3049.84`,
    weight: 8,
    platform: 'Windows-Edge',
  },
  {
    ua: `Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/${CHROME_VERSIONS.stable} Safari/537.36`,
    weight: 20,
    platform: 'macOS',
  },
  {
    ua: `Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/${CHROME_VERSIONS.prev1} Safari/537.36`,
    weight: 6,
    platform: 'macOS',
  },
  {
    ua: `Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/${CHROME_VERSIONS.stable} Safari/537.36`,
    weight: 12,
    platform: 'Linux',
  },
  {
    ua: `Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:125.0) Gecko/20100101 Firefox/125.0`,
    weight: 5,
    platform: 'Linux-Firefox',
  },
  {
    ua: `Mozilla/5.0 (Linux; Android 14; Pixel 8 Pro) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/${CHROME_VERSIONS.stable} Mobile Safari/537.36`,
    weight: 4,
    platform: 'Android',
  },
];

function weighted_random(): string {
  const total = UA_POOL.reduce((s, e) => s + e.weight, 0);
  let rand = Math.random() * total;
  for (const entry of UA_POOL) {
    rand -= entry.weight;
    if (rand <= 0) return entry.ua;
  }
  return UA_POOL[0].ua;
}

export class UAManager {
  private readonly session_ua: string;
  private readonly session_lang: string;

  constructor() {
    this.session_ua = weighted_random();
    this.session_lang =
      Math.random() > 0.3 ? 'en-US,en;q=0.9' : 'en-US,en;q=0.9,ko;q=0.8';
  }

  get_headers(): Record<string, string> {
    return {
      'User-Agent': this.session_ua,
      Accept:
        'text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8',
      'Accept-Language': this.session_lang,
      'Accept-Encoding': 'gzip, deflate, br',
      Connection: 'keep-alive',
      'Upgrade-Insecure-Requests': '1',
      'Sec-Fetch-Dest': 'document',
      'Sec-Fetch-Mode': 'navigate',
      'Sec-Fetch-Site': 'none',
      'Sec-Fetch-User': '?1',
      'sec-ch-ua': this.get_ch_ua(),
      'sec-ch-ua-mobile': this.session_ua.includes('Mobile') ? '?1' : '?0',
      'sec-ch-ua-platform': this.get_ch_ua_platform(),
    };
  }

  get_api_headers(): Record<string, string> {
    return {
      'User-Agent': this.session_ua,
      Accept: 'application/json, text/plain, */*',
      'Accept-Language': this.session_lang,
      'Accept-Encoding': 'gzip, deflate, br',
      Connection: 'keep-alive',
      'sec-ch-ua': this.get_ch_ua(),
      'sec-ch-ua-mobile': this.session_ua.includes('Mobile') ? '?1' : '?0',
      'sec-ch-ua-platform': this.get_ch_ua_platform(),
    };
  }

  get session_user_agent(): string {
    return this.session_ua;
  }

  private get_ch_ua(): string {
    const major = CHROME_VERSIONS.stable.split('.')[0];
    return `"Google Chrome";v="${major}", "Chromium";v="${major}", "Not(A:Brand";v="24"`;
  }

  private get_ch_ua_platform(): string {
    if (this.session_ua.includes('Windows')) return '"Windows"';
    if (this.session_ua.includes('Macintosh')) return '"macOS"';
    if (this.session_ua.includes('Android')) return '"Android"';
    return '"Linux"';
  }
}

let _instance: UAManager | null = null;

export function get_ua_manager(): UAManager {
  if (!_instance) _instance = new UAManager();
  return _instance;
}

export function reset_ua_manager(): void {
  _instance = null;
}

export { CHROME_VERSIONS };
