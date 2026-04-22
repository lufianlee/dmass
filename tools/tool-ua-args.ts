import { get_ua_manager } from '../apps/agents/shared/ua-manager';

export type ExternalTool = 'curl' | 'sqlmap' | 'ffuf' | 'dalfox' | 'nuclei' | 'httpx' | 'subfinder';

export function get_ua_args(tool: ExternalTool): string[] {
  const ua = get_ua_manager().session_user_agent;

  switch (tool) {
    case 'curl':
      return ['-A', ua];
    case 'sqlmap':
      return ['--user-agent', ua];
    case 'ffuf':
      return ['-H', `User-Agent: ${ua}`];
    case 'dalfox':
      return ['--user-agent', ua];
    case 'nuclei':
      return ['-H', `User-Agent: ${ua}`];
    case 'httpx':
      return ['-H', `User-Agent: ${ua}`];
    case 'subfinder':
      return [];
  }
}
