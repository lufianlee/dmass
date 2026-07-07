/**
 * Unicode 정규화 우회 (2025 트렌드).
 *
 * 배경: Black Hat 2025 "Lost in Translation: Exploiting Unicode Normalization" /
 * PortSwigger Top 10 Web Hacking Techniques 2025 #4.
 *
 * 핵심 원리:
 *  - WAF/입력 필터는 raw 바이트를 검사하지만, 애플리케이션은 종종 NFKC 정규화 후
 *    비교/실행한다. 공격자는 필터가 매칭하지 못하는 호환문자(전각/상첨자/합자)로
 *    페이로드를 위장하고, 서버 측 정규화가 이를 원래 ASCII 페이로드로 되돌리도록 만든다.
 *  - 인증/접근제어 우회는 case-folding 불일치(터키어 dotless-i)로 `admin` 같은
 *    식별자를 우회한다.
 *
 * 이 모듈은 순수 함수만 노출한다(네트워크 없음) — 단위 테스트로 정규화 왕복을 검증한다.
 */

const FULLWIDTH_OFFSET = 0xfee0; // ASCII 0x21..0x7E → 전각 0xFF01..0xFF5E
const IDEOGRAPHIC_SPACE = '　'; // NFKC → U+0020

/**
 * ASCII 문자열을 전각(fullwidth) 형태로 변환한다.
 * 결과는 NFKC 정규화 시 원본 ASCII로 되돌아간다(왕복 보장).
 */
export function to_fullwidth(input: string): string {
  let out = '';
  for (const ch of input) {
    const code = ch.codePointAt(0)!;
    if (code === 0x20) {
      out += IDEOGRAPHIC_SPACE;
    } else if (code >= 0x21 && code <= 0x7e) {
      out += String.fromCodePoint(code + FULLWIDTH_OFFSET);
    } else {
      out += ch;
    }
  }
  return out;
}

/**
 * 주어진 페이로드에 대해, 서버 NFKC 정규화 후 원본과 동일해지는(왕복) 변형들을 생성한다.
 * 모든 반환값은 `normalizes_to(variant, payload) === true`를 만족한다.
 */
export function nfkc_collision_variants(payload: string): string[] {
  const variants = new Set<string>();

  // 1) 전각 전체 변환 — 가장 강력하고 항상 왕복.
  const fw = to_fullwidth(payload);
  if (fw !== payload && normalizes_to(fw, payload)) variants.add(fw);

  // 2) 구조 문자만 전각(가독성 유지, 시그니처 회피). 예: SQLi 따옴표/괄호/등호.
  const structural = payload.replace(/[ -/:-@[-`{-~]/g, (c) => to_fullwidth(c));
  if (structural !== payload && normalizes_to(structural, payload)) variants.add(structural);

  return [...variants];
}

/**
 * 인증/접근제어 식별자 우회용 case-folding collision 변형.
 *
 * 터키어 로케일: 'I'.toLowerCase('tr') === 'ı'(dotless), 'i'.toUpperCase('tr') === 'İ'.
 * 서버가 로케일 인지 대/소문자 변환으로 식별자를 정규화하면 `admin` ↔ `admın`/`ADMİN`이
 * 충돌할 수 있다. 또한 U+017F(long s)는 case-folding 시 s로 접힌다.
 *
 * 반환된 변형은 원본과 바이트가 다르지만, 취약한 대/소문자 폴딩 하에서 target과 같아질 수 있다.
 * (정규화 왕복이 아니라 "폴딩 충돌" 후보이므로 별도 함수로 분리한다.)
 */
export function case_fold_collision_variants(identifier: string): string[] {
  const variants = new Set<string>();

  if (/i/.test(identifier)) {
    variants.add(identifier.replace(/i/g, 'ı')); // ı DOTLESS I
    variants.add(identifier.replace(/i/g, 'İ')); // İ CAPITAL I WITH DOT ABOVE
  }
  if (/I/.test(identifier)) {
    variants.add(identifier.replace(/I/g, 'ı'));
    variants.add(identifier.replace(/I/g, 'İ'));
  }
  if (/s/.test(identifier)) {
    variants.add(identifier.replace(/s/g, 'ſ')); // ſ LONG S → case-fold s
  }
  if (/k/i.test(identifier)) {
    variants.add(identifier.replace(/K/g, 'K')); // K KELVIN SIGN → K
  }

  variants.delete(identifier);
  return [...variants];
}

/** variant가 NFKC 정규화 시 정확히 target과 같은지 검증한다. */
export function normalizes_to(variant: string, target: string): boolean {
  return variant.normalize('NFKC') === target;
}
