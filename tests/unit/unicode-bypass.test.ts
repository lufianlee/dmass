import {
  to_fullwidth,
  nfkc_collision_variants,
  case_fold_collision_variants,
  normalizes_to,
} from '../../apps/agents/shared/unicode-bypass';

describe('unicode-bypass: to_fullwidth', () => {
  it('ASCII 페이로드를 전각으로 변환하고 원본과 바이트가 다르다', () => {
    const fw = to_fullwidth("' OR 1=1--");
    expect(fw).not.toEqual("' OR 1=1--");
    // 전각 작은따옴표(U+FF07), 전각 숫자(U+FF11)가 포함되어야 함
    expect(fw).toContain('＇');
    expect(fw).toContain('１');
  });

  it('전각 변환 결과는 NFKC 정규화 시 원본 ASCII로 정확히 복원된다', () => {
    for (const payload of ["' OR 1=1--", '<script>alert(1)</script>', 'admin', '../../etc/passwd']) {
      expect(to_fullwidth(payload).normalize('NFKC')).toEqual(payload);
    }
  });

  it('공백은 표의문자 공백(U+3000)으로 변환되고 NFKC로 일반 공백 복원', () => {
    const fw = to_fullwidth('a b');
    expect(fw).toContain('　');
    expect(fw.normalize('NFKC')).toEqual('a b');
  });

  it('비-ASCII 문자는 변형하지 않는다', () => {
    expect(to_fullwidth('한글')).toEqual('한글');
  });
});

describe('unicode-bypass: nfkc_collision_variants', () => {
  it('생성된 모든 변형은 NFKC 왕복을 만족한다', () => {
    const payload = "1' UNION SELECT NULL--";
    const variants = nfkc_collision_variants(payload);
    expect(variants.length).toBeGreaterThanOrEqual(1);
    for (const v of variants) {
      expect(normalizes_to(v, payload)).toBe(true);
      expect(v).not.toEqual(payload); // 실제로 바이트가 달라야 우회 의미가 있음
    }
  });

  it('구조 문자만 전각 변환한 변형은 알파벳/숫자는 유지한다', () => {
    const variants = nfkc_collision_variants("a'b");
    // 구조 변형(따옴표만 전각)이 존재하면 알파벳 a,b는 ASCII 그대로여야 함
    const structural = variants.find((v) => v.includes('a') && v.includes('b'));
    expect(structural).toBeDefined();
    expect(structural).toContain('＇');
    expect(normalizes_to(structural as string, "a'b")).toBe(true);
  });
});

describe('unicode-bypass: case_fold_collision_variants', () => {
  it("'admin'에 대해 dotless/dotted-i 폴딩 충돌 후보를 생성한다", () => {
    const variants = case_fold_collision_variants('admin');
    expect(variants).toContain('admın'); // dotless ı
    expect(variants).toContain('admİn'); // dotted İ
    // 원본은 포함되지 않아야 함
    expect(variants).not.toContain('admin');
  });

  it('İ(dotted capital I)는 터키어 로케일에서 소문자화 시 admin으로 접힌다', () => {
    const dotted = 'admİn';
    // 터키어 로케일 소문자화는 İ → i 로 매핑되어 정규 식별자와 충돌
    expect(dotted.toLocaleLowerCase('tr-TR')).toContain('i');
    expect(dotted).not.toEqual('admin');
  });

  it('i가 없는 식별자는 i-기반 변형을 만들지 않는다', () => {
    const variants = case_fold_collision_variants('root');
    expect(variants.every((v) => !v.includes('ı') && !v.includes('İ'))).toBe(true);
  });
});
