import { TOTPGenerator } from '../../tools/auth/totp-generator';

describe('TOTPGenerator', () => {
  it('6자리 숫자 코드 생성', () => {
    const code = TOTPGenerator.generate('JBSWY3DPEHPK3PXP');
    expect(code).toMatch(/^\d{6}$/);
  });

  it('남은 시간은 0~30초', () => {
    const remaining = TOTPGenerator.seconds_remaining();
    expect(remaining).toBeGreaterThanOrEqual(0);
    expect(remaining).toBeLessThanOrEqual(30);
  });

  it('동일한 시크릿과 동일한 타임스텝에서 같은 코드', () => {
    const secret = 'JBSWY3DPEHPK3PXP';
    const code_a = TOTPGenerator.generate(secret);
    const code_b = TOTPGenerator.generate(secret);
    expect(code_a).toEqual(code_b);
  });
});
