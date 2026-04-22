import { CVSSCalculator } from '../../apps/agents/reporter/cvss-calculator';

describe('CVSSCalculator', () => {
  const calc = new CVSSCalculator();

  it('CRITICAL 벡터 9.0+', () => {
    const score = calc.calculate('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H');
    expect(score).toBeGreaterThanOrEqual(9.0);
  });

  it('scope=Changed 인 경우 점수 상승', () => {
    const u = calc.calculate('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H');
    const c = calc.calculate('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H');
    expect(c).toBeGreaterThan(u);
  });

  it('잘못된 벡터는 0', () => {
    expect(calc.calculate('invalid')).toEqual(0);
  });

  it('severity 임계치 매핑', () => {
    expect(calc.severity_from_score(9.5)).toEqual('CRITICAL');
    expect(calc.severity_from_score(7.5)).toEqual('HIGH');
    expect(calc.severity_from_score(5.0)).toEqual('MEDIUM');
    expect(calc.severity_from_score(2.0)).toEqual('LOW');
  });
});
