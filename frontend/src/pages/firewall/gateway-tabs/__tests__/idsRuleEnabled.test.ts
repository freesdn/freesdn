import { describe, expect, it } from 'vitest';
import { idsRuleEnabled } from '../idsRuleEnabled';

describe('idsRuleEnabled', () => {
  it('reads OPNsense strings, numbers and booleans', () => {
    expect(idsRuleEnabled('1')).toBe(true);
    expect(idsRuleEnabled('0')).toBe(false);
    expect(idsRuleEnabled(1)).toBe(true);
    expect(idsRuleEnabled(0)).toBe(false);
    expect(idsRuleEnabled(true)).toBe(true);
    expect(idsRuleEnabled(false)).toBe(false);
  });

  it('leaves an unknown state undefined, so the toggle flips it on the device', () => {
    expect(idsRuleEnabled(undefined)).toBeUndefined();
    expect(idsRuleEnabled('yes')).toBeUndefined();
  });
});
