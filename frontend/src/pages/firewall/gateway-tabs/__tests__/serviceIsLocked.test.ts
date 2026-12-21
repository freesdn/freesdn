import { describe, expect, it } from 'vitest';
import { serviceIsLocked } from '../serviceIsLocked';

describe('locked gateway services', () => {
  it.each([
    [{ name: 'pf', raw: { locked: 1 } }],
    [{ name: 'webgui', raw: { locked: '1' } }],
    [{ name: 'configd', locked: true }],
  ])('offers no Stop for %j', (svc) => {
    expect(serviceIsLocked(svc)).toBe(true);
  });

  it.each([
    [{ name: 'unbound', raw: { locked: 0 } }],
    [{ name: 'cron', raw: {} }],
    [{ name: 'pfsense-row' }],
    [{ name: 'odd', raw: { locked: 'yes' } }],
    [{ name: 'no-raw', raw: null }],
    [null],
    ['pf'],
  ])('keeps Stop for %j', (svc) => {
    expect(serviceIsLocked(svc)).toBe(false);
  });
});
