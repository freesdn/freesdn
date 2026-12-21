// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { describe, expect, it } from 'vitest';
import { returnPathAfterLogin, safeReturnPath } from '../returnPath';

describe('returnPathAfterLogin', () => {
  it('keeps the tab, filters and hash of the page the session ended on', () => {
    const state = { from: { pathname: '/switches/sw-1', search: '?tab=ports&site=s-2', hash: '#port-7' } };
    expect(returnPathAfterLogin(state, '')).toBe('/switches/sw-1?tab=ports&site=s-2#port-7');
  });

  it('uses ?next= when there is no page in the state', () => {
    expect(returnPathAfterLogin(null, '?next=%2Fdevices%3Fstatus%3Doffline')).toBe('/devices?status=offline');
  });

  it('falls back to the start page', () => {
    expect(returnPathAfterLogin(undefined, '')).toBe('/');
  });

  it('never leaves the app', () => {
    for (const next of ['https://evil.example', '//evil.example', '/\\evil.example', '/\t/evil.example', 'devices', '/login?next=/x']) {
      expect(returnPathAfterLogin(null, `?next=${encodeURIComponent(next)}`)).toBe('/');
    }
    expect(returnPathAfterLogin({ from: { pathname: '//evil.example', search: '' } }, '')).toBe('/');
  });
});

describe('safeReturnPath', () => {
  it('accepts an in-app path and refuses anything else', () => {
    expect(safeReturnPath('/firewall/rules?gateway=g1')).toBe('/firewall/rules?gateway=g1');
    expect(safeReturnPath(null)).toBeNull();
    expect(safeReturnPath('/login')).toBeNull();
  });
});
