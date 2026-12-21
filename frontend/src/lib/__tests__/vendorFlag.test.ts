// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN

import { describe, expect, it } from 'vitest';
import { flagOn } from '../vendorFlag';

describe('flagOn', () => {
  it('reads OPNsense and OpenWrt "1" / "0"', () => {
    expect(flagOn('1')).toBe(true);
    expect(flagOn('0', true)).toBe(false);
  });

  it('reads MikroTik words in any case', () => {
    expect(flagOn('true')).toBe(true);
    expect(flagOn('Yes')).toBe(true);
    expect(flagOn('false', true)).toBe(false);
    expect(flagOn(' no ', true)).toBe(false);
  });

  it('passes booleans and numbers through', () => {
    expect(flagOn(true)).toBe(true);
    expect(flagOn(false, true)).toBe(false);
    expect(flagOn(0, true)).toBe(false);
    expect(flagOn(1)).toBe(true);
  });

  it('answers a missing or unknown value with the fallback', () => {
    expect(flagOn(undefined)).toBe(false);
    expect(flagOn(undefined, true)).toBe(true);
    expect(flagOn('', true)).toBe(true);
    expect(flagOn('maybe')).toBe(false);
  });
});
