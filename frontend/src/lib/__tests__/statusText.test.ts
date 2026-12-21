// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { readdirSync, readFileSync } from 'node:fs';
import { join, relative } from 'node:path';
import { describe, expect, it } from 'vitest';

import { asClause, keyLabel } from '../statusText';

describe('keyLabel', () => {
  it('reads a field name in sentence case', () => {
    expect(keyLabel('last_seen_at')).toBe('Last seen at');
    expect(keyLabel('reachable')).toBe('Reachable');
    expect(keyLabel('point_to_point')).toBe('Point to point');
  });

  it('keeps acronyms whole wherever they fall', () => {
    expect(keyLabel('ip_address')).toBe('IP address');
    expect(keyLabel('wan_mac')).toBe('WAN MAC');
    expect(keyLabel('dhcp-server-id')).toBe('DHCP server ID');
  });

  it('leaves an empty key as it is', () => {
    expect(keyLabel('')).toBe('');
    expect(keyLabel('__')).toBe('__');
  });
});

const SRC = join(__dirname, '..', '..');
const files = (dir: string): string[] =>
  readdirSync(dir, { withFileTypes: true }).flatMap((e) => {
    const p = join(dir, e.name);
    if (e.isDirectory()) return e.name === '__tests__' ? [] : files(p);
    return /\.tsx$/.test(e.name) && !/\.test\.tsx$/.test(e.name) ? [p] : [];
  });

describe('raw keys as labels', () => {
  it('no source file title-cases a raw key with CSS capitalize', () => {
    // capitalize + replace(/_/g, ' ') made "ip_address" read "Ip Address": title case and a broken acronym.
    const offenders = files(SRC)
      .filter((p) => /capitalize[^"]*">\{[\w.]+\.replace\(\/_\/g, ' '\)\}/.test(readFileSync(p, 'utf8')))
      .map((p) => relative(SRC, p).replace(/\\/g, '/'));
    expect(offenders).toEqual([]);
  });
});

describe('asClause', () => {
  it('drops the final stop of a message set inside a sentence', () => {
    expect(asClause("Recorded video playback isn't available for this device.")).toBe("Recorded video playback isn't available for this device");
    expect(asClause('无法连接。 ')).toBe('无法连接');
    expect(asClause('timeout of 10000ms exceeded')).toBe('timeout of 10000ms exceeded');
    expect(asClause('v1.2.3 build 4')).toBe('v1.2.3 build 4');
  });
});
