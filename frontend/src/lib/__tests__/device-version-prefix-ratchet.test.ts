// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * A version a device reports is shown as the device sends it. A hard-coded "v" in front read "vRouterOS 7.16.2",
 * "v2.7.2-RELEASE" (pfSense) and "vV4.62.005 build 230412" (Hikvision). FreeSDN's own versions (plugins, modules,
 * drivers, config history) and protocol names (NetFlow v9) keep their "v".
 */
import { readdirSync, readFileSync } from 'node:fs';
import { join, relative } from 'node:path';
import { describe, expect, it } from 'vitest';

const SRC = join(__dirname, '..', '..');
const files = (dir: string): string[] =>
  readdirSync(dir, { withFileTypes: true }).flatMap((e) => {
    const p = join(dir, e.name);
    if (e.isDirectory()) return e.name === '__tests__' ? [] : files(p);
    return /\.tsx$/.test(e.name) ? [p] : [];
  });
const PREFIXED = /(?:\bv\{|`v\$\{)[^}]*(?:firmware|detected_version|runtime\.version)/;

describe('device versions read as sent', () => {
  it('no hard-coded v before a device-reported version', () => {
    const offenders = files(SRC)
      .filter((p) => PREFIXED.test(readFileSync(p, 'utf8')))
      .map((p) => relative(SRC, p).split('\\').join('/'));
    expect(offenders).toEqual([]);
  });
});
