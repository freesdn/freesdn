// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Vendor ids (`opnsense`, `tp-link`) and VPN types (`wireguard`) were shown raw or through CSS `capitalize`, which
 * reads "Opnsense" and "Wireguard". They go through vendorLabel (components/ui/type-badge) and vpnTypeLabel
 * (lib/vpnType), which spell the products as their makers do.
 */
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join, relative } from 'node:path';
import { describe, expect, it } from 'vitest';

const SRC = join(__dirname, '..', '..');

function files(dir: string): string[] {
  return readdirSync(dir).flatMap((name) => {
    const path = join(dir, name);
    if (statSync(path).isDirectory()) return name === '__tests__' ? [] : files(path);
    return path.endsWith('.tsx') ? [path] : [];
  });
}

describe('vendor and VPN type names', () => {
  it('are not capitalised by CSS or a hand-written charAt', () => {
    const hits: string[] = [];
    for (const file of files(SRC)) {
      const rel = relative(SRC, file).replace(/\\/g, '/');
      readFileSync(file, 'utf8').split('\n').forEach((line, i) => {
        if (/capitalize[^"]*">\{[^}]*(?:vendor|controller_type|vpn_type)\b/.test(line)) hits.push(`${rel}:${i + 1}`);
        if (/(?:vendor|controller_type|vpn_type|database_type)[^;]*charAt\(0\)\.toUpperCase/.test(line)) hits.push(`${rel}:${i + 1}`);
      });
    }
    expect(hits).toEqual([]);
  });

  it('spell OpenWrt as the project does, not "OpenWRT"', () => {
    const locales = join(SRC, '..', 'public', 'locales');
    const sources = [
      ...files(SRC),
      ...readdirSync(locales).flatMap((lang) => readdirSync(join(locales, lang)).map((f) => join(locales, lang, f))),
    ];
    const hits = sources.filter((file) => readFileSync(file, 'utf8').includes('OpenWRT')).map((file) => relative(SRC, file));
    expect(hits).toEqual([]);
  });
});
