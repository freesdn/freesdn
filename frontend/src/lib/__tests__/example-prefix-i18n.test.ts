// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Example placeholders on the gateway, Hypervisor, Storage, VoIP, VPN and camera pages start one way per language:
 * "e.g. ", "p. ej. ", "例如：". The forms had drifted ("e.g., " in the Proxmox and VPN dialogs, "例如 " without the
 * colon in half the Chinese gateway and VLAN fields), and English examples were in title case ("e.g. Parking Lot")
 * against the sentence-case rule (2026-12-07). UniFi and Omada strings wait for their week.
 */
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';

const NS = ['cameras', 'firewall', 'hypervisor', 'storage', 'voip', 'gateway', 'vpn'];
const WRONG: Record<string, RegExp> = { en: /^e\.g\.,/, es: /^p\. ej\.,/, zh: /^例如\s/ };

function* strings(o: unknown, path: string): Generator<[string, string]> {
  if (typeof o === 'string') yield [path, o];
  else if (o && typeof o === 'object')
    for (const [k, v] of Object.entries(o)) {
      if (!path && /^(UniFi|Omada)/.test(k)) continue;
      yield* strings(v, path ? `${path}.${k}` : k);
    }
}

describe.each(Object.keys(WRONG))('example placeholders in %s', (lng) => {
  it('use the one prefix form', () => {
    const offenders: string[] = [];
    for (const ns of NS) {
      const data = JSON.parse(readFileSync(resolve(process.cwd(), `public/locales/${lng}/${ns}.json`), 'utf-8'));
      for (const [key, value] of strings(data, '')) if (WRONG[lng].test(value)) offenders.push(`${ns}:${key}`);
    }
    expect(offenders).toEqual([]);
  });
});
