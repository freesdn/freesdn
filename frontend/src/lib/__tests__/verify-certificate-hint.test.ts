// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * "Disable for self-signed certs" said when to switch the certificate check off, and not what that costs: FreeSDN
 * then sends the login to whatever answers at the address. Every such hint names it, in all three languages.
 */
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';

const locales = join(__dirname, '..', '..', '..', 'public', 'locales');
const COST = { en: 'cannot tell whether it really talks to', es: 'no puede saber si de verdad habla con', zh: 'FreeSDN 无法确认连接的确实是' };
const HINTS = [
  ['common.json', /^verify(Helper|Ssl)$/, 2],
  ['hypervisor.json', /^verifySslHint$/, 1],
  ['storage.json', /^verifyTlsHelp$/, 1],
  ['voip.json', /^help$/, 1],
] as const;

function texts(node: unknown, key: RegExp, out: string[] = []): string[] {
  for (const [k, v] of Object.entries((node ?? {}) as Record<string, unknown>)) {
    if (typeof v === 'object') texts(v, key, out);
    else if (key.test(k) && typeof v === 'string') out.push(v);
  }
  return out;
}

describe('the hint beside a switch for the certificate check', () => {
  it.each(Object.entries(COST))('names what switching it off costs (%s)', (lang, cost) => {
    for (const [file, key, count] of HINTS) {
      const all = texts(JSON.parse(readFileSync(join(locales, lang, file), 'utf8')), key);
      expect(all.filter((s) => s.includes(cost)), file).toHaveLength(count);
    }
  });
});
