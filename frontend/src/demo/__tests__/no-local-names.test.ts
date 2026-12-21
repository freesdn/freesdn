// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Demo names use the reserved example domains (example.com, .test, .invalid). Until 2026-12-08 about a hundred demo
 * host names and addresses used `.local` (`pve-a.demo.local`, `priya@freesdn.local`), a name a real LAN can resolve
 * through mDNS. They are `.example.test` and `@example.com` now.
 */
import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { expect, it } from 'vitest';

const DIR = join(__dirname, '..');

it('no demo fixture uses a .local name', () => {
  const offenders = readdirSync(DIR)
    .filter((f) => /\.ts$/.test(f))
    .flatMap((f) => readFileSync(join(DIR, f), 'utf8').split('\n')
      .map((line, i) => ({ line, at: `${f}:${i + 1}` }))
      .filter(({ line }) => /[a-z0-9-]\.local\b(?!e)/i.test(line))
      .map(({ at }) => at));
  expect(offenders).toEqual([]);
});
