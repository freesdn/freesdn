// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Spanish pass at phone width (390 px), 2026-12-19: two rows of filter buttons did not wrap, so the page scrolled
 * sideways: the six log levels on /logs/all-logs and the client type buttons of a switch's Clients tab. jsdom has
 * no layout, so this pins the wrap on those rows; the sweep (ui-sweep-a11y.mjs i18n, phone) checks the result.
 */
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { expect, it } from 'vitest';

const src = (p: string) => readFileSync(join(__dirname, '..', p), 'utf8');

it.each([
  ['logs/LogsPage.tsx', /Level filter[^\n]*\n\s*<div className="flex flex-wrap gap-1">/],
  ['switches/tabs/SwitchClientsTab.tsx', /<div className="flex flex-wrap items-center gap-2">\s*\{\(\s*\[\s*\{ key: 'all'/],
])('%s: the filter row wraps', (file, row) => {
  expect(src(file)).toMatch(row);
});
