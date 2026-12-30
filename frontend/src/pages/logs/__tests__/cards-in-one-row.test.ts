// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The five cards of the log pages stand in one row on a wide screen. Tailwind writes a breakpoint in px before all those
 * in rem, so `min-[1360px]:grid-cols-5` lost to `md:grid-cols-3` and the cards stood 3 + 2.
 */
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { compile } from 'tailwindcss';
import { expect, it } from 'vitest';

const page = readFileSync(join(__dirname, '..', 'LogsPage.tsx'), 'utf8');
const rows = [...page.matchAll(/className="([^"]*grid-cols-5[^"]*gap-3[^"]*)"/g)].map((m) => m[1].split(' '));

it('the widest screen gets the five columns', async () => {
  expect(rows).toHaveLength(2);
  for (const classes of rows) {
    const css = (await compile('@theme { --breakpoint-md: 48rem; } @tailwind utilities;')).build(classes);
    const columns = [...css.matchAll(/repeat\((\d), /g)].map((m) => Number(m[1]));
    expect(columns).toEqual([2, 3, 5]);
  }
});
