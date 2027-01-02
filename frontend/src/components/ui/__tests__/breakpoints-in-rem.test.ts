// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Tailwind writes every breakpoint in px before all those in rem, whatever their size: `min-[1360px]:grid-cols-5` lost to
 * `md:grid-cols-3`, and five cards stood 3 + 2 on a wide screen. So a breakpoint of its own is written in rem.
 */
import { readdirSync, readFileSync } from 'node:fs';
import { join, relative } from 'node:path';
import { compile } from 'tailwindcss';
import { expect, it } from 'vitest';

const SRC = join(__dirname, '..', '..', '..');
const files = (dir: string): string[] => readdirSync(dir, { withFileTypes: true }).flatMap((e) => {
  if (e.isDirectory()) return e.name === '__tests__' || e.name === 'generated' ? [] : files(join(dir, e.name));
  return /\.tsx?$/.test(e.name) ? [join(dir, e.name)] : [];
});

it('no breakpoint is written in px', () => {
  const found = files(SRC).flatMap((p) => readFileSync(p, 'utf8').split('\n')
    .flatMap((line, i) => (/\b(?:min|max)-\[\d+px\]:/.test(line) ? [`${relative(SRC, p).replace(/\\/g, '/')}:${i + 1}`] : [])));
  expect(found).toEqual([]);
});

it('one in px would lose to a smaller one in rem', async () => {
  const order = async (wide: string) => {
    const css = (await compile('@theme { --breakpoint-md: 48rem; } @tailwind utilities;')).build(['md:grid-cols-3', wide]);
    return css.indexOf('repeat(5') > css.indexOf('repeat(3');
  };
  expect(await order('min-[1360px]:grid-cols-5')).toBe(false);
  expect(await order('min-[85rem]:grid-cols-5')).toBe(true);
});
