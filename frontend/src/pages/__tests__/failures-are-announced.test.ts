// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Walk of 2026-12-29: on 58 places a read that failed drew a box in the error colour and told a screen reader nothing.
 * A box that is there because something just failed is an alert (ErrorState, InlineErrorBanner and Alert are). What the
 * server keeps, like the last error of a controller, is not news and stays quiet.
 */
import { readFileSync, readdirSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { expect, it } from 'vitest';

const BOX = /\{(?![^\n]*(?:last_error|errors\.length|errors > 0))[^{}\n]*(?:[eE]rror|[fF]ailed)\w*[^{}\n]*&& \(\n\s*<(?:div|Card)((?: [\w-]+="[^"\n]*"| className=\{cn\([^\n]*\)\})*)>/g;

it('says every failure that it draws in the error colour', () => {
  const src = resolve(process.cwd(), 'src');
  let boxes = 0;
  const silent = readdirSync(src, { recursive: true, encoding: 'utf8' })
    .filter((f) => f.endsWith('.tsx') && !f.includes('__tests__'))
    .flatMap((f) => {
      const code = readFileSync(join(src, f), 'utf8').replace(/\r\n/g, '\n');
      return [...code.matchAll(BOX)]
        .filter((m) => /destructive/.test(m[1]))
        .filter((m) => { boxes += 1; return !/role="(alert|status)"/.test(m[1]); })
        .map((m) => `${f}:${code.slice(0, m.index).split('\n').length}`);
    });
  expect(boxes).toBeGreaterThan(40);
  expect(silent).toEqual([]);
});
