// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * A message after a change says what was done. Thirteen said "Success" alone, or "Success: Delete" with the name of
 * the button below it (2026-12-29). `common:success` as a title is for a result that brings its own sentence.
 */
import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { expect, it } from 'vitest';

const files = (dir: string): string[] => readdirSync(dir, { withFileTypes: true }).flatMap((entry) => {
  const path = join(dir, entry.name);
  if (entry.isDirectory()) return entry.name === '__tests__' ? [] : files(path);
  return /\.tsx?$/.test(entry.name) ? [path] : [];
});

it('no message is only "Success", or "Success" and the name of a button', () => {
  const found = [...files('src/pages'), ...files('src/components')].flatMap((path) =>
    [...readFileSync(path, 'utf8').matchAll(/title: t\('common:success'\)(?:,\s*description: t\('[^']*\.actions\.[^']*'\))? \}/g)]
      .map((match) => `${path}: ${match[0]}`));
  expect(found).toEqual([]);
});
