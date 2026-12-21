// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * A plugin schedule run can end as `lease_lost` (the worker lost its run lease, so the run stopped part way). The
 * schedule row shows it through statusText; without its own label it read as the code-like "Lease lost".
 */
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { expect, it } from 'vitest';
import { statusText } from '../statusText';

const LOCALES = join(__dirname, '..', '..', '..', 'public', 'locales');

it.each(['en', 'es', 'zh'])('labels lease_lost in %s', (lang) => {
  const values = JSON.parse(readFileSync(join(LOCALES, lang, 'common.json'), 'utf-8')).statusValues;
  const t = (key: string, opts: { defaultValue: string }) => values[key.replace('common:statusValues.', '')] ?? opts.defaultValue;
  const text = statusText(t, 'lease_lost');
  expect(text).not.toBe('Lease lost');
  expect(text).toBe(values.lease_lost);
});
