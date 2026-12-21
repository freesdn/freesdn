// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { afterAll, describe, expect, it } from 'vitest';
import { z } from 'zod';
import { installZodMessages } from '../zodMessages';

const LOCALES = join(__dirname, '..', '..', '..', 'public', 'locales');
const en = JSON.parse(readFileSync(join(LOCALES, 'en', 'errors.json'), 'utf8')).zod as Record<string, string>;
// A stand-in for i18n.t over the English file, with {{name}} interpolation.
const t = (key: string, options?: Record<string, unknown>) =>
  (en[key.replace('errors:zod.', '')] ?? key).replace(/\{\{(\w+)\}\}/g, (_, name) => String(options?.[name]));

const first = (schema: z.ZodType, value: unknown) => schema.safeParse(value).error?.issues[0]?.message;

describe('zod messages for checks without their own', () => {
  installZodMessages(t);
  afterAll(() => z.config({ customError: undefined }));

  it('reads number ranges as the form field limits', () => {
    const port = z.coerce.number().int().min(1).max(65535);
    expect(first(port, '70000')).toBe('Must be 65535 or less');
    expect(first(port, '0')).toBe('Must be 1 or more');
    expect(first(port, 'abc')).toBe('Enter a number');
    expect(first(port, '1.5')).toBe('Enter a whole number');
    expect(first(z.coerce.number().int().positive(), '0')).toBe('Must be more than 0');
  });

  it('reads strings, lists and formats', () => {
    expect(first(z.string().min(1), '')).toBe('Required');
    expect(first(z.string().min(8), 'abc')).toBe('Must be at least 8 characters');
    expect(first(z.string().max(3), 'abcd')).toBe('Must be 3 characters or fewer');
    expect(first(z.array(z.string()).min(1), [])).toBe('Add at least one');
    expect(first(z.string().email(), 'x')).toBe('Enter a valid email address');
    expect(first(z.string().url(), 'x')).toBe('Enter a valid URL');
  });

  it('leaves a schema message of its own in place', () => {
    expect(first(z.coerce.number().min(1, 'VLAN ID must be 1-4094'), '0')).toBe('VLAN ID must be 1-4094');
  });

  it('has every key in es and zh', () => {
    for (const lang of ['es', 'zh']) {
      const other = JSON.parse(readFileSync(join(LOCALES, lang, 'errors.json'), 'utf8')).zod;
      expect(Object.keys(other).sort()).toEqual(Object.keys(en).sort());
    }
  });
});
