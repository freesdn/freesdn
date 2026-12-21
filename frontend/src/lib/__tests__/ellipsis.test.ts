// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { readdirSync, readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { describe, expect, it } from 'vitest';

/**
 * "Saving…" and "Search…" use the ellipsis character. 218 strings per language wrote three dots instead, so one
 * dialog read "Saving..." beside "Loading…".
 */
const LOCALES = resolve(process.cwd(), 'public/locales');

describe('ellipsis', () => {
  it('no translated string writes three dots', () => {
    const offenders = readdirSync(LOCALES).flatMap((lng) =>
      readdirSync(join(LOCALES, lng))
        .filter((name) => name.endsWith('.json'))
        .flatMap((name) => {
          const text = readFileSync(join(LOCALES, lng, name), 'utf-8');
          return text.includes('...') ? [`${lng}/${name}`] : [];
        }),
    );
    expect(offenders).toEqual([]);
  });
});
