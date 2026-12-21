// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { describe, expect, it } from 'vitest';

/**
 * The link above a page title is a plain muted "← Back to Sites" link or the shared Breadcrumb. The organization
 * page drew a chevron, Storage Locations a ghost button and the module page an outlined button beside a second,
 * hand-made trail.
 */
const sources = import.meta.glob(['/src/pages/**/*.tsx', '!/src/**/__tests__/**', '!/src/**/*.test.*'], {
  query: '?raw',
  import: 'default',
  eager: true,
}) as Record<string, string>;

describe('header back links', () => {
  it('are a plain link with the left arrow, not a button or a chevron', () => {
    const offenders = Object.entries(sources).flatMap(([file, text]) =>
      [...text.matchAll(/breadcrumbs=\{([\s\S]{0,400})/g)]
        .filter((m) => /^\s*<Link\b/.test(m[1]) || /^\s*<(?:Button|div)\b/.test(m[1]))
        .filter((m) => {
          const head = m[1].slice(0, m[1].indexOf('</Link>') + 1 || 400);
          return /ChevronLeft|<Button\b|<Separator\b/.test(head);
        })
        .map((m) => `${file}: ${m[1].trim().slice(0, 60)}`),
    );
    expect(offenders).toEqual([]);
  });
});
