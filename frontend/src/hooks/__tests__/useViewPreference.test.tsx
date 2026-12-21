// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { readdirSync, readFileSync } from 'node:fs';
import { join, relative } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { act, renderHook } from '@testing-library/react';
import { useViewPreference } from '../useViewPreference';

const VIEWS = ['grid', 'table'] as const;

afterEach(() => window.localStorage.clear());

describe('useViewPreference', () => {
  it('keeps the grid-or-table choice for the next visit', () => {
    const first = renderHook(() => useViewPreference('phones', 'grid', VIEWS));
    expect(first.result.current[0]).toBe('grid');
    act(() => first.result.current[1]('table'));
    first.unmount();
    expect(renderHook(() => useViewPreference('phones', 'grid', VIEWS)).result.current[0]).toBe('table');
  });

  it('falls back to the default for a value the page no longer offers', () => {
    window.localStorage.setItem('freesdn-view:phones', 'cards');
    expect(renderHook(() => useViewPreference('phones', 'grid', VIEWS)).result.current[0]).toBe('grid');
  });

  it('stores nothing once back at the default', () => {
    const { result } = renderHook(() => useViewPreference('phones', 'grid', VIEWS));
    act(() => result.current[1]('table'));
    act(() => result.current[1]('grid'));
    expect(window.localStorage.getItem('freesdn-view:phones')).toBeNull();
  });
});

describe('grid-or-table choices are kept', () => {
  const PAGES = join(__dirname, '..', '..', 'pages');
  const files = (dir: string): string[] =>
    readdirSync(dir, { withFileTypes: true }).flatMap((e) => {
      const p = join(dir, e.name);
      if (e.isDirectory()) return e.name === '__tests__' ? [] : files(p);
      return p.endsWith('.tsx') ? [p] : [];
    });

  it('no page keeps a grid/table/list view in plain useState', () => {
    const plain = /useState<'(grid|table|list|grouped)' \| '(grid|table|list|grouped)'>/;
    const offenders = files(PAGES)
      .filter((p) => plain.test(readFileSync(p, 'utf8')))
      .map((p) => relative(PAGES, p).replace(/\\/g, '/'));
    expect(offenders).toEqual([]);
  });
});
