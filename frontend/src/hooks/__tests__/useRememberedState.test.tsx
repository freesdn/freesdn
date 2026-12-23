// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { readdirSync, readFileSync } from 'node:fs';
import { join, relative } from 'node:path';
import { describe, expect, it } from 'vitest';
import { act, renderHook } from '@testing-library/react';
import { useRememberedState } from '../useRememberedState';

describe('useRememberedState', () => {
  it('starts at the initial value and comes back with the last pick on the same history entry', () => {
    const first = renderHook(() => useRememberedState<string>('statusFilter', 'all'));
    expect(first.result.current[0]).toBe('all');
    act(() => first.result.current[1]('offline'));
    expect(first.result.current[0]).toBe('offline');
    first.unmount();

    const again = renderHook(() => useRememberedState<string>('statusFilter', 'all'));
    expect(again.result.current[0]).toBe('offline');
    act(() => again.result.current[1]((prev) => (prev === 'offline' ? 'all' : prev)));
    again.unmount();

    // Back at the initial value: nothing is kept.
    expect(renderHook(() => useRememberedState<string>('statusFilter', 'all')).result.current[0]).toBe('all');
  });
});

/** List filters that default to 'all' are remembered: a plain useState lost them on Back and reload. */
describe('list filters are remembered', () => {
  const PAGES = join(__dirname, '..', '..', 'pages');
  const files = (dir: string): string[] =>
    readdirSync(dir, { withFileTypes: true }).flatMap((e) => {
      const p = join(dir, e.name);
      if (e.isDirectory()) return e.name === '__tests__' ? [] : files(p);
      return p.endsWith('.tsx') ? [p] : [];
    });

  it("no page keeps a list filter that defaults to 'all' in plain useState", () => {
    // Any state that starts at 'all' is a list filter, whatever its name (filterStatus, category, breachStatus).
    // Not list filters: what a Discover button scans, the camera group dialog's member picker (reset on open), and the
    // audit log's action as the Export button knows it (AuditLogsTab remembers the filter and passes it up).
    const plain = /const \[([a-zA-Z]+), set[A-Za-z]+\] = useState(?:<[^>]*>)?\('all'\)/g;
    const notAFilter = [
      'discovery/DiscoveryPage.tsx:selectedController',
      'cameras/CamerasPage.tsx:filterNvr',
      'cameras/CamerasPage.tsx:filterStatus',
      'security/SecurityPage.tsx:exportAction',
    ];
    const offenders = files(PAGES)
      .flatMap((p) => {
        const rel = relative(PAGES, p).replace(/\\/g, '/');
        return [...readFileSync(p, 'utf8').matchAll(plain)].map((m) => `${rel}:${m[1]}`);
      })
      .filter((hit) => !notAFilter.includes(hit));
    expect(offenders).toEqual([]);
  });

  it('no page keeps a ...Filter with another default in plain useState', () => {
    // 'unack' camera events, 'pending' changes: a filter that starts narrowed is still a filter.
    const plain = /const \[[a-zA-Z]*Filter, set[A-Za-z]*Filter\] = useState(<[^>]*>)?\('[a-z]+'\)/;
    const offenders = files(PAGES)
      .filter((p) => plain.test(readFileSync(p, 'utf8')))
      .map((p) => relative(PAGES, p).replace(/\\/g, '/'));
    expect(offenders).toEqual([]);
  });

  it('no page keeps a page number in plain useState', () => {
    const plain = /const \[[a-zA-Z]*(page|Page), set[A-Za-z]*Page\] = useState\(\d+\)/;
    // The Log Explorer forgets its filters and its time range ("the last hour" moves on), so page 4 of them means nothing.
    const forgetsItsFilters = ['collector/LogExplorerPage.tsx'];
    const offenders = files(PAGES)
      .filter((p) => plain.test(readFileSync(p, 'utf8')))
      .map((p) => relative(PAGES, p).replace(/\\/g, '/'))
      .filter((p) => !forgetsItsFilters.includes(p));
    expect(offenders).toEqual([]);
  });

  it('no page keeps a chart or list time range in plain useState', () => {
    // Analytics, logs, camera events, VPN health, health trend, hypervisor monitoring: "last 7 days" came back
    // as the default on Back and reload. A literal default marks a picker; a value from a record is a form field.
    const plain = /const \[(timeRange|timeframe|rangeHours|range|hours), set[A-Za-z]+\] = useState(<[^>]*>)?\(('[^']*'|\d+)\)/;
    const offenders = files(PAGES)
      .filter((p) => plain.test(readFileSync(p, 'utf8')))
      .map((p) => relative(PAGES, p).replace(/\\/g, '/'));
    expect(offenders).toEqual([]);
  });

  it('remembers a page number as a number', () => {
    const first = renderHook(() => useRememberedState<number>('page', 1));
    act(() => first.result.current[1](4));
    first.unmount();
    expect(renderHook(() => useRememberedState<number>('page', 1)).result.current[0]).toBe(4);
  });
});
