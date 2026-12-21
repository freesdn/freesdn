// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * A "Saved" mark cleared itself with a bare `setTimeout`: a second save that failed within 2 s of a first one had its
 * error wiped by the first save's timer, and a PBX sync started within 5 s of the last lost its progress card. The
 * status resets now go through `useTimeoutSlot`, and no bare timer may reset a status on the priority pages.
 */
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join, relative } from 'node:path';
import { act, renderHook } from '@testing-library/react';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { useTimeoutSlot } from '../use-timeout-slot';

beforeEach(() => vi.useFakeTimers());
afterEach(() => vi.useRealTimers());

it('a newer schedule or a cancel drops the pending timeout, and so does unmounting', () => {
  const first = vi.fn();
  const second = vi.fn();
  const { result, unmount } = renderHook(() => useTimeoutSlot());
  act(() => result.current.schedule(first, 2000));
  act(() => result.current.schedule(second, 2000));
  act(() => vi.advanceTimersByTime(2000));
  expect(first).not.toHaveBeenCalled();
  expect(second).toHaveBeenCalledTimes(1);

  act(() => result.current.schedule(first, 2000));
  act(() => result.current.cancel());
  act(() => vi.advanceTimersByTime(5000));
  expect(first).not.toHaveBeenCalled();

  act(() => result.current.schedule(first, 2000));
  unmount();
  act(() => vi.advanceTimersByTime(5000));
  expect(first).not.toHaveBeenCalled();
});

const SRC = join(__dirname, '..', '..');
const DIRS = ['pages/firewall', 'pages/voip', 'pages/cameras', 'pages/storage', 'pages/hypervisor', 'components/cameras', 'components/gateways'];

function files(dir: string): string[] {
  return readdirSync(dir).flatMap((name) => {
    const path = join(dir, name);
    if (statSync(path).isDirectory()) return name === '__tests__' ? [] : files(path);
    return /\.tsx?$/.test(name) ? [path] : [];
  });
}

it('no bare timer resets a status on the priority pages', () => {
  const bare = /(?:window\.)?setTimeout\(\s*\(\)\s*=>\s*\{?\s*set\w*(?:Status|Progress)\(/g;
  const offenders = DIRS.flatMap((d) => files(join(SRC, d)))
    .filter((f) => bare.test(readFileSync(f, 'utf-8')) && ((bare.lastIndex = 0), true))
    .map((f) => relative(SRC, f).replace(/\\/g, '/'));
  expect(offenders).toEqual([]);
});
