// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { act, renderHook } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { useMinuteTick } from '../useMinuteTick';

/**
 * Relative times stood still: a page left open said an alert came "just now" an hour later. Components that write
 * one re-render on each minute boundary now (checked in the browser too: /users "1m ago" -> "3m ago" after three
 * minutes, the dashboard's activity and alerts likewise).
 */
beforeEach(() => {
  vi.useFakeTimers();
  vi.setSystemTime(new Date('2026-12-06T10:00:30Z'));
});
afterEach(() => vi.useRealTimers());

describe('useMinuteTick', () => {
  it('re-renders on the next minute boundary and every minute after', () => {
    let renders = 0;
    const { result, unmount } = renderHook(() => {
      renders++;
      return useMinuteTick();
    });
    const first = result.current;
    const rendersBefore = renders;
    act(() => vi.advanceTimersByTime(29_000));
    expect(renders).toBe(rendersBefore);
    act(() => vi.advanceTimersByTime(2_000));
    expect(result.current).toBe(first + 1);
    act(() => vi.advanceTimersByTime(60_000));
    expect(result.current).toBe(first + 2);
    unmount();
  });

  it('stops its timer when nothing listens', () => {
    const { unmount } = renderHook(() => useMinuteTick());
    unmount();
    expect(vi.getTimerCount()).toBe(0);
  });
});
