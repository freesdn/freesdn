// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The server goes away for a while and comes back. What happened meanwhile was told to nobody: a list without a timer
 * of its own kept the numbers from before, beside a green "Connected".
 */
import { act, screen } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { ServerBand } from '@/components/layout/ServerBand';
import { serverAnswered, useServerReach } from '@/lib/serverReach';
import { renderWithProviders } from '@/test-utils';
import { useWebSocket } from '../useWebSocket';

class FakeSocket {
  static OPEN = 1;
  static all: FakeSocket[] = [];
  static get last() { return FakeSocket.all[FakeSocket.all.length - 1]; }
  readyState = 0;
  onopen?: () => void;
  onmessage?: (event: { data: string }) => void;
  onclose?: ((event: { code: number }) => void) | null;
  constructor(readonly url: string) { FakeSocket.all.push(this); }
  send() {}
  open() { this.readyState = 1; this.onopen?.(); }
  drop() { this.readyState = 3; this.onclose?.({ code: 1006 }); }
  /** The browser tells it later, to whoever listens then. */
  close() { this.readyState = 3; setTimeout(() => this.onclose?.({ code: 1005 })); }
}

const Line = (props: Parameters<typeof useWebSocket>[0]) => {
  useWebSocket(props);
  return <ServerBand />;
};

let there: boolean;
let asked: string[];
const pass = (ms: number) => act(async () => { await vi.advanceTimersByTimeAsync(ms); });

function connect(props: Parameters<typeof useWebSocket>[0] = {}) {
  const { queryClient } = renderWithProviders(<Line {...props} />);
  const all = vi.spyOn(queryClient, 'invalidateQueries');
  act(() => FakeSocket.last.open());
  /** How often all that is on screen was read again. */
  return { everything: () => all.mock.calls.filter(([filters]) => filters === undefined).length };
}

beforeEach(() => {
  vi.useFakeTimers();
  FakeSocket.all = [];
  there = true;
  asked = [];
  vi.stubGlobal('WebSocket', FakeSocket);
  vi.stubGlobal('fetch', vi.fn(async (url: string) => {
    asked.push(String(url));
    if (!there) throw new TypeError('Failed to fetch');
    return new Response('{}', { status: 200 });
  }));
  document.cookie = 'freesdn_csrf=test';
  useServerReach.setState({ awaySince: null, returns: 0, updated: false });
  // The page's turn after a return is drawn by lot. Here it is the first.
  vi.spyOn(Math, 'random').mockReturnValue(0);
});
afterEach(async () => {
  // The last question of a test must not go on in the next one.
  there = true;
  await pass(4_000);
  vi.useRealTimers();
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
  document.cookie = 'freesdn_csrf=; expires=Thu, 01 Jan 1970 00:00:00 GMT';
});

describe('the server is away and comes back', () => {
  it('says so, asks every few seconds, and reads the screen again once when it is back', async () => {
    const { everything } = connect();
    await pass(10_000);
    expect(everything()).toBe(0);
    there = false;
    act(() => FakeSocket.last.drop());
    await pass(300_000);
    expect(screen.getByRole('status')).toHaveTextContent(/^No connection to the server since .+What you see is from before\./);
    // Every three seconds, also with the event line's own tries in between.
    expect(asked.length).toBeGreaterThan(80);
    expect(asked.length).toBeLessThan(110);
    expect(everything()).toBe(0);

    there = true;
    await pass(3_100);
    act(() => FakeSocket.last.open());
    await pass(10_000);
    expect(screen.getByRole('status')).toBeEmptyDOMElement();
    expect(everything()).toBe(1);
  });

  it('does not wait for the next try of the event line, which is half a minute away by then', async () => {
    connect();
    there = false;
    for (let tries = 0; tries < 8; tries += 1) {
      act(() => FakeSocket.last.drop());
      await pass(34_000);
    }
    act(() => FakeSocket.last.drop());
    const before = FakeSocket.all.length;
    there = true;
    await pass(3_100);
    expect(FakeSocket.all.length).toBe(before + 1);
  });

  it('reads the screen again also when only the event line was lost', async () => {
    const { everything } = connect();
    act(() => FakeSocket.last.drop());
    await pass(4_500);
    act(() => FakeSocket.last.open());
    expect(everything()).toBe(1);
    expect(screen.getByRole('status')).toBeEmptyDOMElement();
  });

  it('reads the screen again when the server is back but the event line is not', async () => {
    const { everything } = connect();
    there = false;
    act(() => FakeSocket.last.drop());
    await pass(20_000);
    there = true;
    await pass(6_500);
    expect(everything()).toBe(1);
    // The line opens later: what happened in between was told to nobody.
    act(() => FakeSocket.last.open());
    await pass(30_000);
    expect(everything()).toBe(2);
    await pass(60_000);
    expect(everything()).toBe(2);
  });

  it('does not read everything with every blink of a bad line, and misses nothing', async () => {
    const { everything } = connect();
    for (let blink = 0; blink < 5; blink += 1) {
      act(() => FakeSocket.last.drop());
      await pass(4_500);
      act(() => FakeSocket.last.open());
    }
    expect(everything()).toBe(1);
    await pass(30_000);
    expect(everything()).toBe(2);
  });

  it('reads the screen soon after the return when a late answer had looked like one before', async () => {
    const { everything } = connect();
    there = false;
    act(() => FakeSocket.last.drop());
    await pass(200);
    // An answer that was under way when the server went away.
    act(() => serverAnswered());
    act(() => FakeSocket.last.drop());
    await pass(8_000);
    expect(screen.getByRole('status')).toHaveTextContent('No connection to the server');
    // Nothing is read from a server that is away.
    expect(everything()).toBe(0);
    there = true;
    await pass(3_100);
    act(() => FakeSocket.last.open());
    expect(everything()).toBe(1);
  });

  it('waits a few seconds and not half a minute when the server goes away right after a read', async () => {
    const { everything } = connect();
    for (const reads of [1, 2]) {
      there = false;
      act(() => FakeSocket.last.drop());
      await pass(1_000);
      there = true;
      await pass(3_100);
      act(() => FakeSocket.last.open());
      await pass(5_000);
      expect(everything()).toBe(reads);
    }
  });

  it('leaves the reading to the connection of the app: that of one page does not do it as well', async () => {
    const { everything } = connect({ dispatchWindowEvents: false, subscriptions: ['discovery.*'] });
    act(() => FakeSocket.last.drop());
    await pass(4_500);
    act(() => FakeSocket.last.open());
    await pass(40_000);
    expect(everything()).toBe(0);
  });
});

it('a line that was closed on purpose stays closed: each visit to Discovery left one more', async () => {
  const onStatusChange = vi.fn();
  const { unmount } = renderWithProviders(<Line onStatusChange={onStatusChange} />);
  act(() => FakeSocket.last.open());
  unmount();
  await pass(120_000);
  expect(FakeSocket.all).toHaveLength(1);
  expect(onStatusChange).toHaveBeenLastCalledWith('offline');
  // Nor is a line that somebody closed a server that is away.
  expect(asked).toEqual([]);
});
