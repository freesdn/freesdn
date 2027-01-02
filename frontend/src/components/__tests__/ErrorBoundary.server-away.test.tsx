// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * A page file does not arrive. After an update a reload brings the new one. While the server is away, a reload left the
 * person on the browser's own error page, which never comes back by itself.
 */
import { act, render, screen } from '@testing-library/react';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { leavePage } from '@/lib/leavePage';
import { useServerReach } from '@/lib/serverReach';
import { ErrorBoundary } from '../ErrorBoundary';

let there: boolean;
let reload: ReturnType<typeof vi.spyOn>;
const pass = (ms: number) => act(async () => { await vi.advanceTimersByTimeAsync(ms); });
const Missing = ({ text = 'Failed to fetch dynamically imported module: /assets/ControllersPage-x.js' }) => { throw new TypeError(text); };
const at = (path: string, page: React.ReactNode) => <ErrorBoundary level="route" resetKeys={[path]}>{page}</ErrorBoundary>;

beforeEach(() => {
  vi.useFakeTimers();
  there = true;
  sessionStorage.clear();
  vi.spyOn(console, 'error').mockImplementation(() => {});
  reload = vi.spyOn(leavePage, 'reload').mockImplementation(() => {});
  vi.stubGlobal('fetch', vi.fn(async () => {
    if (!there) throw new TypeError('Failed to fetch');
    return new Response('{}');
  }));
  useServerReach.setState({ awaySince: null, returns: 0, updated: false });
});
afterEach(async () => {
  there = true;
  await pass(4_000);
  vi.useRealTimers();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

it.each([undefined, 'Unable to preload CSS for /assets/vendor-topology-x.css'])('loads the page again at once when the server is there (%s)', async (text) => {
  render(at('/controllers', <Missing text={text} />));
  await pass(0);
  expect(reload).toHaveBeenCalledTimes(1);
});

it('waits for a server that is away, says so, and then loads the page', async () => {
  there = false;
  render(at('/controllers', <Missing />));
  await pass(300_000);
  expect(reload).not.toHaveBeenCalled();
  expect(screen.getByRole('status')).toHaveTextContent('Waiting for the server');
  expect(screen.queryByText(/crashed/)).toBeNull();
  there = true;
  // The next look at the server, and then the turn of this page.
  await pass(6_000);
  expect(reload).toHaveBeenCalledTimes(1);
});

it('does not load again for somebody who has gone to another page meanwhile', async () => {
  there = false;
  const { rerender } = render(at('/controllers', <Missing />));
  await pass(10_000);
  rerender(at('/devices', <p>Devices</p>));
  there = true;
  await pass(10_000);
  expect(screen.getByText('Devices')).toBeInTheDocument();
  expect(reload).not.toHaveBeenCalled();
});

it('stops after one try in a minute, names the reason, and offers what can help', async () => {
  sessionStorage.setItem('freesdn:stale-chunk-reload', String(Date.now()));
  render(at('/controllers', <Missing />));
  await pass(0);
  expect(reload).not.toHaveBeenCalled();
  expect(screen.getByText('This page could not be loaded')).toBeInTheDocument();
  // "Retry" asked for the same missing file again.
  expect(screen.queryByRole('button', { name: 'Retry' })).toBeNull();
  act(() => screen.getByRole('button', { name: 'Refresh page' }).click());
  expect(reload).toHaveBeenCalledTimes(1);
});
