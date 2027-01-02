// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The browser says "offline" when the computer has no network. The library then held every request back: a page stayed
 * in its loading state, and a write ran by itself when the network was there again, minutes after the button was pressed.
 */
import { MutationObserver, onlineManager } from '@tanstack/react-query';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { queryClient } from '../queryClient';

beforeEach(() => onlineManager.setOnline(false));
afterEach(() => { onlineManager.setOnline(true); queryClient.clear(); });

it('asks a server on this machine also without a network', async () => {
  const read = vi.fn(async () => 'answer');
  void queryClient.fetchQuery({ queryKey: ['here'], queryFn: read });
  await vi.waitFor(() => expect(read).toHaveBeenCalledTimes(1));
});

it('a write without a network fails now and does not run later', async () => {
  const reboot = vi.fn(async () => { throw new Error('Network Error'); });
  const failed = vi.fn();
  new MutationObserver(queryClient, { mutationFn: reboot, onError: failed }).mutate(undefined).catch(() => {});
  await vi.waitFor(() => expect(failed).toHaveBeenCalledTimes(1));
  onlineManager.setOnline(true);
  await new Promise((r) => setTimeout(r, 30));
  expect(reboot).toHaveBeenCalledTimes(1);
});
