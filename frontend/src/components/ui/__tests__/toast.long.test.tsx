// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * A failed change can answer with a list of what to put back by hand, longer than 1,000 characters. The message box
 * took it away after eight seconds.
 */
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { act, render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { readingTime, ToastProvider, useToast } from '../toast';

let add: ReturnType<typeof useToast>['addToast'];
/** What the app holds. On the screen a message is still there while it fades out, and with a stopped clock it fades for ever. */
let held: ReturnType<typeof useToast>['toasts'];
const Catch = () => { ({ addToast: add, toasts: held } = useToast()); return null; };
beforeEach(() => { render(<ToastProvider><Catch /></ToastProvider>); });
const LONG = `Put these back by hand: ${'mailbox 1201, pin; '.repeat(60)}end of the list`;

it('keeps a long failure, whole, until it is closed', async () => {
  act(() => {
    add({ title: 'Failed', description: LONG, type: 'error', duration: 20 });
    add({ title: 'Saved', type: 'success', duration: 20 });
  });
  // The short one beside it had the same time and is gone.
  await waitFor(() => expect(screen.queryByText('Saved')).not.toBeInTheDocument(), { timeout: 5000 });
  expect(screen.getByText(LONG)).toHaveAttribute('tabindex', '0');
  await userEvent.setup().click(screen.getByRole('button', { name: /dismiss/i }));
  await waitFor(() => expect(screen.queryByText(LONG)).not.toBeInTheDocument(), { timeout: 5000 });
});

it.each([
  ['a short failure', { type: 'error' as const, description: 'The gateway did not answer.' }],
  ['a long success', { type: 'success' as const, description: LONG }],
])('lets %s go by itself', async (_name, toast) => {
  act(() => { add({ title: 'Message', duration: 20, ...toast }); });
  expect(screen.getByText('Message')).toBeInTheDocument();
  await waitFor(() => expect(screen.queryByText('Message')).not.toBeInTheDocument(), { timeout: 5000 });
});

describe('the time a message stays', () => {
  it.each([
    ['a short one', { title: 'Saved', type: 'success' as const }, 5000, 5000],
    ['a short failure', { title: 'Not saved', type: 'error' as const, description: 'No answer.' }, 8000, 8000],
    ['250 letters', { title: 'Tunnel', type: 'success' as const, description: 'a'.repeat(250) }, 15_000, 20_000],
    ['80 Chinese characters, as long to read as 240 letters', { title: '隧道', type: 'success' as const, description: '网'.repeat(80) }, 15_000, 20_000],
  ])('is enough to read it: %s', (_name, toast, least, most) => {
    expect(readingTime(toast)).toBeGreaterThanOrEqual(least);
    expect(readingTime(toast)).toBeLessThanOrEqual(most);
  });

  it('a success of 250 letters is still there after ten seconds, and goes', () => {
    vi.useFakeTimers();
    try {
      act(() => { add({ title: 'Tunnel', description: 'b'.repeat(250), type: 'success' }); add({ title: 'Saved', type: 'success' }); });
      act(() => { vi.advanceTimersByTime(10_000); });
      expect(held.map((toast) => toast.title)).toEqual(['Tunnel']);
      expect(screen.getByText('Tunnel')).toBeInTheDocument();
      act(() => { vi.advanceTimersByTime(15_000); });
    } finally { vi.useRealTimers(); }
    return waitFor(() => expect(screen.queryByText('Tunnel')).not.toBeInTheDocument(), { timeout: 5000 });
  });
});
