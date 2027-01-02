// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Messages were stacked without an end: the same one many times over, and the oldest left the screen at the top, where
 * nobody could read or close it.
 */
import { act, render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeEach, expect, it, vi } from 'vitest';
import { ToastProvider, useToast } from '../toast';

let add: ReturnType<typeof useToast>['addToast'];
/** What the app holds. On the screen a message is still there while it fades out, and with a stopped clock it fades for ever. */
let held: ReturnType<typeof useToast>['toasts'];
const Catch = () => { ({ addToast: add, toasts: held } = useToast()); return null; };
beforeEach(() => { render(<ToastProvider><Catch /></ToastProvider>); });

it('shows the same message once, with how often it came', async () => {
  act(() => { for (let i = 0; i < 3; i += 1) add({ title: 'Could not save', description: 'Read-only mode is on.', type: 'error' }); });
  expect(screen.getAllByRole('alert')).toHaveLength(1);
  expect(screen.getByRole('alert')).toHaveTextContent('Could not save×3');
  await userEvent.setup().click(screen.getByRole('button', { name: /dismiss/i }));
  await waitFor(() => expect(screen.queryByRole('alert')).not.toBeInTheDocument());
});

it('keeps apart what is not the same, and what has a button', () => {
  act(() => {
    add({ title: 'Could not save', description: 'one', type: 'error' });
    add({ title: 'Could not save', description: 'two', type: 'error' });
    for (let i = 0; i < 2; i += 1) add({ title: 'Failed', type: 'error', action: { label: 'Try again', onClick: vi.fn() } });
  });
  expect(screen.getAllByRole('alert')).toHaveLength(4);
});

it('stays until the time of the newest one is over', async () => {
  vi.useFakeTimers();
  try {
    act(() => { add({ title: 'Saved', type: 'success', duration: 30 }); });
    act(() => { add({ title: 'Saved', type: 'success', duration: 1500 }); });
    act(() => { vi.advanceTimersByTime(1400); });
    expect(held).toHaveLength(1);
    expect(screen.getByText('Saved')).toBeInTheDocument();
    act(() => { vi.advanceTimersByTime(200); });
    expect(held).toHaveLength(0);
  } finally { vi.useRealTimers(); }
  await waitFor(() => expect(screen.queryByText('Saved')).not.toBeInTheDocument(), { timeout: 5000 });
});

it('scrolls when they do not all fit, with the newest in view', () => {
  act(() => { for (let i = 0; i < 30; i += 1) add({ title: `Message ${i}`, type: 'info' }); });
  const region = screen.getByRole('region', { name: /notifications/i });
  expect(region).toHaveClass('max-h-dvh', 'overflow-y-auto', 'flex-col-reverse');
  expect(region.firstElementChild).toHaveTextContent('Message 29');
});
