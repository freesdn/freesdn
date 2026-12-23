// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * A failed change can answer with a list of what to put back by hand, longer than 1,000 characters. The message box
 * took it away after eight seconds.
 */
import { beforeEach, expect, it } from 'vitest';
import { act, render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { ToastProvider, useToast } from '../toast';

let add: ReturnType<typeof useToast>['addToast'];
const Catch = () => { add = useToast().addToast; return null; };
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
