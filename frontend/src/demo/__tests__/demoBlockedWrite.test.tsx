// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** A change in the demo is not made: the visitor reads that, and not "Changes saved" beside it. */
import { act, render, screen, waitFor } from '@testing-library/react';
import { expect, it, vi } from 'vitest';
import { ToastProvider } from '@/components/ui/toast';
import { useToast } from '@/hooks/use-toast';
import { DemoModeBanner } from '../DemoModeBanner';

vi.mock('../mode', () => ({ isDemoMode: true }));

let toast: ReturnType<typeof useToast>['toast'];
const Page = () => { ({ toast } = useToast()); return null; };
const NOTE = 'Read-only demo';

it('shows the note alone after a change, and leaves every other message', async () => {
  render(<ToastProvider><Page /><DemoModeBanner /></ToastProvider>);
  act(() => { toast({ title: 'Copied' }); });
  expect(screen.getByText('Copied')).toBeInTheDocument();

  act(() => { window.dispatchEvent(new CustomEvent('freesdn-demo-write-blocked')); });
  act(() => { toast({ title: 'Changes saved' }); });
  act(() => { toast({ title: 'Not checked', variant: 'destructive' }); });
  await waitFor(() => expect(screen.queryByText('Changes saved')).not.toBeInTheDocument());
  expect(screen.getByText(NOTE)).toBeInTheDocument();
  expect(screen.getByText('Not checked')).toBeInTheDocument();
});

it('leaves a message that comes later', () => {
  vi.useFakeTimers();
  try {
    render(<ToastProvider><Page /><DemoModeBanner /></ToastProvider>);
    act(() => { window.dispatchEvent(new CustomEvent('freesdn-demo-write-blocked')); });
    act(() => { vi.advanceTimersByTime(2_000); });
    act(() => { toast({ title: 'Copied' }); });
    expect(screen.getByText('Copied')).toBeInTheDocument();
  } finally {
    vi.useRealTimers();
  }
});
