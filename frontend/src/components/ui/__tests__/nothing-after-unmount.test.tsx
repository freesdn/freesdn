// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * "Try again" shows for at least 400 ms that it works, and set its state after that also when the button was gone. The
 * CI of 2026-12-29 failed on it with 7,260 green tests: a file had ended, and React found no `window`. React reads
 * `window.event` for every state that is set, so a read that a component of ours causes after the unmount is a state set
 * on something that is gone. React's own scheduler reads it too, on a busy machine also after the unmount.
 */
import { readFileSync, readdirSync } from 'node:fs';
import { join, resolve } from 'node:path';
import type { ReactElement } from 'react';
import { act, screen } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { PageHeader } from '@/components/layout/PageHeader';
import { renderWithProviders } from '@/test-utils';
import { Button } from '../button';
import { ErrorState } from '../empty-state';
import { ToastProvider, useToast } from '../toast';

let own: PropertyDescriptor | undefined;

function watchStates() {
  const read = vi.fn();
  own = Object.getOwnPropertyDescriptor(window, 'event');
  Object.defineProperty(window, 'event', {
    configurable: true,
    get: () => {
      const ours = new Error().stack?.split('\n').find((line) => /[\\/]src[\\/]/.test(line) && !line.includes('__tests__'));
      if (ours) read(ours.trim());
      return undefined;
    },
  });
  return read;
}
afterEach(() => {
  if (own) Object.defineProperty(window, 'event', own);
  else Reflect.deleteProperty(window, 'event');
});

function Message() {
  const { addToast } = useToast();
  return <Button onClick={() => addToast({ type: 'success', title: 'Saved', duration: 300 })}>Save</Button>;
}

describe('no state is set once the component is gone', () => {
  it.each<[string, string, () => ReactElement]>([
    ['Try again', 'Try again', () => <ErrorState message="Away" onRetry={() => Promise.resolve()} />],
    ['the Refresh of a page', 'Refresh', () => <PageHeader title="Sites" onRefresh={() => Promise.resolve()} />],
    ['a message that goes away by itself', 'Save', () => <ToastProvider><Message /></ToastProvider>],
  ])('%s', async (_what, button, ui) => {
    const { unmount } = renderWithProviders(ui());
    vi.useFakeTimers();
    try {
      await act(async () => { screen.getByRole('button', { name: button }).click(); await vi.advanceTimersByTimeAsync(50); });
      unmount();
      const read = watchStates();
      await vi.advanceTimersByTimeAsync(1000);
      expect(read).not.toHaveBeenCalled();
    } finally { vi.useRealTimers(); }
  });

  it('no timer that nobody can stop sets a state', () => {
    const src = resolve(process.cwd(), 'src');
    const bare = readdirSync(src, { recursive: true, encoding: 'utf8' })
      .filter((f) => /\.tsx?$/.test(f) && !/__tests__|\.stories\./.test(f))
      .filter((f) => /^\s*(?:window\.)?setTimeout\(\(\) => \{?\s*set[A-Z]/m.test(readFileSync(join(src, f), 'utf8')));
    expect(bare).toEqual([]);
  });
});
