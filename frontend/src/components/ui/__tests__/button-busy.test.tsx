// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Keyboard walk of 2026-12-29: Refresh was switched off while its read ran, and the browser takes the focus from a
 * button that is switched off. In the panel "Pending changes", which reads every five seconds, the focus ring was
 * gone after the first read and Enter did nothing. Tab still went on from the same place.
 */
import { readFileSync, readdirSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { fireEvent, render, screen } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { Button } from '../button';

describe('a busy button', () => {
  it('keeps the focus, says it is busy, and does nothing on another press', () => {
    const press = vi.fn();
    const submit = vi.fn((e: React.FormEvent) => e.preventDefault());
    const page = (busy: boolean) => <form onSubmit={submit}><Button type="submit" busy={busy} onClick={press}>Refresh</Button></form>;
    const { rerender } = render(page(false));
    const button = screen.getByRole('button', { name: 'Refresh' });
    button.focus();
    rerender(page(true));
    expect(button).toHaveFocus();
    expect(button).toBeEnabled();
    expect(button).toHaveAttribute('aria-busy', 'true');
    fireEvent.click(button);
    expect(press).not.toHaveBeenCalled();
    expect(submit).not.toHaveBeenCalled();
    rerender(page(false));
    expect(button).not.toHaveAttribute('aria-busy');
    fireEvent.click(button);
    expect(press).toHaveBeenCalledTimes(1);
  });

  it('is how every page shows a read that runs', () => {
    const src = resolve(process.cwd(), 'src');
    const wrong = readdirSync(src, { recursive: true, encoding: 'utf8' })
      .filter((f) => f.endsWith('.tsx') && !f.includes('__tests__'))
      .filter((f) => /disabled=\{[^{}]*\b(\w*[fF]etching|isRefetching|isRefreshing|isFetchingNextPage)\b[^{}]*\}/.test(readFileSync(join(src, f), 'utf8')));
    expect(wrong).toEqual([]);
  });
});
