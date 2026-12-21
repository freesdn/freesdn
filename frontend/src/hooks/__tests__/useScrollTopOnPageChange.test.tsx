// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { act, render } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { MemoryRouter, useLocation, useNavigate, type NavigateFunction } from 'react-router-dom';
import { useScrollTopOnPageChange } from '../useScrollTopOnPageChange';

/**
 * A link to another page opened it as far down as the previous page was scrolled (a phone detail 378px down).
 * Links now open pages at the top, Back returns to the old position, and a tab change keeps it.
 */
let navigate: NavigateFunction;
function Probe() {
  navigate = useNavigate();
  const { pathname } = useLocation();
  // The page key ignores the tab segment, as routeTransitionKey does.
  useScrollTopOnPageChange(pathname.replace(/\/tab-\w+$/, ''));
  return null;
}

let scrollY = 0;
beforeEach(() => {
  scrollY = 0;
  Object.defineProperty(window, 'scrollY', { configurable: true, get: () => scrollY });
  window.scrollTo = vi.fn((opts: ScrollToOptions) => {
    scrollY = opts.top ?? 0;
  }) as unknown as typeof window.scrollTo;
});
afterEach(() => vi.restoreAllMocks());

const scrollUserTo = (y: number) => {
  scrollY = y;
  window.dispatchEvent(new Event('scroll'));
};

describe('useScrollTopOnPageChange', () => {
  it('opens a new page at the top and returns to the old position on Back', async () => {
    render(
      <MemoryRouter initialEntries={['/phones']}>
        <Probe />
      </MemoryRouter>,
    );
    scrollUserTo(1789);
    await act(async () => navigate('/phones/ph-1'));
    expect(scrollY).toBe(0);
    await act(async () => navigate(-1));
    expect(scrollY).toBe(1789);
  });

  it('keeps the scroll on a tab change inside the page', async () => {
    render(
      <MemoryRouter initialEntries={['/vpn']}>
        <Probe />
      </MemoryRouter>,
    );
    scrollUserTo(120);
    await act(async () => navigate('/vpn/tab-tunnels'));
    expect(scrollY).toBe(120);
  });
});
