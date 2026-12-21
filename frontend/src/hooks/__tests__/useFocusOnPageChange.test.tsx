// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { act, render, screen } from '@testing-library/react';
import { useRef } from 'react';
import { describe, expect, it } from 'vitest';
import { MemoryRouter, useLocation, useNavigate } from 'react-router-dom';
import { useFocusOnPageChange } from '../useFocusOnPageChange';

/**
 * Opening a card with the keyboard left focus on an element the next page no longer had; it fell to the body.
 * Focus that the page change takes away now moves to the main content; focus kept elsewhere stays.
 */
function Shell() {
  const mainRef = useRef<HTMLElement>(null);
  const { pathname } = useLocation();
  const navigate = useNavigate();
  useFocusOnPageChange(pathname, mainRef);
  return (
    <>
      <nav>
        <button onClick={() => navigate('/devices')}>sidebar link</button>
      </nav>
      <main ref={mainRef} tabIndex={-1} data-testid="main">
        {pathname === '/phones' && <button onClick={() => navigate('/phones/1')}>phone card</button>}
      </main>
    </>
  );
}

const nextFrame = () => act(() => new Promise<void>((resolve) => requestAnimationFrame(() => resolve())));

describe('useFocusOnPageChange', () => {
  it('moves focus the page change took away to the main content', async () => {
    render(<MemoryRouter initialEntries={['/phones']}><Shell /></MemoryRouter>);
    const card = screen.getByRole('button', { name: 'phone card' });
    card.focus();
    await act(async () => card.click());
    await nextFrame();
    expect(document.activeElement).toBe(screen.getByTestId('main'));
  });

  it('leaves focus that is still somewhere else alone', async () => {
    render(<MemoryRouter initialEntries={['/phones']}><Shell /></MemoryRouter>);
    const link = screen.getByRole('button', { name: 'sidebar link' });
    link.focus();
    await act(async () => link.click());
    await nextFrame();
    expect(document.activeElement).toBe(link);
  });
});
