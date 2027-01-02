// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** The rows of the page before stay while the next page loads: what is shown, and where the new page starts. */
import { act, render, screen } from '@testing-library/react';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { usePageTurn } from '../usePageTurn';

const scrolled = vi.fn();
let top = -400;

function List({ page, waiting }: { page: number; waiting: boolean }) {
  const [shown, list] = usePageTurn(page, waiting);
  return <><div ref={list} data-testid="list">page {shown}</div><button>Next</button></>;
}

beforeEach(() => {
  scrolled.mockReset();
  top = -400;
  Element.prototype.scrollIntoView = scrolled;
  vi.spyOn(Element.prototype, 'getBoundingClientRect').mockImplementation(() => ({ top }) as DOMRect);
});
afterEach(() => vi.restoreAllMocks());

const turn = () => {
  const { rerender } = render(<List page={1} waiting={false} />);
  rerender(<List page={2} waiting />);
  expect(screen.getByTestId('list')).toHaveTextContent('page 1');
  expect(scrolled).not.toHaveBeenCalled();
  rerender(<List page={2} waiting={false} />);
  expect(screen.getByTestId('list')).toHaveTextContent('page 2');
};

it('says the page whose rows are shown, and brings the new one to its top', () => {
  turn();
  expect(scrolled).toHaveBeenCalledTimes(1);
});

it('leaves the window alone when the top of the list is in view, and on opening', () => {
  top = 120;
  turn();
  expect(scrolled).not.toHaveBeenCalled();
});

it('leaves the window alone when the same page is read again', () => {
  const { rerender } = render(<List page={3} waiting={false} />);
  for (let i = 0; i < 3; i++) rerender(<List page={3} waiting={false} />);
  expect(scrolled).not.toHaveBeenCalled();
});

it('keeps the button in view for the keyboard', () => {
  const { rerender } = render(<List page={1} waiting={false} />);
  const next = screen.getByRole('button');
  act(() => next.focus());
  vi.spyOn(next, 'matches').mockImplementation((s) => s === ':focus-visible');
  rerender(<List page={2} waiting={false} />);
  expect(screen.getByTestId('list')).toHaveTextContent('page 2');
  expect(scrolled).not.toHaveBeenCalled();
});
