// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Keyboard walk of 2026-12-30 over the ten first pages: "Save changes", "Mark all read" and "Evaluate rules" are
 * switched off while they work, and the browser takes the focus from a button that is switched off (jsdom does not, so
 * the test takes it). On the last page of a table the pressed button stays off.
 */
import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { expect, it, vi } from 'vitest';
import { Button } from '../button';
import { DataTable } from '../data-table';

const page = (off: boolean) => <><input aria-label="Name" /><Button disabled={off}>Save</Button></>;
/** jsdom ignores blur() on a button that is off, so it is on for that moment. */
const browserDrops = () => {
  const el = document.activeElement as HTMLButtonElement;
  const off = el.disabled;
  el.disabled = false;
  el.blur();
  el.disabled = off;
  expect(document.body).toHaveFocus();
};

it('gives the focus back to the button when the change is through', async () => {
  const { rerender } = render(page(false));
  await userEvent.tab();
  await userEvent.tab();
  expect(screen.getByRole('button')).toHaveFocus();
  rerender(page(true));
  browserDrops();
  rerender(page(false));
  expect(screen.getByRole('button')).toHaveFocus();
});

it('leaves the focus where it went meanwhile, and a button that never had it alone', async () => {
  const { rerender } = render(page(false));
  await userEvent.tab();
  await userEvent.tab();
  rerender(page(true));
  screen.getByLabelText('Name').focus();
  rerender(page(false));
  expect(screen.getByLabelText('Name')).toHaveFocus();
  (document.activeElement as HTMLElement).blur();
  rerender(page(true));
  rerender(page(false));
  expect(document.body).toHaveFocus();
});

it('does not take the focus back once something else has had it', async () => {
  // Two "Back up now" in a list: the first one to be through took the focus of the second, and Enter ran it again.
  const rowsOf = (first: boolean, second: boolean) => <><Button disabled={first}>One</Button><Button disabled={second}>Two</Button></>;
  const { rerender } = render(rowsOf(false, false));
  await userEvent.tab();
  rerender(rowsOf(true, false));
  browserDrops();
  screen.getByRole('button', { name: 'Two' }).focus();
  rerender(rowsOf(true, true));
  browserDrops();
  rerender(rowsOf(false, true));
  expect(document.body).toHaveFocus();
});

it('passes its element on to both kinds of ref', () => {
  const call = vi.fn();
  const ref = { current: null as HTMLButtonElement | null };
  render(<><Button ref={call}>One</Button><Button ref={ref}>Two</Button></>);
  expect(call).toHaveBeenCalledWith(screen.getByRole('button', { name: 'One' }));
  expect(ref.current).toBe(screen.getByRole('button', { name: 'Two' }));
});

it('a hand-made pair of page buttons does the same', async () => {
  const pages = (page: number) => (
    <div>
      <Button turnsPage disabled={page === 1}>Previous</Button>
      <Button turnsPage disabled={page === 3}>Next</Button>
      <Button>Export</Button>
    </div>
  );
  const { rerender } = render(pages(2));
  await userEvent.tab();
  await userEvent.tab();
  expect(screen.getByRole('button', { name: 'Next' })).toHaveFocus();
  rerender(pages(3));
  expect(screen.getByRole('button', { name: 'Previous' })).toHaveFocus();
  rerender(pages(1));
  expect(screen.getByRole('button', { name: 'Next' })).toHaveFocus();
});

it('goes to the button that turns back on the first and the last page of a table', async () => {
  const rows = Array.from({ length: 25 }, (_, i) => ({ id: String(i), name: `Row ${i}` }));
  render(<DataTable data={rows} columns={[{ id: 'name', accessorKey: 'name', header: 'Name' }]} defaultPageSize={10} />);
  const button = (name: string) => screen.getByRole('button', { name });
  await userEvent.click(button('Next page'));
  expect(button('Next page')).toHaveFocus();
  await userEvent.click(button('Last page'));
  expect(button('Previous page')).toHaveFocus();
  await userEvent.click(button('First page'));
  expect(button('Next page')).toHaveFocus();
});
