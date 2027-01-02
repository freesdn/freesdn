// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Radix gives focus back only to a DialogTrigger. Most dialogs here open from state (a toolbar button's onClick),
 * so closing one with Escape dropped focus on the page body and the next Tab started over from the top bar (found
 * by the keyboard pass of 2026-12-19 on Backups' Schedule and History and Automation's Create rule). Focus now
 * goes back to the button that opened it.
 */
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { useState } from 'react';
import { describe, expect, it } from 'vitest';
import { Dialog, DialogContent, DialogDescription, DialogTitle } from '../dialog';
import { AlertDialog, AlertDialogCancel, AlertDialogContent, AlertDialogDescription, AlertDialogTitle } from '../alert-dialog';

function Page({ alert = false, autoFocusField = false }: { alert?: boolean; autoFocusField?: boolean }) {
  const [open, setOpen] = useState(false);
  return (
    <main>
      <button type="button">Before</button>
      <button type="button" onClick={() => setOpen(true)}>Schedule</button>
      {alert ? (
        <AlertDialog open={open} onOpenChange={setOpen}>
          <AlertDialogContent>
            <AlertDialogTitle>Sure?</AlertDialogTitle>
            <AlertDialogDescription>Check.</AlertDialogDescription>
            <AlertDialogCancel>Cancel</AlertDialogCancel>
          </AlertDialogContent>
        </AlertDialog>
      ) : (
        <Dialog open={open} onOpenChange={setOpen}>
          <DialogContent>
            <DialogTitle>Backup schedule</DialogTitle>
            <DialogDescription>When backups run.</DialogDescription>
            <input aria-label="Hour" autoFocus={autoFocusField} />
          </DialogContent>
        </Dialog>
      )}
    </main>
  );
}

describe('a dialog opened from state', () => {
  it.each([false, true])('gives focus back to its button on Escape (alert dialog: %s)', async (alert) => {
    const user = userEvent.setup();
    render(<Page alert={alert} />);
    const button = screen.getByRole('button', { name: 'Schedule' });
    button.focus();
    await user.keyboard('{Enter}');
    await screen.findByRole(alert ? 'alertdialog' : 'dialog');
    await user.keyboard('{Escape}');
    await waitFor(() => expect(screen.queryByRole(alert ? 'alertdialog' : 'dialog')).toBeNull());
    await waitFor(() => expect(document.activeElement).toBe(button));
  });

  it('gives focus back when a field took it with autoFocus as the dialog opened', async () => {
    const user = userEvent.setup();
    render(<Page autoFocusField />);
    const button = screen.getByRole('button', { name: 'Schedule' });
    button.focus();
    await user.keyboard('{Enter}');
    await screen.findByRole('dialog');
    await waitFor(() => expect(screen.getByRole('textbox', { name: 'Hour' })).toHaveFocus());
    await user.keyboard('{Escape}');
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
    await waitFor(() => expect(document.activeElement).toBe(button));
  });
});

// Review of 2026-12-19: focus going to the body fires no focusin, so a field focused long before could pass for the
// opener of a dialog opened by a click on something that takes no focus (a clickable card, or a button in Safari).
function CardPage() {
  const [open, setOpen] = useState(false);
  return (
    <main>
      <input aria-label="Search" />
      <div onClick={() => setOpen(true)}>Open card</div>
      <Dialog open={open} onOpenChange={setOpen}>
        <DialogContent>
          <DialogTitle>Card</DialogTitle>
          <DialogDescription>Details.</DialogDescription>
          <input aria-label="Note" autoFocus />
        </DialogContent>
      </Dialog>
    </main>
  );
}

it.each([true, false])('gives focus back when the page was hidden until the code of the dialog was there (place taken: %s)', async (taken) => {
  // Walk of 2026-12-30, "Adopt device": React hides the page while something new loads, and the browser takes the focus
  // from what is hidden. After Escape it was nowhere, only at the first opening.
  const user = userEvent.setup();
  const page = (open: boolean) => (
    <main>
      <input aria-label="Search" />
      <button type="button">Adopt</button>
      <Dialog open={open}>
        <DialogContent><DialogTitle>Adopt device</DialogTitle><DialogDescription>Driver.</DialogDescription><input aria-label="Driver" /></DialogContent>
      </Dialog>
    </main>
  );
  const { rerender } = render(page(false));
  screen.getByLabelText('Search').focus();
  const button = screen.getByRole('button', { name: 'Adopt' });
  await user.tab();
  expect(button).toHaveFocus();
  button.checkVisibility = () => false;
  button.blur();
  if (taken) {
    const main = screen.getByRole('main');
    main.tabIndex = -1;
    main.setAttribute('data-focus-place', '');
    main.focus();
  }
  rerender(page(true));
  await waitFor(() => expect(screen.getByLabelText('Driver')).toHaveFocus());
  button.checkVisibility = () => true;
  rerender(page(false));
  await waitFor(() => expect(button).toHaveFocus());
});

it('does not send focus to an old field when the dialog was opened from nowhere', async () => {
  const user = userEvent.setup();
  render(<CardPage />);
  const search = screen.getByRole('textbox', { name: 'Search' });
  search.focus();
  search.blur();
  fireEvent.click(screen.getByText('Open card'));
  await waitFor(() => expect(screen.getByRole('textbox', { name: 'Note' })).toHaveFocus());
  await user.keyboard('{Escape}');
  await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
  expect(search).not.toHaveFocus();
});
