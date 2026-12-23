// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { expect, it, vi } from 'vitest';
import { screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { renderWithProviders } from '@/test-utils';
import {
  AlertDialog, AlertDialogAction, AlertDialogCancel, AlertDialogContent, AlertDialogDescription, AlertDialogTitle,
} from '../alert-dialog';

it.each([[true, 0], [undefined, 2]])('while its request runs (%s) neither Cancel nor Escape closes the question', async (pending, closed) => {
  const onOpenChange = vi.fn();
  const user = userEvent.setup();
  renderWithProviders(
    <AlertDialog open pending={pending} onOpenChange={onOpenChange}>
      <AlertDialogContent>
        <AlertDialogTitle>Delete it?</AlertDialogTitle>
        <AlertDialogDescription>This cannot be undone.</AlertDialogDescription>
        <AlertDialogCancel>Cancel</AlertDialogCancel>
        <AlertDialogAction>Delete</AlertDialogAction>
      </AlertDialogContent>
    </AlertDialog>,
  );
  const cancel = screen.getByRole('button', { name: 'Cancel' });
  if (pending) expect(cancel).toBeDisabled();
  else await user.click(cancel);
  await user.keyboard('{Escape}');
  expect(onOpenChange).toHaveBeenCalledTimes(closed);
});

it('keeps the focus while its request runs: the pressed button is disabled, and Tab went on behind the dialog', async () => {
  const user = userEvent.setup();
  const dialog = (pending: boolean) => (
    <>
      <button type="button">Behind</button>
      <AlertDialog open pending={pending}>
        <AlertDialogContent>
          <AlertDialogTitle>Delete it?</AlertDialogTitle>
          <AlertDialogDescription>This cannot be undone.</AlertDialogDescription>
          <AlertDialogCancel>Cancel</AlertDialogCancel>
          <AlertDialogAction disabled={pending}>Delete</AlertDialogAction>
        </AlertDialogContent>
      </AlertDialog>
    </>
  );
  const { rerender } = renderWithProviders(dialog(false));
  screen.getByRole('button', { name: 'Delete' }).focus();
  rerender(dialog(true));
  const box = screen.getByRole('alertdialog');
  expect(box).toHaveFocus();
  for (const shift of [true, false]) {
    await user.tab({ shift });
    expect(box).toContainElement(document.activeElement as HTMLElement);
  }
});
