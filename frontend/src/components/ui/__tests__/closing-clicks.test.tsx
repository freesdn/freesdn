// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * A dialog or menu stays on the page while it fades out. The second click of a double click on "Reboot" or "Sync now"
 * landed there and sent the request again: a device restarted twice, a delete that worked was followed by an error.
 */
import type { ReactElement } from 'react';
import { fireEvent, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { renderWithProviders } from '@/test-utils';
import {
  AlertDialog, AlertDialogAction, AlertDialogContent, AlertDialogDescription, AlertDialogTitle, AlertDialogTrigger,
} from '../alert-dialog';
import { Dialog, DialogClose, DialogContent, DialogDescription, DialogTitle, DialogTrigger } from '../dialog';
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuTrigger } from '../dropdown-menu';

const run = vi.fn();

beforeEach(() => {
  run.mockClear();
  // jsdom has no animations. With one that starts on closing, Radix keeps the closed content until it ends.
  const real = window.getComputedStyle.bind(window);
  vi.spyOn(window, 'getComputedStyle').mockImplementation((el, pseudo) => {
    const style = real(el, pseudo);
    return new Proxy(style, {
      get: (target, key) => {
        if (key === 'animationName') return (el as HTMLElement).dataset.state === 'closed' ? 'out' : 'in';
        const value = Reflect.get(target, key) as unknown;
        return typeof value === 'function' ? value.bind(target) : value;
      },
    });
  });
});

afterEach(() => vi.restoreAllMocks());

const CASES: Array<[string, string, ReactElement]> = [
  ['confirmation', 'button', (
    <AlertDialog>
      <AlertDialogTrigger>Open</AlertDialogTrigger>
      <AlertDialogContent>
        <AlertDialogTitle>Reboot?</AlertDialogTitle>
        <AlertDialogDescription>It restarts.</AlertDialogDescription>
        <AlertDialogAction onClick={run}>Run</AlertDialogAction>
      </AlertDialogContent>
    </AlertDialog>
  )],
  ['dialog', 'button', (
    <Dialog>
      <DialogTrigger>Open</DialogTrigger>
      <DialogContent>
        <DialogTitle>Reboot?</DialogTitle>
        <DialogDescription>It restarts.</DialogDescription>
        <DialogClose onClick={run}>Run</DialogClose>
      </DialogContent>
    </Dialog>
  )],
  ['menu', 'menuitem', (
    <DropdownMenu>
      <DropdownMenuTrigger>Open</DropdownMenuTrigger>
      <DropdownMenuContent>
        <DropdownMenuItem onClick={run}>Run</DropdownMenuItem>
      </DropdownMenuContent>
    </DropdownMenu>
  )],
];

it.each(CASES)('takes one click of a double click: %s', async (_name, role, ui) => {
  const user = userEvent.setup();
  renderWithProviders(ui);
  await user.click(screen.getByRole('button', { name: 'Open' }));
  const action = await screen.findByRole(role, { name: 'Run' });
  fireEvent.click(action);
  // Closing, and still there.
  expect(action).toBeInTheDocument();
  expect(action.closest('[data-state="closed"]')).not.toBeNull();
  fireEvent.click(action);
  expect(run).toHaveBeenCalledTimes(1);
});
