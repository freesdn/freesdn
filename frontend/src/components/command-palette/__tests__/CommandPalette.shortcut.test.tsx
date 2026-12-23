// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * One press of Ctrl+K opens the command palette. The palette and useGlobalShortcuts both listened for it and each
 * toggled the palette, so one press opened and closed it.
 */
import { useState } from 'react';
import { fireEvent, screen, waitFor } from '@testing-library/react';
import { expect, it } from 'vitest';
import { useGlobalShortcuts } from '@/hooks/useGlobalShortcuts';
import { renderWithProviders } from '@/test-utils';
import { CommandPalette } from '../CommandPalette';

/** The palette and the shortcuts as App.tsx connects them. */
function Shell() {
  const [open, setOpen] = useState(false);
  useGlobalShortcuts({ onOpenCommandPalette: () => setOpen((o) => !o) });
  return <CommandPalette open={open} onOpenChange={setOpen} />;
}

it.each([['Ctrl', { ctrlKey: true }], ['Cmd', { metaKey: true }]])('%s+K opens the palette, and closes it again', async (_name, keys) => {
  renderWithProviders(<Shell />);
  expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
  fireEvent.keyDown(document.body, { key: 'k', ...keys });
  expect(await screen.findByRole('dialog')).toBeInTheDocument();
  fireEvent.keyDown(document.body, { key: 'k', ...keys });
  await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
});
