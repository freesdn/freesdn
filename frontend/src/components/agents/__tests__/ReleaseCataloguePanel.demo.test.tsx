// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** The demo asks no server for releases. It said they "could not be loaded" and to check the account. */
import { expect, it, vi } from 'vitest';
import { screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { renderWithProviders } from '@/test-utils';
import { ReleaseCataloguePanel } from '../ReleaseCataloguePanel';

vi.mock('@/demo/mode', () => ({ isDemoMode: true, demoWriteMessage: '' }));

it('says that the demo has no list of releases', async () => {
  renderWithProviders(<ReleaseCataloguePanel />);
  await userEvent.click(screen.getByRole('button', { name: /load/i }));
  expect(await screen.findByText(/^The demo has no list of releases/)).toBeInTheDocument();
  expect(screen.queryByRole('alert')).not.toBeInTheDocument();
});
