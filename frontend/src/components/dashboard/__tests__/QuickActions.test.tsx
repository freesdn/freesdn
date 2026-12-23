// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** The dashboard's quick actions: only what the account may do. */
import { expect, it, vi } from 'vitest';
import { screen } from '@testing-library/react';

import { renderWithProviders } from '@/test-utils';
import { QuickActions } from '../QuickActions';

it('leaves out an action the page gives no handler for', () => {
  renderWithProviders(<QuickActions onDiscovery={vi.fn()} />);
  expect(screen.getAllByRole('button')).toHaveLength(1);
  expect(screen.getByRole('button', { name: /Discovery/ })).toBeInTheDocument();
});

it('says so when nothing is left', () => {
  renderWithProviders(<QuickActions />);
  expect(screen.queryByRole('button')).not.toBeInTheDocument();
  expect(screen.getByText('Your access lets you view this page, but not change anything on it.')).toBeInTheDocument();
});
