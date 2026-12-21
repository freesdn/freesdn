// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Each bar of the backups timeline is a button that opens that backup's history, but its only text was a hover
 * tooltip kept out of the accessibility tree, so a screen reader announced ten unnamed buttons (keyboard and
 * screen-reader pass of 2026-12-19). Each bar now names its backup, size and age.
 */
import { screen } from '@testing-library/react';
import { beforeEach, expect, it } from 'vitest';
import { renderWithProviders } from '@/test-utils';
import BackupsPage from '../BackupsPage';
import { installPageFixture, row } from './vaultPageFixture';

const { state } = installPageFixture();
const A = '11111111-1111-4111-8111-111111111111';
const B = '22222222-2222-4222-8222-222222222222';

beforeEach(() => {
  state.backups = [row(false, A), row(false, B)];
});

it('names every timeline bar after its backup', async () => {
  renderWithProviders(<BackupsPage />, { initialPath: '/backups', routePath: '/backups/:tab?' });
  for (const id of [A, B]) {
    expect(await screen.findByRole('button', { name: new RegExp(`^Owned archive ${id}, .+\\. Open its history$`) })).toBeInTheDocument();
  }
});
