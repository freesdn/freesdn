// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** The next step opened in the middle of the page, its last button lay under a phone's browser bars, and nothing told a screen reader. */
import { beforeEach, expect, it, vi } from 'vitest';
import { screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import SetupPage from '@/pages/setup/SetupPage';
import { setupApi } from '@/lib/setup-api';
import { useSetupStore } from '@/stores/setupStore';
import { renderWithProviders } from '@/test-utils';

vi.setConfig({ testTimeout: 20_000 });

beforeEach(() => {
  vi.restoreAllMocks();
  useSetupStore.getState().reset();
  useSetupStore.setState({ currentStep: 2, stepsCompleted: [0, 1], organizationName: 'Branch HQ', organizationSlug: 'branch-hq' });
  vi.spyOn(setupApi, 'getStatus').mockResolvedValue({ is_complete: false, current_step: 'welcome', steps_completed: [] } as never);
});

it('the next step starts at its top and takes the focus', async () => {
  renderWithProviders(<SetupPage />);
  await screen.findByRole('heading', { name: 'Create organization' });
  screen.getByRole('main').scrollTop = 400;
  await userEvent.setup().click(screen.getByRole('button', { name: 'Continue' }));
  await screen.findByRole('heading', { name: 'Create admin account' });
  expect(screen.getByRole('main').scrollTop).toBe(0);
  await waitFor(() => expect(screen.getByRole('main')).toHaveFocus());
  expect(screen.getByRole('main')).toHaveAccessibleName('Admin');
});

it('does not take the focus when the page opens', async () => {
  renderWithProviders(<SetupPage />);
  await screen.findByRole('heading', { name: 'Create organization' });
  expect(screen.getByRole('main')).not.toHaveFocus();
});

it('has one main heading, and is as high as what a phone shows', async () => {
  renderWithProviders(<SetupPage />);
  await screen.findByRole('heading', { name: 'Create organization' });
  expect(screen.getAllByRole('heading', { level: 1 })).toHaveLength(1);
  const frame = screen.getByRole('main').parentElement!;
  expect(frame).toHaveClass('h-dvh');
  expect(frame).not.toHaveClass('h-screen');
});
