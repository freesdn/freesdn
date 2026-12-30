// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** What a setup step refuses is announced, and the module and migration rows say what is true. */
import { beforeEach, expect, it, vi } from 'vitest';
import { screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { setupApi } from '@/lib/setup-api';
import { CompleteStep } from '@/pages/setup/steps/CompleteStep';
import { DatabaseStep } from '@/pages/setup/steps/DatabaseStep';
import { ModulesStep } from '@/pages/setup/steps/ModulesStep';
import { OrganizationStep } from '@/pages/setup/steps/OrganizationStep';
import { useSetupStore } from '@/stores/setupStore';
import { fillIn, renderWithProviders } from '@/test-utils';

vi.setConfig({ testTimeout: 20_000 });

const option = (id: string, name: string, requires: string[] = []) => ({ id, name, description: '', category: 'Core', recommended: false, requires }) as never;

beforeEach(() => {
  vi.restoreAllMocks();
  useSetupStore.getState().reset();
});

it('organization: a slug with other characters', async () => {
  const user = userEvent.setup();
  renderWithProviders(<OrganizationStep onNext={vi.fn()} onPrevious={vi.fn()} />);
  await fillIn(user, screen.getByLabelText(/organization name/i), 'Branch');
  await fillIn(user, screen.getByLabelText(/url slug/i), 'Branch HQ');
  await user.click(screen.getByRole('button', { name: 'Continue' }));
  expect(screen.getByRole('alert')).toHaveTextContent(/lowercase/i);
});

it('modules: what cannot be switched off, and the needed module by its name', async () => {
  const user = userEvent.setup();
  useSetupStore.getState().setEnabledModules(['network', 'firewall']);
  vi.spyOn(setupApi, 'getModules').mockResolvedValue([option('network', 'Network management'), option('firewall', 'Firewall', ['network'])]);
  renderWithProviders(<ModulesStep onNext={vi.fn()} onPrevious={vi.fn()} />);
  expect(await screen.findByText('Requires: Network management')).toBeInTheDocument();
  await user.click(screen.getByText('Network management'));
  expect(screen.getByRole('alert')).toHaveTextContent('Firewall');
});

it('complete: a refused last step', async () => {
  vi.spyOn(setupApi, 'completeSetup').mockRejectedValue(new Error('down'));
  renderWithProviders(<CompleteStep />);
  await userEvent.setup().click(screen.getByRole('button', { name: 'Complete setup' }));
  expect(await screen.findByRole('alert')).toBeInTheDocument();
});

it('database: a schema version that was not found is not "Up to date", and the migrations can be run', async () => {
  // backend setup/service.py check_database(): no row in alembic_version leaves schema_current false and both counts 0.
  vi.spyOn(setupApi, 'checkDatabase').mockResolvedValue({
    connected: true, database_type: 'postgresql', database_version: 'PostgreSQL 18.1', timescale_enabled: true, timescale_version: '2.24.0',
    timescale_location: 'logdb', logdb_connected: true, schema_current: false, migrations_applied: 0, migrations_pending: 0, error: null,
  } as never);
  renderWithProviders(<DatabaseStep onNext={vi.fn()} onPrevious={vi.fn()} />);
  expect(await screen.findByRole('button', { name: 'Run migrations' })).toBeEnabled();
  expect(screen.queryByText('Up to date')).not.toBeInTheDocument();
  expect(screen.queryByText('0 applied, 0 pending')).not.toBeInTheDocument();
});
