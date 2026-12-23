// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** DatabaseStep: a failed migration or refresh is said, also when the status was already on the page. */
import { describe, it, expect, beforeEach, vi, type Mock } from 'vitest';
import { screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { DatabaseStep } from '@/pages/setup/steps/DatabaseStep';
import { setupApi } from '@/lib/setup-api';
import { renderWithProviders } from '@/test-utils';

vi.mock('@/lib/setup-api', () => ({ setupApi: { checkDatabase: vi.fn(), runMigrations: vi.fn() } }));
const check = setupApi.checkDatabase as unknown as Mock;
const migrate = setupApi.runMigrations as unknown as Mock;
const STATUS = {
  connected: true, database_type: 'postgresql', database_version: 'PostgreSQL 17.2', timescale_enabled: false,
  schema_current: false, migrations_applied: 210, migrations_pending: 3,
};

beforeEach(() => {
  check.mockReset().mockResolvedValue(STATUS);
  migrate.mockReset().mockResolvedValue({ success: true, message: '' });
});

describe('DatabaseStep', () => {
  it('says that the migrations failed', async () => {
    migrate.mockRejectedValue(new Error('boom'));
    renderWithProviders(<DatabaseStep onNext={vi.fn()} onPrevious={vi.fn()} />);
    await userEvent.click(await screen.findByRole('button', { name: /run migrations/i }));
    expect(await screen.findByRole('alert')).toHaveTextContent(/migration/i);
  });

  it('shows why the server refused a step, such as a wrong setup code', async () => {
    const refusal = 'This setup step needs the setup code. The installer printed it.';
    migrate.mockRejectedValue(Object.assign(new Error('403'), {
      isAxiosError: true, response: { status: 403, data: { error: { code: 403, message: refusal } } },
    }));
    renderWithProviders(<DatabaseStep onNext={vi.fn()} onPrevious={vi.fn()} />);
    await userEvent.click(await screen.findByRole('button', { name: /run migrations/i }));
    expect(await screen.findByRole('alert')).toHaveTextContent(refusal);
  });

  it('points to the logs when the migrations broke', async () => {
    migrate.mockRejectedValue(Object.assign(new Error('500'), {
      isAxiosError: true, response: { status: 500, data: { error: { code: 500, message: 'Migration failed' } } },
    }));
    renderWithProviders(<DatabaseStep onNext={vi.fn()} onPrevious={vi.fn()} />);
    await userEvent.click(await screen.findByRole('button', { name: /run migrations/i }));
    expect(await screen.findByRole('alert')).toHaveTextContent(/check backend logs/i);
  });

  it('says that a refresh failed, and clears it after a good one', async () => {
    renderWithProviders(<DatabaseStep onNext={vi.fn()} onPrevious={vi.fn()} />);
    const user = userEvent.setup();
    check.mockRejectedValueOnce(new Error('boom'));
    await user.click(await screen.findByRole('button', { name: /refresh/i }));
    expect(await screen.findByRole('alert')).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: /refresh/i }));
    expect(await screen.findByRole('button', { name: /run migrations/i })).toBeInTheDocument();
    expect(screen.queryByRole('alert')).not.toBeInTheDocument();
  });
});
