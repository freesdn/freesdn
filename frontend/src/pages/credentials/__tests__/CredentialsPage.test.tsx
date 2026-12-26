// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * CredentialsPage feedback, the failure an operator could not see.
 *
 * Every mutation on this page reported through `useNotificationsStore`,
 * a zustand store with an `addNotification` writer and no reader anywhere
 * in the tree (the bell in TopBar renders the server-side
 * `['in-app-notifications']` query instead). So a rejected save produced
 * no toast, no banner and no bell entry, and looked exactly like a
 * successful one.
 *
 * It was worse than "no toast": the MutationCache safety net in
 * `lib/queryClient.ts` skips any mutation that defines its own `onError`,
 * so defining one that wrote to the dead store is what suppressed the
 * generic error toast these pages would otherwise have inherited.
 *
 * These tests drive the real page and assert on rendered text, so they
 * fail if the reporting sink stops being visible again.
 */
import { describe, it, expect, beforeEach, vi, type Mock } from 'vitest';
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';

import CredentialsPage from '../CredentialsPage';
import { credentialsApi } from '@/lib/api';
import { useAuthStore } from '@/stores/authStore';
import { renderWithProviders } from '@/test-utils';

vi.mock('@/lib/api', async () => {
  const actual = await vi.importActual<typeof import('@/lib/api')>('@/lib/api');
  return {
    ...actual,
    credentialsApi: {
      list: vi.fn(),
      create: vi.fn(),
      update: vi.fn(),
      delete: vi.fn(),
      test: vi.fn(),
    },
  };
});

const mockList = credentialsApi.list as unknown as Mock;
const mockDelete = credentialsApi.delete as unknown as Mock;

const CRED = {
  id: 'cred-1',
  name: 'core-switch-admin',
  credential_type: 'username_password',
  description: 'lab',
  username: 'admin',
  created_at: '2026-08-01T00:00:00Z',
  updated_at: '2026-08-01T00:00:00Z',
};

const signIn = (...permissions: string[]) =>
  useAuthStore.setState({
    user: { id: 'u1', role: 'org_admin', is_superuser: false, is_org_admin: true, permissions } as never,
  });

beforeEach(() => {
  signIn('settings:read', 'settings:write');
  mockList.mockReset();
  mockDelete.mockReset();
  mockList.mockResolvedValue({ data: [CRED] });
});

async function openDeleteConfirm(user: ReturnType<typeof userEvent.setup>) {
  expect(await screen.findByText('core-switch-admin')).toBeInTheDocument();
  await user.click(
    screen.getByRole('button', { name: /actions for core-switch-admin/i }),
  );
  await user.click(await screen.findByRole('menuitem', { name: /^delete$/i }));
  const dialog = await screen.findByRole('alertdialog');
  await user.click(within(dialog).getByRole('button', { name: /^delete$/i }));
}

describe('CredentialsPage surfaces mutation outcomes to the operator', () => {
  // MUTATION GUARD: swap this toast back to addNotification (or to any
  // other write-only sink) and nothing renders, so the assertion fails
  // for the original reason: the operator sees no error.
  it('renders an error toast when a delete is rejected', async () => {
    const user = userEvent.setup();
    // An answer without a reason: the page's own text shows.
    mockDelete.mockRejectedValue({ response: { data: {}, status: 500 } });

    renderWithProviders(<CredentialsPage />);
    await openDeleteConfirm(user);

    await waitFor(() => expect(mockDelete).toHaveBeenCalledWith('cred-1'));
    expect(
      await screen.findByText(/Failed to delete credential/i),
    ).toBeInTheDocument();
  });

  // The success half matters too: without it a passing error test could be
  // satisfied by a page that toasts on absolutely everything.
  it('renders a success toast when a delete succeeds', async () => {
    const user = userEvent.setup();
    mockDelete.mockResolvedValue({ data: {} });

    renderWithProviders(<CredentialsPage />);
    await openDeleteConfirm(user);

    await waitFor(() => expect(mockDelete).toHaveBeenCalledWith('cred-1'));
    expect(
      await screen.findByText(/The credential has been deleted/i),
    ).toBeInTheDocument();
    expect(
      screen.queryByText(/Failed to delete credential/i),
    ).not.toBeInTheDocument();
  });
});


const mockTest = credentialsApi.test as unknown as Mock;

async function openHttpCheck(user: ReturnType<typeof userEvent.setup>) {
  expect(await screen.findByText('core-switch-admin')).toBeInTheDocument();
  await user.click(screen.getByRole('button', { name: /actions for core-switch-admin/i }));
  await user.click(await screen.findByRole('menuitem', { name: /^test$/i }));
  return screen.findByRole('dialog');
}

async function submitHttpCheck(user: ReturnType<typeof userEvent.setup>) {
  const dialog = await openHttpCheck(user);
  await user.type(within(dialog).getByRole('textbox', { name: /target host/i }), '10.251.9.1');
  await user.click(within(dialog).getByRole('button', { name: /test connection/i }));
  await waitFor(() => expect(mockTest).toHaveBeenCalledWith('cred-1', { target_ip: '10.251.9.1', verify_ssl: true }));
}

describe('CredentialsPage distinguishes HTTP connectivity from authentication', () => {
  beforeEach(() => { mockTest.mockReset(); });

  it('explains before submission that the HTTP check does not verify authentication', async () => {
    renderWithProviders(<CredentialsPage />);
    const dialog = await openHttpCheck(userEvent.setup());
    expect(within(dialog).getByText(/does not verify authentication/i)).toBeInTheDocument();
    expect(within(dialog).getByText(/does not prove that the credential is valid/i)).toBeInTheDocument();
    expect(mockTest).not.toHaveBeenCalled();
  });

  it('reads the list again after a test, which counts as a use', async () => {
    mockTest.mockResolvedValue({ data: { success: true, message: 'ok' } });
    renderWithProviders(<CredentialsPage />);
    const dialog = await openHttpCheck(userEvent.setup());
    const before = mockList.mock.calls.length;
    await userEvent.type(within(dialog).getByRole('textbox', { name: /target host/i }), '10.251.9.1');
    await userEvent.click(within(dialog).getByRole('button', { name: /test connection/i }));
    await waitFor(() => expect(mockList.mock.calls.length).toBeGreaterThan(before));
  });

  it('shows the successful backend diagnostic without claiming credential validation', async () => {
    const message = 'HTTP connectivity check returned HTTP 204 via HTTPS; authentication was not verified.';
    mockTest.mockResolvedValue({ data: { success: true, message } });
    renderWithProviders(<CredentialsPage />);
    await submitHttpCheck(userEvent.setup());
    expect(await screen.findByText(message)).toBeInTheDocument();
    expect(screen.getByText('HTTP target reachable')).toBeInTheDocument();
    expect(screen.queryByText(/credential was validated/i)).not.toBeInTheDocument();
  });

  it('uses an honest fallback when a successful response has no diagnostic', async () => {
    mockTest.mockResolvedValue({ data: { success: true, message: '' } });
    renderWithProviders(<CredentialsPage />);
    await submitHttpCheck(userEvent.setup());
    expect(await screen.findByText('The HTTP target responded; authentication was not verified.')).toBeInTheDocument();
    expect(screen.queryByText(/credential was validated/i)).not.toBeInTheDocument();
  });

  it.each([401, 403, 500])('shows HTTP %i as a failed connectivity check', async (status) => {
    const message = `HTTP connectivity check returned HTTP ${status} via HTTPS; authentication was not verified.`;
    mockTest.mockResolvedValue({ data: { success: false, message } });
    renderWithProviders(<CredentialsPage />);
    await submitHttpCheck(userEvent.setup());
    expect(await screen.findByText(message)).toBeInTheDocument();
    expect(screen.getByText('HTTP check failed')).toBeInTheDocument();
    expect(screen.queryByText('HTTP target reachable')).not.toBeInTheDocument();
  });

  it('does not claim authentication failed when an unsuccessful response has no diagnostic', async () => {
    mockTest.mockResolvedValue({ data: { success: false, message: '' } });
    renderWithProviders(<CredentialsPage />);
    await submitHttpCheck(userEvent.setup());
    expect(await screen.findByText('The HTTP connectivity check did not succeed; authentication was not verified.')).toBeInTheDocument();
  });

  it('shows a permission rejection without turning it into an authentication result', async () => {
    mockTest.mockRejectedValue({ response: { data: { detail: 'Write permission required for this site' }, status: 403 } });
    renderWithProviders(<CredentialsPage />);
    await submitHttpCheck(userEvent.setup());
    expect((await screen.findAllByText('Write permission required for this site')).length).toBeGreaterThan(0);
    expect(screen.queryByText('HTTP target reachable')).not.toBeInTheDocument();
  });

  // The dialog closed on every answer, so a wrong port meant typing the address again.
  it.each([
    ['refuses', () => mockTest.mockRejectedValue({ response: { data: { detail: 'Invalid target' }, status: 400 } })],
    ['fails', () => mockTest.mockResolvedValue({ data: { success: false, message: 'Invalid target' } })],
  ])('keeps the typed address when the check %s', async (_how, answer) => {
    answer();
    renderWithProviders(<CredentialsPage />);
    await submitHttpCheck(userEvent.setup());
    expect((await screen.findAllByText('Invalid target')).length).toBeGreaterThan(0);
    expect(within(screen.getByRole('dialog')).getByRole('textbox', { name: /target host/i })).toHaveValue('10.251.9.1');
  });
});

// The check always verified the certificate and used port 443, so a device with its own certificate always failed.
describe('CredentialsPage check options', () => {
  beforeEach(() => { mockTest.mockReset(); mockTest.mockResolvedValue({ data: { success: true, message: 'ok' } }); });

  it('verifies the certificate unless told not to, and says what turning it off means', async () => {
    const user = userEvent.setup();
    renderWithProviders(<CredentialsPage />);
    const dialog = await openHttpCheck(user);
    const verify = within(dialog).getByRole('checkbox', { name: 'Verify certificate' });
    expect(verify).toBeChecked();
    await user.click(verify);
    expect(within(dialog).getByText(/stored login is sent to a host whose identity is not checked/)).toBeInTheDocument();
    await user.type(within(dialog).getByRole('textbox', { name: /target host/i }), '10.251.9.1');
    await user.type(within(dialog).getByRole('textbox', { name: 'Port' }), '8443');
    await user.click(within(dialog).getByRole('button', { name: /test connection/i }));
    await waitFor(() =>
      expect(mockTest).toHaveBeenCalledWith('cred-1', { target_ip: '10.251.9.1', port: 8443, verify_ssl: false }));
  });

  it('refuses a port that does not exist', async () => {
    const user = userEvent.setup();
    renderWithProviders(<CredentialsPage />);
    const dialog = await openHttpCheck(user);
    await user.type(within(dialog).getByRole('textbox', { name: /target host/i }), '10.251.9.1');
    await user.type(within(dialog).getByRole('textbox', { name: 'Port' }), '70000');
    await user.click(within(dialog).getByRole('button', { name: /test connection/i }));
    expect(await within(dialog).findByText('Port must be between 1 and 65535')).toBeInTheDocument();
    expect(mockTest).not.toHaveBeenCalled();
  });

  it('calls the stored result what was checked, not a failed login', async () => {
    mockList.mockResolvedValue({ data: [{ ...CRED, last_test_result: 'failed' }] });
    renderWithProviders(<CredentialsPage />);
    expect(await screen.findByText('HTTP check failed')).toBeInTheDocument();
  });
});

// Every write needs `settings:write`, which an organization admin does not hold; the page offered all of them.
describe('CredentialsPage without the right to change credentials', () => {
  it('shows the credentials, disables the actions and says who can', async () => {
    signIn('settings:read');
    const user = userEvent.setup();
    renderWithProviders(<CredentialsPage />);
    expect(await screen.findByText('core-switch-admin')).toBeInTheDocument();
    expect(screen.getByText(/Only a super admin can add, change, test or delete credentials/)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Add credential' })).toBeDisabled();
    expect(screen.queryByRole('checkbox')).toBeNull();
    await user.click(screen.getByRole('button', { name: /actions for core-switch-admin/i }));
    for (const name of [/^edit$/i, /^test$/i, /^delete$/i]) {
      expect(await screen.findByRole('menuitem', { name })).toHaveAttribute('aria-disabled', 'true');
    }
  });

  it("shows the server's reason for a refused delete", async () => {
    const user = userEvent.setup();
    mockDelete.mockRejectedValue({ response: { data: { detail: 'Write permission required for this site' }, status: 403 } });
    renderWithProviders(<CredentialsPage />);
    await openDeleteConfirm(user);
    expect(await screen.findByText('Write permission required for this site')).toBeInTheDocument();
  });
});
