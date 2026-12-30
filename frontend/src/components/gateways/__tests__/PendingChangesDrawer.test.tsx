// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * PendingChangesDrawer · interaction & behaviour tests.
 *
 * Mocks ``@/lib/api`` (the consumer-facing barrel) so the drawer's
 * internal calls to ``listChangesForGateway`` / ``applyPendingChange``
 * / ``discardPendingChange`` are observable. We deliberately don't
 * mock at the axios layer, going through the typed API barrel is
 * closer to production behaviour and shields tests from internal
 * client refactors.
 */
import { describe, it, expect, beforeEach, vi, type Mock } from 'vitest';
import { fireEvent, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { AxiosError, AxiosHeaders, type AxiosResponse } from 'axios';

import { PendingChangesDrawer } from '../PendingChangesDrawer';
import {
  listChangesForGateway,
  applyPendingChange,
  discardPendingChange,
  describeApplyError,
  type PendingChangeResponse,
} from '@/lib/api';
import { useAuthStore } from '@/stores/authStore';
import { makeUser, renderWithProviders } from '@/test-utils';
import { applyPermission } from '@/lib/applyPermission';

vi.mock('@/lib/api', async () => {
  const actual = await vi.importActual<typeof import('@/lib/api')>('@/lib/api');
  return {
    ...actual,
    listChangesForGateway: vi.fn(),
    applyPendingChange: vi.fn(),
    discardPendingChange: vi.fn(),
    // Keep the real describeApplyError so the read-only banner logic
    // is exercised end-to-end.
    describeApplyError: actual.describeApplyError,
  };
});

const mockList = listChangesForGateway as unknown as Mock;
const mockApply = applyPendingChange as unknown as Mock;
const mockDiscard = discardPendingChange as unknown as Mock;

// Sanity-check the real helper is still wired through.
void describeApplyError;

beforeEach(() => {
  mockList.mockReset();
  mockApply.mockReset();
  mockDiscard.mockReset();
});

// ── Fixture helpers ────────────────────────────────────────────────────

function makeChange(
  overrides: Partial<PendingChangeResponse> = {},
): PendingChangeResponse {
  return {
    id: overrides.id ?? '11111111-1111-1111-1111-111111111111',
    organization_id: '00000000-0000-0000-0000-000000000001',
    controller_id: 'c1-controller',
    site_id: null,
    omada_site_id: null,
    feature: 'mikrotik.firewall.filter_rule',
    operation: 'create',
    status: 'pending',
    target_id: '*A1',
    payload: { chain: 'forward', action: 'accept' },
    notes: null,
    created_at: new Date().toISOString(),
    created_by: 'test@example.com',
    applied_at: null,
    applied_response: null,
    failure_reason: null,
    ...overrides,
    // Without requires_confirmation unless a test sets it: the drawer then judges by the feature itself.
  } as PendingChangeResponse;
}

function ok<T>(data: T): AxiosResponse<T> {
  return {
    data,
    status: 200,
    statusText: 'OK',
    headers: {},
    config: { headers: new AxiosHeaders() },
  };
}

const baseProps = {
  open: true,
  onOpenChange: () => {},
  vendor: 'mikrotik' as const,
  gatewayId: 'c1-controller',
  gatewayName: 'edge-rtr-1',
};

// ── Tests ──────────────────────────────────────────────────────────────

describe('PendingChangesDrawer', () => {
  it('renders empty state when there are no changes', async () => {
    mockList.mockResolvedValue([]);

    renderWithProviders(<PendingChangesDrawer {...baseProps} />);

    expect(
      await screen.findByText(/no pending changes/i),
    ).toBeInTheDocument();
    expect(mockList).toHaveBeenCalledWith(
      'mikrotik',
      'c1-controller',
      { status: 'all' },
    );
  });

  it('renders pending changes with feature, operation badge, and target id', async () => {
    mockList.mockResolvedValue([
      makeChange({
        id: 'change-1',
        feature: 'mikrotik.firewall.filter_rule',
        operation: 'create',
        target_id: '*F5',
      }),
    ]);

    renderWithProviders(<PendingChangesDrawer {...baseProps} />);

    expect(
      await screen.findByText('mikrotik.firewall.filter_rule'),
    ).toBeInTheDocument();
    // operation badge, case-insensitive because Badge prints lowercase.
    expect(screen.getByText('create')).toBeInTheDocument();
    expect(screen.getByText('*F5')).toBeInTheDocument();
    expect(
      screen.getByRole('button', {
        name: /apply mikrotik\.firewall\.filter_rule/i,
      }),
    ).toBeInTheDocument();
  });

  it('apply button opens confirmation dialog', async () => {
    const user = userEvent.setup();
    mockList.mockResolvedValue([
      makeChange({
        id: 'change-1',
        feature: 'mikrotik.ip.address',
        operation: 'update',
      }),
    ]);

    renderWithProviders(<PendingChangesDrawer {...baseProps} />);

    const applyBtn = await screen.findByRole('button', {
      name: /apply mikrotik\.ip\.address/i,
    });
    await user.click(applyBtn);

    const dialog = await screen.findByRole('alertdialog', { name: /apply change/i });
    expect(dialog).toBeInTheDocument();
    // Gateway name appears in both the drawer subtitle and the dialog body;
    // narrowing to the dialog makes the assertion unambiguous.
    expect(within(dialog).getByText(/edge-rtr-1/i)).toBeInTheDocument();
  });

  it('apply confirmation calls applyPendingChange with the right id', async () => {
    const user = userEvent.setup();
    mockList.mockResolvedValue([
      makeChange({
        id: 'change-7',
        feature: 'mikrotik.ip.address',
        operation: 'update',
      }),
    ]);
    mockApply.mockResolvedValue(
      ok(makeChange({ id: 'change-7', status: 'applied' })),
    );

    renderWithProviders(<PendingChangesDrawer {...baseProps} />);

    await user.click(
      await screen.findByRole('button', {
        name: /apply mikrotik\.ip\.address/i,
      }),
    );

    const dialog = await screen.findByRole('alertdialog', {
      name: /apply change/i,
    });
    // The dialog's primary "Apply" button is the one we want.
    const confirmBtn = within(dialog).getByRole('button', { name: /^apply$/i });
    await user.click(confirmBtn);

    await waitFor(() => {
      expect(mockApply).toHaveBeenCalledTimes(1);
      // Apply carries the apply-time confirmation flag (false for a
      // non-catastrophic change; the catastrophic path asserts true separately).
      expect(mockApply).toHaveBeenCalledWith('change-7', { confirmed: false });
    });
  });

  it('applied row moves out of the pending section after success', async () => {
    const user = userEvent.setup();
    const change = makeChange({
      id: 'change-9',
      feature: 'mikrotik.dns.static_entry',
      operation: 'create',
    });

    mockList.mockResolvedValueOnce([change]);
    mockApply.mockResolvedValue(
      ok({ ...change, status: 'applied' as const, applied_at: new Date().toISOString() }),
    );
    // Refetch after success returns the change in the applied section.
    mockList.mockResolvedValue([{ ...change, status: 'applied' as const }]);

    renderWithProviders(<PendingChangesDrawer {...baseProps} />);

    await user.click(
      await screen.findByRole('button', {
        name: /apply mikrotik\.dns\.static_entry/i,
      }),
    );

    const dialog = await screen.findByRole('alertdialog', {
      name: /apply change/i,
    });
    await user.click(
      within(dialog).getByRole('button', { name: /^apply$/i }),
    );

    await waitFor(() => {
      // Apply was invoked (non-catastrophic → confirmed:false).
      expect(mockApply).toHaveBeenCalledWith('change-9', { confirmed: false });
    });

    // After invalidation, the pending Apply button should be gone
    // (the row is now in Recently applied which is collapsed).
    await waitFor(() => {
      expect(
        screen.queryByRole('button', {
          name: /apply mikrotik\.dns\.static_entry/i,
        }),
      ).not.toBeInTheDocument();
    });
    // And the Recently applied summary header should appear.
    expect(screen.getByText(/recently applied/i)).toBeInTheDocument();
  });

  // Settings opens for who may read them: an operator with the right to apply got a link to a page that refuses them.
  it.each([[['*'], 1], [[applyPermission('mikrotik.firewall.filter_rule')], 0]])('shows the read-only banner on a refused apply, and to %j %s link to the switch', async (permissions, links) => {
    const before = useAuthStore.getState();
    useAuthStore.setState({ user: makeUser({ role: 'operator', is_superuser: false, is_org_admin: false, permissions }) });
    const user = userEvent.setup();
    mockList.mockResolvedValue([
      makeChange({
        id: 'change-ro',
        feature: 'mikrotik.firewall.filter_rule',
        operation: 'create',
      }),
    ]);
    const headers = new AxiosHeaders();
    const err = new AxiosError(
      'Request failed',
      'ERR_BAD_REQUEST',
      { headers },
      undefined,
      {
        status: 403,
        statusText: 'Forbidden',
        headers: {},
        config: { headers },
        data: {
          detail:
            'Read-only mode is on: device writes are refused.',
        },
      },
    );
    mockApply.mockRejectedValue(err);

    renderWithProviders(<PendingChangesDrawer {...baseProps} />);

    await user.click(
      await screen.findByRole('button', {
        name: /apply mikrotik\.firewall\.filter_rule/i,
      }),
    );
    const dialog = await screen.findByRole('alertdialog', {
      name: /apply change/i,
    });
    await user.click(
      within(dialog).getByRole('button', { name: /^apply$/i }),
    );

    // The drawer may render more than one role="alert" (e.g. a transient
    // list-load error in the test env alongside the read-only banner), so
    // select the read-only banner specifically rather than assuming a
    // single alert.
    const banners = await screen.findAllByRole('alert');
    const banner = banners.find((b) => /apply refused/i.test(b.textContent ?? ''));
    expect(banner).toBeTruthy();
    expect(within(banner!).getByText('Read-only mode is on: device writes are refused.')).toBeInTheDocument();
    // The mode is a switch in Settings, and the environment overrides it. The banner told the operator to set
    // variables on the API server, one of which no longer does anything.
    expect(within(banner!).queryAllByRole('link').map((l) => l.getAttribute('href'))).toEqual(Array(links).fill('/settings/access'));
    expect(banner).toHaveTextContent(/ADAPTER_READ_ONLY=true in the server environment always wins/);
    expect(banner).not.toHaveTextContent(/OMADA_READ_ONLY/);
    useAuthStore.setState(before);
  });

  it('bulk apply confirmation requires typed APPLY ALL', async () => {
    const user = userEvent.setup();
    mockList.mockResolvedValue([
      makeChange({
        id: 'a',
        feature: 'mikrotik.firewall.filter_rule',
        operation: 'create',
      }),
      makeChange({
        id: 'b',
        feature: 'mikrotik.firewall.nat_rule',
        operation: 'create',
      }),
    ]);

    renderWithProviders(<PendingChangesDrawer {...baseProps} />);

    const applyAllBtn = await screen.findByRole('button', {
      name: /apply all/i,
    });
    await user.click(applyAllBtn);

    const dialog = await screen.findByRole('alertdialog', {
      name: /apply all pending changes/i,
    });
    // The primary apply button is initially disabled.
    const submit = within(dialog).getByRole('button', { name: /^apply 2$/i });
    expect(submit).toBeDisabled();

    // Typing the wrong text keeps it disabled.
    const input = within(dialog).getByLabelText(/type apply all/i);
    await user.type(input, 'APPLY');
    expect(submit).toBeDisabled();

    // Typing the right text enables it.
    await user.clear(input);
    await user.type(input, 'APPLY ALL');
    expect(submit).not.toBeDisabled();
  });

  it('renders recently applied section with the most recent applied rows', async () => {
    mockList.mockResolvedValue([
      makeChange({
        id: 'applied-1',
        feature: 'mikrotik.firewall.filter_rule',
        operation: 'create',
        status: 'applied',
        applied_at: new Date().toISOString(),
        applied_response: { ret: 'ok' },
      }),
      makeChange({
        id: 'applied-2',
        feature: 'mikrotik.ip.address',
        operation: 'update',
        status: 'applied',
        applied_at: new Date().toISOString(),
        applied_response: { ret: 'ok' },
      }),
    ]);

    const user = userEvent.setup();
    renderWithProviders(<PendingChangesDrawer {...baseProps} />);

    const header = await screen.findByText(/recently applied/i);
    expect(header).toBeInTheDocument();
    // Click to expand
    await user.click(header);
    // Both applied features should be visible in the expanded list.
    expect(
      await screen.findByText('mikrotik.firewall.filter_rule'),
    ).toBeInTheDocument();
    expect(screen.getByText('mikrotik.ip.address')).toBeInTheDocument();
  });

  // `true` as the server says it since 27.01; undefined as an older one, where the page knows it by itself.
  it.each([true, undefined])('names the disks a new pool erases, and asks for the typed word (server says %s)', async (requires_confirmation) => {
    mockList.mockResolvedValue([makeChange({
      feature: 'storage.pool', target_id: null, payload: { name: 'backup', layout: 'MIRROR', disks: ['sdb', 'sdc'] }, requires_confirmation,
    })]);
    mockApply.mockResolvedValue(ok({}));
    const user = userEvent.setup();
    renderWithProviders(<PendingChangesDrawer {...baseProps} vendor="storage" />);
    await user.click(await screen.findByRole('button', { name: /apply storage\.pool/i }));
    const dialog = await screen.findByRole('alertdialog');
    expect(within(dialog).getByText(/all data on these disks is erased:/)).toHaveTextContent('erased: sdb, sdc');
    const apply = within(dialog).getByRole('button', { name: 'Apply' });
    expect(apply).toBeDisabled();
    await user.type(within(dialog).getByRole('textbox', { name: /destructive change.*APPLY/ }), 'APPLY');
    await user.click(apply);
    await waitFor(() => expect(mockApply).toHaveBeenCalledTimes(1));
    expect(JSON.stringify(mockApply.mock.calls[0])).toContain('"confirmed":true');
  });

  it('catastrophic features require typed APPLY confirmation', async () => {
    const user = userEvent.setup();
    mockList.mockResolvedValue([
      makeChange({
        id: 'cat-1',
        feature: 'mikrotik.system.reboot',
        operation: 'create',
      }),
    ]);

    renderWithProviders(<PendingChangesDrawer {...baseProps} />);

    await user.click(
      await screen.findByRole('button', {
        name: /apply mikrotik\.system\.reboot/i,
      }),
    );
    const dialog = await screen.findByRole('alertdialog', {
      name: /apply change/i,
    });
    const submit = within(dialog).getByRole('button', { name: /^apply$/i });
    // Disabled until APPLY is typed.
    expect(submit).toBeDisabled();
    const input = within(dialog).getByLabelText(/destructive change/i);
    await user.type(input, 'APPLY');
    expect(submit).not.toBeDisabled();
  });

  it('resolving a reconciliation_required row force-discards it', async () => {
    // Without this the feature is inert in the UI: the drawer showed those rows
    // permanently with no action, while the backend's apply and unforced-discard
    // guards both refuse any non-'pending' status -- by design, because the
    // change may ALREADY be live on the device. force=true is the operator's
    // acknowledgement that they have checked it.
    const user = userEvent.setup();
    mockList.mockResolvedValue([
      makeChange({
        id: 'change-r',
        feature: 'unifi.devices.restart',
        operation: 'update',
        status: 'reconciliation_required',
        failure_reason: 'apply timed out; outcome on the controller is UNKNOWN',
      }),
    ]);
    mockDiscard.mockResolvedValue(
      ok(makeChange({ id: 'change-r', status: 'discarded' })),
    );

    renderWithProviders(<PendingChangesDrawer {...baseProps} />);

    await user.click(await screen.findByRole('button', { name: /mark as resolved/i }));

    const dialog = await screen.findByRole('alertdialog', {
      name: /mark this change as resolved/i,
    });
    await user.click(
      within(dialog).getByRole('button', { name: /^mark as resolved$/i }),
    );

    await waitFor(() => {
      expect(mockDiscard).toHaveBeenCalledWith('change-r', { force: true });
    });
  });

  it('discard button calls discardPendingChange after confirmation', async () => {
    const user = userEvent.setup();
    mockList.mockResolvedValue([
      makeChange({
        id: 'change-d',
        feature: 'mikrotik.dhcp.static_lease',
        operation: 'create',
      }),
    ]);
    mockDiscard.mockResolvedValue(
      ok(makeChange({ id: 'change-d', status: 'discarded' })),
    );

    renderWithProviders(<PendingChangesDrawer {...baseProps} />);

    await user.click(
      await screen.findByRole('button', {
        name: /discard mikrotik\.dhcp\.static_lease/i,
      }),
    );

    const dialog = await screen.findByRole('alertdialog', {
      name: /discard change/i,
    });
    await user.click(
      within(dialog).getByRole('button', { name: /^discard$/i }),
    );

    await waitFor(() => {
      // An ordinary discard carries NO force: the backend guard admits a
      // 'pending' row without it, and passing force here would let the UI
      // clear rows the guard is meant to refuse.
      expect(mockDiscard).toHaveBeenCalledWith('change-d', undefined);
    });
  });

  it('surfaces reconciliation_required rows with their failure_reason', async () => {
    // Regression guard: this status matched no section filter, so the row
    // rendered nowhere at all. Invisible is worse than mislabelled here,
    // the operator has to know the device outcome is unknown before they
    // re-stage a non-idempotent write.
    mockList.mockResolvedValue([
      makeChange({
        id: 'change-r',
        feature: 'mikrotik.system.reboot',
        operation: 'create',
        status: 'reconciliation_required',
        failure_reason:
          'Stranded in applying past the 300s TTL; device outcome unknown.',
      }),
    ]);

    renderWithProviders(<PendingChangesDrawer {...baseProps} />);

    const section = await screen.findByRole('region', {
      name: /changes needing verification/i,
    });
    expect(
      within(section).getByText('mikrotik.system.reboot'),
    ).toBeInTheDocument();
    expect(
      within(section).getByText(/device outcome unknown/i),
    ).toBeInTheDocument();
    // Warning treatment, not the destructive "Failed" bucket.
    expect(screen.queryByText(/^failed$/i)).not.toBeInTheDocument();
    // And it must not fall through to the empty state.
    expect(screen.queryByText(/no pending changes/i)).not.toBeInTheDocument();
  });
});


describe('Proxmox provider observations', () => {
  it.each([
    ['pending', 'Accepted, waiting for the result'],
    ['running', 'Running on Proxmox'],
    ['failed', 'Failed on Proxmox. Check what it changed.'],
    ['unknown', 'Result not known'],
    ['warnings', 'Completed with warnings'],
  ] as const)('keeps %s tasks visible without calling them completed', async (status, label) => {
    mockList.mockResolvedValue([makeChange({ status: 'applied', feature: 'proxmox.vm.start',
      provider_task: { status, id: 'UPID:pve1:fixture', node: 'pve1' } })]);
    renderWithProviders(<PendingChangesDrawer {...baseProps} vendor="proxmox" />);
    expect(await screen.findByText(label)).toBeInTheDocument();
    expect(screen.getByRole('region', { name: 'Proxmox tasks' })).toBeInTheDocument();
    expect(screen.queryByText(/recently applied/i)).not.toBeInTheDocument();
    expect(mockApply).not.toHaveBeenCalled();
  });

  it('stops bulk writes after a provider accepts an asynchronous task', async () => {
    const user = userEvent.setup();
    const first = makeChange({
      id: 'first',
      feature: 'proxmox.vm.config',
      created_at: '2026-12-01T10:00:00Z',
    });
    const second = makeChange({
      id: 'second',
      feature: 'proxmox.vm.config',
      created_at: '2026-12-01T11:00:00Z',
    });
    mockList.mockResolvedValue([first, second]);
    mockApply.mockResolvedValue(ok({ ...first, status: 'applied', provider_task: { status: 'pending' } }));
    renderWithProviders(<PendingChangesDrawer {...baseProps} vendor="proxmox" />);
    await user.click(await screen.findByRole('button', { name: /^apply all$/i }));
    const dialog = await screen.findByRole('alertdialog', { name: /apply all pending changes/i });
    await user.type(within(dialog).getByPlaceholderText('APPLY ALL'), 'APPLY ALL');
    await user.click(within(dialog).getByRole('button', { name: 'Apply 2' }));
    expect(await within(dialog).findByText(/applying is paused/i)).toBeInTheDocument();
    expect(mockApply).toHaveBeenCalledTimes(1);
    expect(mockApply.mock.calls[0][0]).toBe('first');
  });

  it('applies all in the order the changes were staged, oldest first', async () => {
    // Newest first, an older edit of the same rule overwrote the newer one.
    const user = userEvent.setup();
    mockList.mockResolvedValue([
      makeChange({ id: 'newer', created_at: '2026-12-01T11:00:00Z' }),
      makeChange({ id: 'older', created_at: '2026-12-01T10:00:00Z' }),
    ]);
    mockApply.mockResolvedValue(ok(makeChange({ status: 'applied' })));
    renderWithProviders(<PendingChangesDrawer {...baseProps} />);
    await user.click(await screen.findByRole('button', { name: /^apply all$/i }));
    const dialog = await screen.findByRole('alertdialog', { name: /apply all pending changes/i });
    await user.type(within(dialog).getByPlaceholderText('APPLY ALL'), 'APPLY ALL');
    await user.click(within(dialog).getByRole('button', { name: 'Apply 2' }));
    await waitFor(() => expect(mockApply).toHaveBeenCalledTimes(2));
    expect(mockApply.mock.calls.map((call) => call[0])).toEqual(['older', 'newer']);
  });

  it('blocks another bulk batch while a provider task remains unverified', async () => {
    mockList.mockResolvedValue([
      makeChange({ id: 'one' }), makeChange({ id: 'two' }),
      makeChange({ id: 'accepted', status: 'applied', provider_task: { status: 'unknown' } }),
    ]);
    renderWithProviders(<PendingChangesDrawer {...baseProps} vendor="proxmox" />);
    expect(await screen.findByRole('button', { name: /^apply all$/i })).toBeDisabled();
    expect(mockApply).not.toHaveBeenCalled();
  });
});

it('explains pending restart without offering to repeat the write', async () => {
  mockList.mockResolvedValue([makeChange({ status: 'applied', feature: 'proxmox.vm.config',
    payload: { guest_change_version: 1 }, provider_task: { status: 'pending', detail: 'configuration_pending_restart' } })]);
  renderWithProviders(<PendingChangesDrawer {...baseProps} vendor="proxmox" />);
  expect(await screen.findByText(/Arrange a restart/)).toBeInTheDocument();
  expect(screen.queryByRole('button', { name: /^apply /i })).not.toBeInTheDocument();
  expect(screen.queryByRole('button', { name: /mark as resolved/i })).not.toBeInTheDocument();
});

it('requires explicit operator acknowledgement to clear an unknown guest observation', async () => {
  const user = userEvent.setup();
  mockList.mockResolvedValue([makeChange({ id: 'unknown-guest', status: 'applied', feature: 'proxmox.vm.resize_disk',
    payload: { guest_change_version: 1 }, provider_task: { status: 'unknown', detail: 'observation_unavailable' } })]);
  mockDiscard.mockResolvedValue(ok(makeChange({ id: 'unknown-guest', status: 'discarded' })));
  renderWithProviders(<PendingChangesDrawer {...baseProps} vendor="proxmox" />);
  await user.click(await screen.findByRole('button', { name: /mark as resolved/i }));
  const dialog = await screen.findByRole('alertdialog', { name: /mark this change as resolved/i });
  expect(mockDiscard).not.toHaveBeenCalled();
  await user.click(within(dialog).getByRole('button', { name: /mark as resolved/i }));
  await waitFor(() => expect(mockDiscard).toHaveBeenCalledWith('unknown-guest', { force: true }));
  expect(mockApply).not.toHaveBeenCalled();
});

it.each([
  ['proxmox.node.shutdown', { cluster_operation_version: 1 }],
  ['proxmox.vm.create', { creation_version: 1 }],
])('allows explicit resolution without replay for unknown %s', async (feature, payload) => {
  const user = userEvent.setup();
  mockList.mockResolvedValue([makeChange({ id: 'manual-result', status: 'applied', feature, payload,
    provider_task: { status: 'unknown', detail: 'manual_verification_required' } })]);
  mockDiscard.mockResolvedValue(ok(makeChange({ id: 'manual-result', status: 'discarded' })));
  renderWithProviders(<PendingChangesDrawer {...baseProps} vendor="proxmox" />);
  await user.click(await screen.findByRole('button', { name: /mark as resolved/i }));
  const dialog = await screen.findByRole('alertdialog', { name: /mark this change as resolved/i });
  expect(mockDiscard).not.toHaveBeenCalled();
  await user.click(within(dialog).getByRole('button', { name: /mark as resolved/i }));
  await waitFor(() => expect(mockDiscard).toHaveBeenCalledWith('manual-result', { force: true }));
  expect(mockApply).not.toHaveBeenCalled();
});

// 7d2738acb: the backend refuses a newer change to an object while an older one waits; the drawer says so first.
it('holds a newer change to the same object behind the older one', async () => {
  mockList.mockResolvedValue([
    makeChange({ id: 'older', operation: 'update', target_id: '*B2', created_at: new Date(Date.now() - 600_000).toISOString() }),
    makeChange({ id: 'newer', operation: 'update', target_id: '*B2' }),
    makeChange({ id: 'other', operation: 'update', target_id: '*C3' }),
  ]);
  renderWithProviders(<PendingChangesDrawer {...baseProps} />);
  const applies = await screen.findAllByRole('button', { name: /apply mikrotik\.firewall\.filter_rule/i });
  expect(applies.map((b) => (b as HTMLButtonElement).disabled)).toEqual([false, true, false]);
  expect(screen.getAllByRole('note')).toHaveLength(1);
  expect(screen.getByRole('note')).toHaveTextContent(/older change to the same object/i);
});

// A migration whose guest location stayed unverified blocks reviewed changes to that guest; the backend lets a
// forced discard acknowledge it (discard_change, MIGRATION_FEATURES), but the drawer offered no Resolve for it.
describe('unverified Proxmox migration', () => {
  it.each(['proxmox.vm.migrate', 'proxmox.container.migrate'])('offers Resolve for %s and force-discards it', async (feature) => {
    const user = userEvent.setup();
    mockList.mockResolvedValue([makeChange({ id: 'change-m', status: 'applied', feature, operation: 'create',
      provider_task: { status: 'unknown', id: 'UPID:pve1:fixture', node: 'pve1' } })]);
    mockDiscard.mockResolvedValue(ok(makeChange({ id: 'change-m', status: 'discarded' })));
    renderWithProviders(<PendingChangesDrawer {...baseProps} vendor="proxmox" />);
    await user.click(await screen.findByRole('button', { name: /mark as resolved/i }));
    const dialog = await screen.findByRole('alertdialog', { name: /mark this change as resolved/i });
    await user.click(within(dialog).getByRole('button', { name: /^mark as resolved$/i }));
    await waitFor(() => expect(mockDiscard).toHaveBeenCalledWith('change-m', { force: true }));
  });

  it('offers no Resolve for a migration still running', async () => {
    mockList.mockResolvedValue([makeChange({ status: 'applied', feature: 'proxmox.vm.migrate', operation: 'create',
      provider_task: { status: 'running', id: 'UPID:pve1:fixture', node: 'pve1' } })]);
    renderWithProviders(<PendingChangesDrawer {...baseProps} vendor="proxmox" />);
    expect(await screen.findByText('Running on Proxmox')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /mark as resolved/i })).toBeNull();
  });
});

describe('a change the server asks about', () => {
  // adapter_mikrotik_reach.py: known only after the router was read, so nothing on the change says so beforehand.
  const question = 'mikrotik.ip.route (create) could cut FreeSDN off from this router: it takes the way back. Nothing was changed';
  const asks = () => new AxiosError('Request failed', 'ERR_BAD_REQUEST', { headers: new AxiosHeaders() }, undefined, {
    status: 409, statusText: 'Conflict', headers: {}, config: { headers: new AxiosHeaders() },
    data: { error: { code: 409, type: 'confirmation_required', message: `${question}; re-apply the change with confirmed=true to proceed` } },
  });

  it('keeps the dialog open with the question, and sends it confirmed after the typed word', async () => {
    const user = userEvent.setup();
    mockList.mockResolvedValue([makeChange({ id: 'route-1', feature: 'mikrotik.ip.route', target_id: null })]);
    mockApply.mockRejectedValueOnce(asks()).mockResolvedValueOnce(ok(makeChange({ id: 'route-1', status: 'applied' })));
    renderWithProviders(<PendingChangesDrawer {...baseProps} />);

    await user.click(await screen.findByRole('button', { name: /apply mikrotik\.ip\.route/i }));
    const dialog = await screen.findByRole('alertdialog', { name: /apply change/i });
    expect(within(dialog).queryByRole('textbox')).not.toBeInTheDocument();
    await user.click(within(dialog).getByRole('button', { name: /^apply$/i }));

    // Its own words, without the end that speaks to API callers.
    expect(await within(dialog).findByText(question)).toBeInTheDocument();
    expect(screen.queryByText(/confirmed=true/)).not.toBeInTheDocument();
    expect(screen.queryByText('Apply failed')).not.toBeInTheDocument();
    expect(mockApply).toHaveBeenLastCalledWith('route-1', { confirmed: false });

    const confirm = within(dialog).getByRole('button', { name: /^apply$/i });
    expect(confirm).toBeDisabled();
    await user.type(within(dialog).getByRole('textbox', { name: /apply it anyway.*APPLY/ }), 'APPLY');
    await user.click(confirm);
    await waitFor(() => expect(mockApply).toHaveBeenLastCalledWith('route-1', { confirmed: true }));
    await waitFor(() => expect(screen.queryByRole('alertdialog')).not.toBeInTheDocument());
  });

  it('keeps its dialog until the answer is there: the question could end up on the next change', async () => {
    const user = userEvent.setup();
    mockList.mockResolvedValue([makeChange({ id: 'route-1', feature: 'mikrotik.ip.route', target_id: null })]);
    let refuse: (reason: unknown) => void = () => {};
    mockApply.mockImplementationOnce(() => new Promise((_, reject) => { refuse = reject; }));
    renderWithProviders(<PendingChangesDrawer {...baseProps} />);
    await user.click(await screen.findByRole('button', { name: /apply mikrotik\.ip\.route/i }));
    const dialog = await screen.findByRole('alertdialog', { name: /apply change/i });
    await user.click(within(dialog).getByRole('button', { name: /^apply$/i }));

    await waitFor(() => expect(within(dialog).getByRole('button', { name: /cancel/i })).toBeDisabled());
    await user.keyboard('{Escape}');
    expect(dialog).toBeInTheDocument();
    refuse(asks());
    expect(await within(dialog).findByText(question)).toBeInTheDocument();
    expect(within(dialog).getByRole('button', { name: /cancel/i })).toBeEnabled();
  });

  it('asks for the typed word at once for a change the server flags', async () => {
    const user = userEvent.setup();
    mockList.mockResolvedValue([makeChange({ id: 'route-1', feature: 'mikrotik.ip.route', target_id: null, requires_confirmation: true })]);
    mockApply.mockResolvedValue(ok(makeChange({ id: 'route-1', status: 'applied' })));
    renderWithProviders(<PendingChangesDrawer {...baseProps} />);
    await user.click(await screen.findByRole('button', { name: /apply mikrotik\.ip\.route/i }));
    const dialog = await screen.findByRole('alertdialog', { name: /apply change/i });
    await user.type(within(dialog).getByRole('textbox'), 'APPLY');
    await user.click(within(dialog).getByRole('button', { name: /^apply$/i }));
    await waitFor(() => expect(mockApply).toHaveBeenCalledWith('route-1', { confirmed: true }));
    expect(mockApply).toHaveBeenCalledTimes(1);
  });

  it('leaves it waiting in the list when the operator cancels, with the question on the row', async () => {
    const user = userEvent.setup();
    mockList.mockResolvedValue([makeChange({ id: 'route-1', feature: 'mikrotik.ip.route', target_id: null })]);
    mockApply.mockRejectedValue(asks());
    renderWithProviders(<PendingChangesDrawer {...baseProps} />);
    await user.click(await screen.findByRole('button', { name: /apply mikrotik\.ip\.route/i }));
    const dialog = await screen.findByRole('alertdialog', { name: /apply change/i });
    await user.click(within(dialog).getByRole('button', { name: /^apply$/i }));
    await within(dialog).findByText(question);
    await user.click(within(dialog).getByRole('button', { name: /cancel/i }));

    expect(await screen.findByText(`Not applied yet, the server asks: ${question}`)).toBeInTheDocument();
    expect(mockApply).toHaveBeenCalledTimes(1);

    // Opened again, it asks the server again: the answer to the first question is not given in advance.
    await user.click(screen.getByRole('button', { name: /apply mikrotik\.ip\.route/i }));
    const again = await screen.findByRole('alertdialog', { name: /apply change/i });
    expect(within(again).queryByRole('textbox')).not.toBeInTheDocument();
    await user.click(within(again).getByRole('button', { name: /^apply$/i }));
    await within(again).findByText(question);
    expect(mockApply).toHaveBeenCalledTimes(2);
    expect(mockApply).toHaveBeenLastCalledWith('route-1', { confirmed: false });
  });

  it('is passed over by "Apply all" and named at the end, with what waits behind it', async () => {
    const user = userEvent.setup();
    const at = (minute: number) => `2026-12-01T10:0${minute}:00Z`;
    mockList.mockResolvedValue([
      makeChange({ id: 'last', feature: 'mikrotik.dns.static', target_id: '*3', created_at: at(3) }),
      makeChange({ id: 'behind', feature: 'mikrotik.ip.route', operation: 'update', target_id: '*2', created_at: at(2) }),
      makeChange({ id: 'asks', feature: 'mikrotik.ip.route', operation: 'update', target_id: '*2', created_at: at(1) }),
    ]);
    mockApply.mockImplementation((id: string) => (id === 'asks' ? Promise.reject(asks()) : Promise.resolve(ok(makeChange({ id, status: 'applied' })))));
    renderWithProviders(<PendingChangesDrawer {...baseProps} />);
    await user.click(await screen.findByRole('button', { name: /^apply all$/i }));
    const dialog = await screen.findByRole('alertdialog', { name: /apply all pending changes/i });
    await user.type(within(dialog).getByPlaceholderText('APPLY ALL'), 'APPLY ALL');
    await user.click(within(dialog).getByRole('button', { name: 'Apply 3' }));

    expect(await within(dialog).findByText(/^Applied: 1\. 2 changes were not/)).toBeInTheDocument();
    expect(within(dialog).getByText((_, node) => node?.tagName === 'LI' && node.textContent === `mikrotik.ip.route: ${question}`)).toBeInTheDocument();
    // The server refuses it while the older change to the same route waits: not tried, not called an error.
    expect(mockApply.mock.calls.map((call) => call[0])).toEqual(['asks', 'last']);
    expect(screen.queryByText('All changes applied')).not.toBeInTheDocument();
    await user.click(within(dialog).getByRole('button', { name: /close/i }));
    await waitFor(() => expect(screen.queryByRole('alertdialog')).not.toBeInTheDocument());
  });
});

// adapter_mikrotik_reach.py `_DELETES` (E1571): unconfirmed, the server reads the router and says what the delete cuts off.
describe('a delete the router is looked at for first', { timeout: 20_000 }, () => {
  const feature = 'mikrotik.routing.static_route';
  const question = `${feature} (delete) could cut FreeSDN off from this router: it answers FreeSDN by this route. Nothing was changed`;
  const refused = (status: number, message: string, type = 'conflict') => new AxiosError('Request failed', 'ERR', { headers: new AxiosHeaders() }, undefined, {
    status, statusText: '', headers: {}, config: { headers: new AxiosHeaders() }, data: { error: { code: status, type, message } },
  });
  const asks = () => refused(409, `${question}; re-apply the change with confirmed=true to proceed`, 'confirmation_required');
  const busy = 'The router is busy with another task. The change was not sent to it; try again in a few seconds.';
  const remove = (over: Partial<PendingChangeResponse> = {}) =>
    makeChange({ id: 'route-1', feature, operation: 'delete', requires_confirmation: true, ...over });
  const open = async (user: ReturnType<typeof userEvent.setup>, name = feature) => {
    await user.click(await screen.findByRole('button', { name: `Apply ${name}` }));
    return screen.findByRole('alertdialog');
  };

  it.each([
    'mikrotik.firewall.filter_rule', 'mikrotik.firewall.nat_rule', 'mikrotik.firewall.address_list',
    'mikrotik.routing.static_route', 'mikrotik.interfaces.bridge_vlan',
  ])('%s: asks the router with one click, then takes the typed word for its answer', async (name) => {
    const user = userEvent.setup();
    mockList.mockResolvedValue([remove({ feature: name })]);
    let answer: (reason: unknown) => void = () => {};
    mockApply.mockImplementationOnce(() => new Promise((_, reject) => { answer = reject; }))
      .mockResolvedValueOnce(ok(remove({ status: 'applied' })));
    renderWithProviders(<PendingChangesDrawer {...baseProps} />);
    const dialog = await open(user, name);
    expect(dialog).toHaveTextContent(/Nothing is changed by this.*up to 30 seconds/);
    expect(dialog).not.toHaveTextContent('This will push the staged change');
    expect(within(dialog).queryByRole('textbox')).not.toBeInTheDocument();

    // Twice before the page can disable it: one request.
    const check = within(dialog).getByRole('button', { name: 'Check on the router' });
    fireEvent.click(check);
    fireEvent.click(check);
    expect(await within(dialog).findByRole('button', { name: 'Checking on the router…' })).toBeDisabled();
    expect(within(dialog).getByRole('status')).toHaveTextContent('Checking on the router…');
    expect(mockApply.mock.calls).toEqual([['route-1', { confirmed: false }]]);

    answer(asks());
    const asked = await within(dialog).findByRole('alert');
    expect(asked).toHaveTextContent(question);
    await waitFor(() => expect(asked).toHaveFocus());
    const field = within(dialog).getByRole('textbox', { name: /apply it anyway.*APPLY/ });
    expect(field).toHaveAccessibleDescription(expect.stringContaining(question));
    const apply = within(dialog).getByRole('button', { name: 'Apply' });
    expect(apply).toBeDisabled();
    await user.type(field, 'APPLY');
    await user.click(apply);
    await waitFor(() => expect(mockApply).toHaveBeenLastCalledWith('route-1', { confirmed: true }));
    await waitFor(() => expect(screen.queryByRole('alertdialog')).not.toBeInTheDocument());
    expect(mockApply).toHaveBeenCalledTimes(2);
  });

  it('answers no question of an earlier opening', async () => {
    const user = userEvent.setup();
    mockList.mockResolvedValue([remove()]);
    mockApply.mockRejectedValue(asks());
    renderWithProviders(<PendingChangesDrawer {...baseProps} />);
    for (let time = 1; time <= 2; time += 1) {
      const dialog = await open(user);
      expect(within(dialog).queryByRole('textbox')).not.toBeInTheDocument();
      await user.click(within(dialog).getByRole('button', { name: 'Check on the router' }));
      await within(dialog).findByText(question);
      expect(mockApply).toHaveBeenCalledTimes(time);
      expect(mockApply).toHaveBeenLastCalledWith('route-1', { confirmed: false });
      await user.click(within(dialog).getByRole('button', { name: 'Cancel' }));
      await waitFor(() => expect(screen.queryByRole('alertdialog')).not.toBeInTheDocument());
    }
  });

  it('can be tried again when the router was busy, before the question and after it', async () => {
    const user = userEvent.setup();
    mockList.mockResolvedValue([remove()]);
    mockApply.mockRejectedValueOnce(refused(503, busy)).mockRejectedValueOnce(asks()).mockRejectedValueOnce(refused(503, busy))
      .mockResolvedValueOnce(ok(remove({ status: 'applied' })));
    renderWithProviders(<PendingChangesDrawer {...baseProps} />);
    const dialog = await open(user);
    await user.click(within(dialog).getByRole('button', { name: 'Check on the router' }));
    const said = await within(dialog).findByRole('alert');
    expect(said).toHaveTextContent('Nothing was changed');
    expect(said).toHaveTextContent(busy);
    await user.click(within(dialog).getByRole('button', { name: 'Check on the router' }));
    await within(dialog).findByText(question);
    expect(within(dialog).queryByText(busy)).not.toBeInTheDocument();
    await user.type(within(dialog).getByRole('textbox'), 'APPLY');
    await user.click(within(dialog).getByRole('button', { name: 'Apply' }));
    await within(dialog).findByText(busy);
    await user.click(within(dialog).getByRole('button', { name: 'Apply' }));
    await waitFor(() => expect(screen.queryByRole('alertdialog')).not.toBeInTheDocument());
    expect(mockApply.mock.calls.map(([, opts]) => opts.confirmed)).toEqual([false, false, true, true]);
  });

  it('says a refusal in the words of the server, and that nothing was changed', async () => {
    const user = userEvent.setup();
    const sure = 'the router answers FreeSDN by this route, and has no other one for it: deleting it would cut FreeSDN off from the router.';
    mockList.mockResolvedValue([remove()]);
    mockApply.mockRejectedValue(refused(409, sure));
    renderWithProviders(<PendingChangesDrawer {...baseProps} />);
    await user.click(within(await open(user)).getByRole('button', { name: 'Check on the router' }));
    expect(await screen.findByText(sure)).toBeInTheDocument();
    expect(screen.getByText('Nothing was changed')).toBeInTheDocument();
    await waitFor(() => expect(screen.queryByRole('alertdialog')).not.toBeInTheDocument());
  });

  it('takes a success for what it is: the change was applied', async () => {
    const user = userEvent.setup();
    mockList.mockResolvedValue([remove()]);
    mockApply.mockResolvedValue(ok(remove({ status: 'applied' })));
    renderWithProviders(<PendingChangesDrawer {...baseProps} />);
    await user.click(within(await open(user)).getByRole('button', { name: 'Check on the router' }));
    expect(await screen.findByText('Change applied')).toBeInTheDocument();
  });

  it('leaves every other delete as it is: the typed word first, then one request', async () => {
    const user = userEvent.setup();
    mockList.mockResolvedValue([remove({ feature: 'mikrotik.dns.static' })]);
    mockApply.mockResolvedValue(ok(remove({ status: 'applied' })));
    renderWithProviders(<PendingChangesDrawer {...baseProps} />);
    const dialog = await open(user, 'mikrotik.dns.static');
    await user.type(within(dialog).getByRole('textbox', { name: /destructive.*APPLY/ }), 'APPLY');
    await user.click(within(dialog).getByRole('button', { name: 'Apply' }));
    await waitFor(() => expect(mockApply.mock.calls).toEqual([['route-1', { confirmed: true }]]));
  });

  it('does not go out with "Apply all", nor confirmed when it was staged while that dialog was open', async () => {
    const user = userEvent.setup();
    const edits = [1, 2].map((n) => makeChange({ id: `edit-${n}`, feature: 'mikrotik.dns.static', operation: 'update', target_id: `*${n}`, created_at: `2026-12-01T10:0${n}:00Z` }));
    mockList.mockResolvedValue(edits);
    mockApply.mockImplementation((id: string) => (id === 'route-1' ? Promise.reject(asks()) : Promise.resolve(ok({ ...edits[0], id, status: 'applied' }))));
    const { queryClient } = renderWithProviders(<PendingChangesDrawer {...baseProps} />);
    await user.click(await screen.findByRole('button', { name: /^apply all$/i }));
    const dialog = await screen.findByRole('alertdialog', { name: /apply all pending changes/i });
    mockList.mockResolvedValue([remove({ created_at: '2026-12-01T10:05:00Z' }), ...edits]);
    await queryClient.invalidateQueries();
    await user.type(within(dialog).getByPlaceholderText('APPLY ALL'), 'APPLY ALL');
    await user.click(await within(dialog).findByRole('button', { name: 'Apply 3' }));
    expect(await within(dialog).findByText(/^Applied: 2\. One change was not/)).toBeInTheDocument();
    expect(mockApply.mock.calls).toEqual([['edit-1', { confirmed: false }], ['edit-2', { confirmed: false }], ['route-1', { confirmed: false }]]);
    await user.click(within(dialog).getByRole('button', { name: /close/i }));
    // With the delete in the list there is no "Apply all" to press.
    await waitFor(() => expect(screen.getByRole('button', { name: /^apply all$/i, hidden: true })).toBeDisabled());
  });
});

it('lets an account apply and discard only what its permissions cover', async () => {
  const before = useAuthStore.getState().user;
  useAuthStore.setState({ user: makeUser({ is_org_admin: false, permissions: ['network:write'] }) });
  try {
    mockList.mockResolvedValue([
      makeChange({ feature: 'mikrotik.vlan' }),
      makeChange({ id: '22222222-2222-2222-2222-222222222222', feature: 'opnsense.alias' }),
    ]);
    renderWithProviders(<PendingChangesDrawer {...baseProps} />);
    expect(await screen.findByRole('button', { name: /^apply.*mikrotik\.vlan/i })).toBeEnabled();
    expect(screen.getByRole('button', { name: /^discard.*mikrotik\.vlan/i })).toBeEnabled();
    expect(screen.getByRole('button', { name: /^apply.*opnsense\.alias/i })).toBeDisabled();
    expect(screen.getByRole('button', { name: /^discard.*opnsense\.alias/i })).toBeDisabled();
    expect(screen.getByRole('button', { name: /^apply all/i })).toBeDisabled();
  } finally {
    useAuthStore.setState({ user: before });
  }
});

describe('a note the server adds to a change it made', () => {
  const note = 'FreeSDN could not look at the rule afterwards: check on the router that src-address is cleared';
  const done = (id: string, applied_response: Record<string, unknown>) =>
    makeChange({ id, operation: 'update', status: 'applied', applied_at: new Date().toISOString(), applied_response });

  it.each([['Apply', 1], ['Apply all', 2]])('stays in view on the change after "%s"', async (_name, count) => {
    const user = userEvent.setup();
    const waiting = ['one', 'two'].slice(0, count).map((id) => makeChange({ id, operation: 'update' }));
    mockList.mockResolvedValueOnce(waiting);
    // The other answer has no note: "success" is the device's own word for it.
    mockList.mockResolvedValue([done('one', { data: {}, message: note }), done('two', { success: true, data: {}, message: 'Rule updated' })].slice(0, count));
    mockApply.mockImplementation((id: string) => Promise.resolve(ok(id === 'one' ? done(id, { data: {}, message: note }) : done(id, { success: true, data: {}, message: 'Rule updated' }))));
    renderWithProviders(<PendingChangesDrawer {...baseProps} />);
    if (count === 1) {
      await user.click(await screen.findByRole('button', { name: /apply mikrotik\.firewall/i }));
      await user.click(within(await screen.findByRole('alertdialog')).getByRole('button', { name: /^apply$/i }));
    } else {
      await user.click(await screen.findByRole('button', { name: /^apply all$/i }));
      const dialog = await screen.findByRole('alertdialog');
      await user.type(within(dialog).getByPlaceholderText('APPLY ALL'), 'APPLY ALL');
      await user.click(within(dialog).getByRole('button', { name: 'Apply 2' }));
    }
    const notes = await screen.findAllByRole('note');
    expect(notes).toHaveLength(1);
    expect(notes[0]).toHaveTextContent(note);
  });
});
