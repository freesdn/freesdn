// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { act, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { AxiosHeaders } from 'axios';
import { ClusterOperationDialog } from '../ClusterOperationDialog';
import { hypervisorApi } from '@/lib/api';
import type { ClusterOperationAction, ClusterOperationSpec } from '@/lib/api/hypervisor';
import { listChangesForGateway } from '@/lib/api/pendingChanges';
import { useUIStore } from '@/stores';
import { makeTestQueryClient, renderWithProviders } from '@/test-utils';

vi.mock('@/lib/api', () => ({ hypervisorApi: { reviewClusterOperation: vi.fn(), rebootNode: vi.fn(), shutdownNode: vi.fn(), createHAResource: vi.fn(), deleteHAResource: vi.fn(), createHAGroup: vi.fn(), deleteHAGroup: vi.fn(), createHARule: vi.fn(), updateHARule: vi.fn(), deleteHARule: vi.fn() } }));
vi.mock('@/lib/api/pendingChanges', () => ({ listChangesForGateway: vi.fn() }));
const ok = <T,>(data: T) => ({ data, status: 202, statusText: 'Accepted', headers: {}, config: { headers: new AxiosHeaders() } });
const review = (action: ClusterOperationAction = 'node.reboot', target = 'pve1') => ({ expected_digest: 'a'.repeat(64), snapshot: { action, target, selected_group: '', cluster: { name: 'test-cluster', quorate: 1 }, nodes: [{ name: 'pve1', online: 1 }], guests: [{ vmid: 101, type: 'qemu', node: 'pve1', status: 'running', name: 'database', template: 0 }], resources: [], groups: [] } });
const intent: ClusterOperationSpec = { action: 'node.reboot', target: 'pve1' };
beforeEach(() => {
  vi.resetAllMocks(); useUIStore.setState({ readOnlyMode: false });
  vi.mocked(hypervisorApi.reviewClusterOperation).mockResolvedValue(ok(review()));
});
function setup(selected = intent) {
  const queryClient = makeTestQueryClient();
  queryClient.setDefaultOptions({ mutations: { retry: 2, retryDelay: 0 } });
  return { user: userEvent.setup(), ...renderWithProviders(<ClusterOperationDialog controllerId="controller" intent={selected} onClose={vi.fn()} onTracked={vi.fn()} />, { queryClient }) };
}
describe('cluster operation review', () => {
  it('shows guest impact and requires the exact target before submitting', async () => {
    vi.mocked(hypervisorApi.rebootNode).mockResolvedValue(ok({ action: 'node.reboot', target: 'pve1', request_id: 'id', change_id: 'receipt', status: 'applied', message: 'Recorded', provider_task: { status: 'unknown' } }));
    const { user } = setup();
    expect(await screen.findByText(/qemu 101 database/)).toBeInTheDocument();
    expect(screen.getByText(/another way, such as its console/)).toBeInTheDocument();
    const button = screen.getByRole('button', { name: 'Submit reviewed operation' });
    expect(button).toBeDisabled();
    await user.type(screen.getByLabelText('Type the exact target to confirm: pve1'), 'pve1');
    await user.click(button);
    expect(await screen.findByText(/Request recorded/)).toBeInTheDocument();
    expect(screen.getByText(/^receipt$/).parentElement).toHaveTextContent('Applied · receipt · Unknown');
    expect(screen.getByText('Reboot node', { exact: false })).toBeInTheDocument();
    expect(screen.getByText(/pve1 · Online/)).toBeInTheDocument();
    expect(button).toBeDisabled();
    expect(hypervisorApi.rebootNode).toHaveBeenCalledWith('controller', 'pve1', expect.objectContaining({ expected_digest: 'a'.repeat(64), force: true, confirmed: true, request_id: expect.any(String) }));
  });
  // Since 5849b2be3 the 202 carries provider_task pending with a detail code; until 2026-12-08 the receipt showed only
  // "Pending", not what FreeSDN is waiting for or that the change cannot be discarded meanwhile.
  it('says what an accepted node reboot is waiting for', async () => {
    vi.mocked(hypervisorApi.rebootNode).mockResolvedValue(ok({ action: 'node.reboot', target: 'pve1', request_id: 'id', change_id: 'receipt', status: 'applied', message: 'Recorded', provider_task: { status: 'pending', detail: 'node_power_awaiting_readback' } }));
    const { user } = setup();
    await screen.findByText(/qemu 101 database/);
    await user.type(screen.getByLabelText('Type the exact target to confirm: pve1'), 'pve1');
    await user.click(screen.getByRole('button', { name: 'Submit reviewed operation' }));
    expect(await screen.findByText(/^Proxmox accepted the request\. FreeSDN is waiting to see it happen/)).toBeInTheDocument();
    expect(screen.getByText(/cannot be discarded/)).toBeInTheDocument();
  });
  it('does not automatically retry and manual retry preserves the entire intent', async () => {
    vi.mocked(hypervisorApi.rebootNode).mockRejectedValue(new Error('lost'));
    const { user } = setup();
    await screen.findByText(/qemu 101 database/);
    await user.type(screen.getByLabelText('Type the exact target to confirm: pve1'), 'pve1');
    await user.click(screen.getByRole('button', { name: 'Submit reviewed operation' }));
    await screen.findByRole('alert');
    expect(hypervisorApi.rebootNode).toHaveBeenCalledTimes(1);
    const first = vi.mocked(hypervisorApi.rebootNode).mock.calls[0];
    await user.click(screen.getByRole('button', { name: 'Submit reviewed operation' }));
    await waitFor(() => expect(hypervisorApi.rebootNode).toHaveBeenCalledTimes(2));
    expect(vi.mocked(hypervisorApi.rebootNode).mock.calls[1]).toEqual(first);
    expect(hypervisorApi.reviewClusterOperation).toHaveBeenCalledTimes(1);
  });
  // When the server is back after a restart, all that is on screen is read again. The typed name stood, the button was
  // active, and what went out was a review nobody had seen.
  it('is not read again with the rest of the page', async () => {
    const { queryClient } = setup();
    await screen.findByText(/qemu 101 database/);
    await act(async () => { await queryClient.invalidateQueries(); });
    expect(hypervisorApi.reviewClusterOperation).toHaveBeenCalledTimes(1);
  });
  it('asks for the name again when the review has changed after all', async () => {
    vi.mocked(hypervisorApi.rebootNode).mockResolvedValue(ok({ action: 'node.reboot', target: 'pve1', request_id: 'id', change_id: 'receipt', status: 'applied', message: 'Recorded', provider_task: null }));
    const { user, queryClient } = setup();
    await screen.findByText(/qemu 101 database/);
    const name = screen.getByLabelText('Type the exact target to confirm: pve1');
    const button = screen.getByRole('button', { name: 'Submit reviewed operation' });
    await user.type(name, 'pve1');
    expect(button).toBeEnabled();
    const next = review();
    next.expected_digest = 'b'.repeat(64);
    next.snapshot.guests[0].name = 'payroll';
    vi.mocked(hypervisorApi.reviewClusterOperation).mockResolvedValue(ok(next));
    await act(async () => { await queryClient.getQueryCache().getAll()[0].fetch(); });
    expect(await screen.findByText(/qemu 101 payroll/)).toBeInTheDocument();
    expect(screen.getByRole('alert')).toHaveTextContent('The impact was read again and has changed.');
    expect(name).toHaveValue('');
    expect(button).toBeDisabled();
    await user.type(name, 'pve1');
    expect(screen.queryByRole('alert')).toBeNull();
    await user.click(button);
    await waitFor(() => expect(hypervisorApi.rebootNode).toHaveBeenCalledTimes(1));
    expect(hypervisorApi.rebootNode).toHaveBeenCalledWith('controller', 'pve1', expect.objectContaining({ expected_digest: 'b'.repeat(64) }));
  });
  it('blocks dispatch when the controller changes', async () => {
    const { user, rerender } = setup();
    await screen.findByText(/qemu 101 database/);
    await user.type(screen.getByLabelText('Type the exact target to confirm: pve1'), 'pve1');
    rerender(<ClusterOperationDialog controllerId="other" intent={intent} onClose={vi.fn()} onTracked={vi.fn()} />);
    expect(screen.getByRole('button', { name: 'Submit reviewed operation' })).toBeDisabled();
    expect(hypervisorApi.rebootNode).not.toHaveBeenCalled();
  });
  it('blocks dispatch in read-only mode', async () => {
    useUIStore.setState({ readOnlyMode: true });
    const { user } = setup();
    await screen.findByText(/qemu 101 database/);
    await user.type(screen.getByLabelText('Type the exact target to confirm: pve1'), 'pve1');
    expect(screen.getByRole('button', { name: 'Submit reviewed operation' })).toBeDisabled();
  });
  it('fails closed when review is unavailable', async () => {
    vi.mocked(hypervisorApi.reviewClusterOperation).mockRejectedValue(new Error('denied'));
    const { user } = setup();
    await screen.findByRole('alert');
    await user.type(screen.getByLabelText('Type the exact target to confirm: pve1'), 'pve1');
    expect(screen.getByRole('button', { name: 'Submit reviewed operation' })).toBeDisabled();
    expect(hypervisorApi.reviewClusterOperation).toHaveBeenCalledTimes(1);
  });
  it('displays the frozen HA options including automatic start and detects edited options', async () => {
    const selected: ClusterOperationSpec = { action: 'ha.resource.create', target: 'vm:101', options: { sid: 'vm:101', group: '', state: 'started', max_restart: 1, max_relocate: 1, comment: '' } };
    vi.mocked(hypervisorApi.reviewClusterOperation).mockResolvedValue(ok(review(selected.action, selected.target)));
    const { user, rerender } = setup(selected);
    await screen.findByText(/qemu 101 database/);
    expect(screen.getByText(/"state": "started"/)).toBeInTheDocument();
    await user.type(screen.getByLabelText('Type the exact target to confirm: vm:101'), 'vm:101');
    rerender(<ClusterOperationDialog controllerId="controller" intent={{ ...selected, options: { ...selected.options, group: 'other' } }} onClose={vi.fn()} onTracked={vi.fn()} />);
    expect(screen.getByRole('button', { name: 'Submit reviewed operation' })).toBeDisabled();
    expect(hypervisorApi.createHAResource).not.toHaveBeenCalled();
  });
  it('sends a reviewed HA rule edit as the whole rule to its own path and warns that it acts at once', async () => {
    const selected: ClusterOperationSpec = { action: 'ha.rule.update', target: 'prefer-pve1', options: { rule: 'prefer-pve1', type: 'node-affinity', resources: ['vm:101'], nodes: [{ node: 'pve1', priority: 2 }], affinity: 'positive', strict: true, disabled: false, comment: '' } };
    vi.mocked(hypervisorApi.reviewClusterOperation).mockResolvedValue(ok(review(selected.action, selected.target)));
    vi.mocked(hypervisorApi.updateHARule).mockResolvedValue(ok({ action: 'ha.rule.update', target: 'prefer-pve1', request_id: 'id', change_id: 'receipt', status: 'applied', message: 'Recorded', provider_task: null }));
    const { user } = setup(selected);
    await screen.findByText(/qemu 101 database/);
    expect(screen.getByText(/can move running guests/)).toBeInTheDocument();
    await user.type(screen.getByLabelText('Type the exact target to confirm: prefer-pve1'), 'prefer-pve1');
    await user.click(screen.getByRole('button', { name: 'Submit reviewed operation' }));
    await screen.findByText(/Request recorded/);
    expect(hypervisorApi.updateHARule).toHaveBeenCalledWith('controller', 'prefer-pve1', expect.objectContaining({ ...selected.options, force: true, confirmed: true, expected_digest: 'a'.repeat(64) }));
  });
  it('a 202 whose change failed reads as refused, with the reason the change recorded', async () => {
    const selected: ClusterOperationSpec = { action: 'ha.rule.create', target: 'pin', options: { rule: 'pin', type: 'node-affinity', resources: ['vm:999'], nodes: [{ node: 'pve1', priority: null }], affinity: 'positive', strict: false, disabled: false, comment: '' } };
    vi.mocked(hypervisorApi.reviewClusterOperation).mockResolvedValue(ok(review(selected.action, selected.target)));
    vi.mocked(hypervisorApi.createHARule).mockResolvedValue(ok({ action: 'ha.rule.create', target: 'pin', request_id: 'id', change_id: 'change-1', status: 'failed', message: 'Recorded', provider_task: null }));
    vi.mocked(listChangesForGateway).mockResolvedValue([{ id: 'change-1', failure_reason: 'An HA rule may only name HA resources; add the guest to HA first' }] as never);
    const { user } = setup(selected);
    await screen.findByText(/qemu 101 database/);
    await user.type(screen.getByLabelText('Type the exact target to confirm: pin'), 'pin');
    await user.click(screen.getByRole('button', { name: 'Submit reviewed operation' }));
    expect(await screen.findByText('This change failed.')).toBeInTheDocument();
    expect(await screen.findByText('An HA rule may only name HA resources; add the guest to HA first')).toBeInTheDocument();
    expect(screen.queryByText(/Request recorded/)).not.toBeInTheDocument();
    expect(listChangesForGateway).toHaveBeenCalledWith('proxmox', 'controller', { status: 'failed' });
  });
  it('a disabled rule does not warn; the server says why a review or a write was refused', async () => {
    const selected: ClusterOperationSpec = { action: 'ha.rule.create', target: 'apart', options: { rule: 'apart', type: 'resource-affinity', resources: ['vm:101', 'vm:102'], nodes: [], affinity: 'negative', strict: false, disabled: true, comment: '' } };
    const refusal = (detail: string) => Object.assign(new Error('refused'), { isAxiosError: true, response: { status: 409, data: { detail } } });
    vi.mocked(hypervisorApi.reviewClusterOperation).mockRejectedValue(refusal('This Proxmox VE has HA groups, not HA rules (rules came with VE 9)'));
    setup(selected);
    expect(await screen.findByText('This Proxmox VE has HA groups, not HA rules (rules came with VE 9)')).toBeInTheDocument();
    expect(screen.queryByText(/can move running guests/)).not.toBeInTheDocument();
  });
  it('shows a refused HA change in the server\'s words (a missing Proxmox privilege)', async () => {
    const selected: ClusterOperationSpec = { action: 'ha.rule.delete', target: 'apart' };
    vi.mocked(hypervisorApi.reviewClusterOperation).mockResolvedValue(ok(review(selected.action, selected.target)));
    const reason = 'The API token lacks Sys.Console on /. Grant it in Proxmox under Datacenter, Permissions.';
    vi.mocked(hypervisorApi.deleteHARule).mockRejectedValue(Object.assign(new Error('refused'), { isAxiosError: true, response: { status: 502, data: { detail: reason } } }));
    const { user } = setup(selected);
    await screen.findByText(/qemu 101 database/);
    await user.type(screen.getByLabelText('Type the exact target to confirm: apart'), 'apart');
    await user.click(screen.getByRole('button', { name: 'Submit reviewed operation' }));
    expect(await screen.findByText(reason)).toBeInTheDocument();
    expect(hypervisorApi.deleteHARule).toHaveBeenCalledWith('controller', 'apart', expect.objectContaining({ force: true, confirmed: true }));
  });
});
