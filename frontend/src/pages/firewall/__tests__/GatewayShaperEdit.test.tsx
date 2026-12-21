// SPDX-License-Identifier: AGPL-3.0-only
/**
 * OPNsense shaper pipes, queues and rules can be changed, not only created and deleted. Each edit opens on the row
 * as the adapter lists it (NormalizedTrafficPipe / Queue / Rule) and sends only what changed; a pipe always carries
 * its bandwidth and unit, which the API requires. Addresses are documentation ranges.
 */
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, screen, waitFor } from '@testing-library/react';
import { ShaperPipeFormDialog, ShaperQueueFormDialog, ShaperRuleFormDialog } from '../GatewayResourceDialogs';
import { shaperDirectionFromRow, shaperPipeChanges, shaperPipeFormFromRow, shaperRuleChanges, shaperRuleFormFromRow } from '../gateway-tabs/gatewayRowForms';
import { renderWithProviders } from '@/test-utils';

const api = vi.hoisted(() => ({
  createShaperPipe: vi.fn(), updateShaperPipe: vi.fn(),
  createShaperQueue: vi.fn(), updateShaperQueue: vi.fn(),
  createShaperRule: vi.fn(), updateShaperRule: vi.fn(),
}));
vi.mock('@/lib/api', async () => {
  const actual = await vi.importActual<typeof import('@/lib/api')>('@/lib/api');
  return { ...actual, gatewayApi: api };
});

const GW = '12345678-1234-4123-8123-123456789abc';
const close = vi.fn();
beforeEach(() => {
  Object.values(api).forEach((fn) => fn.mockReset().mockResolvedValue({ data: {} }));
  close.mockReset();
});

const pipe = { uuid: '0b7d6c1e-2f3a-4b5c-8d6e-7f8091a2b301', description: 'Guest downlink', enabled: true, bandwidth: 50, bandwidth_metric: 'Mbit', mask: 'destination' };
const pipe2 = { uuid: '0b7d6c1e-2f3a-4b5c-8d6e-7f8091a2b302', description: 'Guest uplink', enabled: true, bandwidth: 10, bandwidth_metric: 'Mbit', mask: 'source' };
const queue = { uuid: '0b7d6c1e-2f3a-4b5c-8d6e-7f8091a2b311', description: 'Guest fair share', enabled: true, pipe: pipe.uuid, weight: 100, mask: 'destination' };
const rule = {
  uuid: '0b7d6c1e-2f3a-4b5c-8d6e-7f8091a2b321', description: 'Guest downloads', enabled: true, direction: 'download', interface: 'guest', protocol: 'ip',
  source: 'any', destination: '10.10.50.0/24', target_pipe: '', target_queue: queue.uuid, sequence: 1,
};

describe('shaper forms', () => {
  it('reads a pipe and always sends its bandwidth and unit', () => {
    const before = shaperPipeFormFromRow(pipe)!;
    expect(before).toEqual({ description: 'Guest downlink', bandwidth: 50, bandwidth_metric: 'Mbit', mask: 'destination', enabled: true });
    expect(shaperPipeChanges(before, before)).toBeNull();
    expect(shaperPipeChanges(before, { ...before, enabled: false })).toEqual({ bandwidth: 50, bandwidth_metric: 'Mbit', enabled: false });
    expect(shaperPipeFormFromRow({ ...pipe, bandwidth_metric: 'Mbit/s' })?.bandwidth_metric).toBe('Mbit');
  });

  it('offers no edit for a pipe in plain bit/s, which the API cannot take', () => {
    expect(shaperPipeFormFromRow({ ...pipe, bandwidth_metric: 'bit' })).toBeNull();
    expect(shaperPipeFormFromRow({ ...pipe, bandwidth: null })).toBeNull();
  });

  it("reads a rule's ip as any and moves its target whole", () => {
    const before = shaperRuleFormFromRow(rule);
    expect(before).toMatchObject({ protocol: 'any', source: '', destination: '10.10.50.0/24', target_queue: queue.uuid });
    expect(shaperRuleChanges(before, before)).toBeNull();
    expect(shaperRuleChanges(before, { ...before, target_pipe: pipe.uuid, target_queue: '' })).toEqual({ target_pipe: pipe.uuid, target_queue: '' });
    expect(shaperRuleChanges(before, { ...before, destination: '' })).toEqual({ destination: 'any' });
  });

  it("reads a rule's direction as the read gives it, and sends it only when it changed", () => {
    expect(['download', 'upload', 'both', 'in', 'out', '', null].map(shaperDirectionFromRow)).toEqual(['in', 'out', 'both', 'in', 'out', null, null]);
    const before = shaperRuleFormFromRow(rule);
    expect(before.direction).toBe('in');
    expect(shaperRuleChanges(before, { ...before, direction: 'both' })).toEqual({ direction: 'both' });
    const unknown = shaperRuleFormFromRow({ ...rule, direction: undefined });
    expect(unknown.direction).toBeNull();
    expect(shaperRuleChanges(unknown, unknown)).toBeNull();
  });
});

describe('edit dialogs', () => {
  it('changes a pipe by its uuid', async () => {
    renderWithProviders(<ShaperPipeFormDialog open onOpenChange={close} gatewayId={GW} vendor="opnsense" item={pipe} />);
    expect(screen.getByText('Edit shaper pipe')).toBeInTheDocument();
    const update = screen.getByRole('button', { name: 'Update' });
    expect(update).toBeDisabled();
    fireEvent.change(screen.getByRole('spinbutton', { name: 'Bandwidth' }), { target: { value: '80' } });
    fireEvent.click(update);
    await waitFor(() => expect(api.updateShaperPipe).toHaveBeenCalledTimes(1));
    expect(api.updateShaperPipe).toHaveBeenCalledWith(GW, pipe.uuid, { bandwidth: 80, bandwidth_metric: 'Mbit' });
    expect(api.createShaperPipe).not.toHaveBeenCalled();
  });

  it('turns off a queue', async () => {
    renderWithProviders(<ShaperQueueFormDialog open onOpenChange={close} gatewayId={GW} pipes={[pipe, pipe2]} item={queue} />);
    fireEvent.click(screen.getByRole('switch'));
    fireEvent.click(screen.getByRole('button', { name: 'Update' }));
    await waitFor(() => expect(api.updateShaperQueue).toHaveBeenCalledTimes(1));
    expect(api.updateShaperQueue).toHaveBeenCalledWith(GW, queue.uuid, { enabled: false });
  });

  it("changes a rule's order and leaves its direction as it is", async () => {
    renderWithProviders(<ShaperRuleFormDialog open onOpenChange={close} gatewayId={GW} pipes={[pipe, pipe2]} queues={[queue]} item={rule} />);
    expect(await screen.findByRole('combobox', { name: /^Direction/ })).toHaveTextContent('In');
    fireEvent.change(screen.getByRole('spinbutton', { name: 'Order' }), { target: { value: '5' } });
    fireEvent.click(screen.getByRole('button', { name: 'Update' }));
    await waitFor(() => expect(api.updateShaperRule).toHaveBeenCalledTimes(1));
    expect(api.updateShaperRule).toHaveBeenCalledWith(GW, rule.uuid, { sequence: 5 });
  });

  it('hides Direction on a row that carries none, and never sends it', () => {
    renderWithProviders(<ShaperRuleFormDialog open onOpenChange={close} gatewayId={GW} pipes={[pipe, pipe2]} queues={[queue]} item={{ ...rule, direction: undefined }} />);
    expect(screen.queryByRole('combobox', { name: /^Direction/ })).not.toBeInTheDocument();
  });

  it('still creates a pipe when opened without a row', async () => {
    renderWithProviders(<ShaperPipeFormDialog open onOpenChange={close} gatewayId={GW} vendor="opnsense" />);
    fireEvent.change(screen.getByRole('textbox', { name: 'Description' }), { target: { value: 'Lab limit' } });
    fireEvent.click(screen.getByRole('button', { name: 'Create' }));
    await waitFor(() => expect(api.createShaperPipe).toHaveBeenCalledTimes(1));
    expect(api.updateShaperPipe).not.toHaveBeenCalled();
  });
});
