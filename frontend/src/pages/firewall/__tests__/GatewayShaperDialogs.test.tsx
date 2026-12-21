// SPDX-License-Identifier: AGPL-3.0-only
/**
 * Traffic shaper dialogs send what OPNsense's TrafficShaper model needs.
 *
 * The gateway page's "Add queue" and "Add rule" were one-click writes with a fixed
 * body: a queue without its pipe and a rule without a pipe or queue as its target,
 * both of which OPNsense refuses. They are dialogs now; an OpenWrt pipe (SQM) gets
 * the interface it shapes.
 */
import { beforeEach, expect, it, vi } from 'vitest';
import { fireEvent, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import {
  ShaperPipeFormDialog,
  ShaperQueueFormDialog,
  ShaperRuleFormDialog,
} from '../GatewayResourceDialogs';
import { renderWithProviders } from '@/test-utils';

const api = vi.hoisted(() => ({
  createShaperPipe: vi.fn(),
  createShaperQueue: vi.fn(),
  createShaperRule: vi.fn(),
}));
vi.mock('@/lib/api', async () => {
  const actual = await vi.importActual<typeof import('@/lib/api')>('@/lib/api');
  return { ...actual, gatewayApi: api };
});

const GW = '12345678-1234-4123-8123-123456789abc';
const close = vi.fn();
const PIPES = [
  { uuid: 'p-1', description: 'wan down' },
  { uuid: 'p-2', description: 'wan up' },
];
const QUEUES = [{ uuid: 'q-1', description: 'voip', pipe: 'p-2' }];

beforeEach(() => {
  Object.values(api).forEach((fn) => fn.mockReset().mockResolvedValue({ data: {} }));
  close.mockReset();
});

async function sent(fn: ReturnType<typeof vi.fn>) {
  fireEvent.click(screen.getByRole('button', { name: 'Create' }));
  await waitFor(() => expect(fn).toHaveBeenCalledTimes(1));
  return fn.mock.calls[0];
}

it('creates a queue on the only pipe without asking', async () => {
  renderWithProviders(<ShaperQueueFormDialog open onOpenChange={close} gatewayId={GW} pipes={[PIPES[0]]} />);
  fireEvent.change(screen.getByRole('textbox'), { target: { value: ' voip ' } });
  const [gw, body] = await sent(api.createShaperQueue);
  expect(gw).toBe(GW);
  expect(body).toEqual({ description: 'voip', pipe: 'p-1', weight: 100, enabled: true });
});

it('makes the operator choose the pipe of a queue among several', async () => {
  const user = userEvent.setup();
  renderWithProviders(<ShaperQueueFormDialog open onOpenChange={close} gatewayId={GW} pipes={PIPES} />);
  fireEvent.change(screen.getByRole('textbox'), { target: { value: 'voip' } });
  expect(screen.getByRole('button', { name: 'Create' })).toBeDisabled();
  expect(screen.getByText('Choose a pipe')).toBeInTheDocument();
  await user.click(screen.getByRole('combobox', { name: 'Pipe' }));
  await user.click(await screen.findByRole('option', { name: 'wan up' }));
  const [, body] = await sent(api.createShaperQueue);
  expect(body.pipe).toBe('p-2');
});

it('does not create a queue without a description', () => {
  renderWithProviders(<ShaperQueueFormDialog open onOpenChange={close} gatewayId={GW} pipes={[PIPES[0]]} />);
  fireEvent.change(screen.getByRole('textbox'), { target: { value: '   ' } });
  expect(screen.getByRole('button', { name: 'Create' })).toBeDisabled();
});

it('needs a pipe or queue as a rule target and sends the one chosen', async () => {
  const user = userEvent.setup();
  renderWithProviders(<ShaperRuleFormDialog open onOpenChange={close} gatewayId={GW} pipes={PIPES} queues={QUEUES} />);
  expect(screen.getByRole('button', { name: 'Create' })).toBeDisabled();
  expect(screen.getByText('Choose a pipe or queue')).toBeInTheDocument();
  await user.click(screen.getByRole('combobox', { name: 'Pipe or queue' }));
  await user.click(await screen.findByRole('option', { name: 'Queue: voip' }));
  const [gw, body] = await sent(api.createShaperRule);
  expect(gw).toBe(GW);
  expect(body).toMatchObject({
    target_queue: 'q-1',
    target_pipe: '',
    interface: 'wan',
    protocol: 'any',
    direction: 'both',
    sequence: 1,
    enabled: true,
  });
});

it('switches a rule target from a queue to a pipe', async () => {
  const user = userEvent.setup();
  renderWithProviders(<ShaperRuleFormDialog open onOpenChange={close} gatewayId={GW} pipes={PIPES} queues={QUEUES} />);
  await user.click(screen.getByRole('combobox', { name: 'Pipe or queue' }));
  await user.click(await screen.findByRole('option', { name: 'Queue: voip' }));
  await user.click(screen.getByRole('combobox', { name: 'Pipe or queue' }));
  await user.click(await screen.findByRole('option', { name: 'Pipe: wan down' }));
  const [, body] = await sent(api.createShaperRule);
  expect(body).toMatchObject({ target_pipe: 'p-1', target_queue: '' });
});

it('asks an OpenWrt pipe for the interface SQM shapes', async () => {
  renderWithProviders(<ShaperPipeFormDialog open onOpenChange={close} gatewayId={GW} vendor="openwrt" />);
  const [description] = screen.getAllByRole('textbox');
  fireEvent.change(description, { target: { value: 'wan down' } });
  expect(screen.getByRole('button', { name: 'Create' })).toBeDisabled();
  fireEvent.change(screen.getByPlaceholderText('wan'), { target: { value: ' wan ' } });
  const [, body] = await sent(api.createShaperPipe);
  expect(body).toMatchObject({ description: 'wan down', bandwidth: 100, bandwidth_metric: 'Mbit', interface: 'wan' });
});

it('sends an OPNsense pipe without an interface', async () => {
  renderWithProviders(<ShaperPipeFormDialog open onOpenChange={close} gatewayId={GW} vendor="opnsense" />);
  expect(screen.queryByPlaceholderText('wan')).not.toBeInTheDocument();
  const [description] = screen.getAllByRole('textbox');
  fireEvent.change(description, { target: { value: 'wan down' } });
  const [, body] = await sent(api.createShaperPipe);
  expect(body.interface).toBeNull();
});
