// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The expanded node card: guests showed "- vCPU" and no memory or disk (fields the API does not send), a bond had no
 * slaves, and a healthy disk read "FAIL" because a SMART attribute without a threshold (0) counted as below it.
 */
import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeEach, expect, it } from 'vitest';
import { guest, installHypervisorFixture, node } from './hypervisorPageFixture';

const { state, mount } = installHypervisorFixture();
const NODE = 'GET /hypervisor/controllers/c1/nodes/pve1';
const smart = (id: number, over: Record<string, unknown>) => ({ id, name: `Attribute_${id}`, value: 100, worst: 100, threshold: 0, raw: '0', ...over });

beforeEach(() => {
  state.answers[NODE.replace('/pve1', '')] = [node('pve1')];
  state.answers[`${NODE}/vms`] = [guest(101, { cpu_cores: 6, memory_mb: 8192, disk_gb: 64 }), guest(900, { name: 'golden-image', template: true })];
  state.answers[`${NODE}/network`] = [{ iface: 'bond0', type: 'bond', active: true, bond_slaves: 'eno1 eno2' }, { iface: 'vmbr0', type: 'bridge', active: true, bridge_ports: 'bond0' }];
});

async function openNode(tab: RegExp) {
  const user = userEvent.setup();
  mount('nodes');
  await user.click(await screen.findByText('pve1'));
  await user.click(await screen.findByRole('button', { name: tab }));
  return user;
}
const row = async (text: string) => (await screen.findByText(text)).closest('tr')!;

it('a node guest shows its processors, memory and disk; a template is not a guest', async () => {
  await openNode(/^Virtual machines/);
  const vm = await row('guest-101');
  expect(vm).toHaveTextContent('6 vCPU');
  expect(vm).toHaveTextContent('8 GB');
  expect(vm).toHaveTextContent('64 GB');
  expect(screen.queryByText('golden-image')).toBeNull();
});

it('a bond shows its member interfaces', async () => {
  await openNode(/^Network/);
  expect((await screen.findAllByText('bond0'))[0].closest('tr')).toHaveTextContent('eno1 eno2');
});

it('a SMART attribute follows the verdict of the disk, and no threshold is not a failure', async () => {
  state.answers[`${NODE}/disks`] = [
    { devpath: '/dev/sda', disk_type: 'ssd', size: 1, model: 'A', serial: 'S1', health: 'PASSED' },
    { devpath: '/dev/sdb', disk_type: 'hdd', size: 1, model: 'B', serial: 'S2', health: 'OK' },
    { devpath: '/dev/sdc', disk_type: 'hdd', size: 1, model: 'C', serial: 'S3', health: 'FAILED!' },
    { devpath: '/dev/sdd', disk_type: 'hdd', size: 1, model: 'D', serial: 'S4', health: '' },
  ];
  state.answers[`${NODE}/disks/smart`] = { health: 'PASSED', type: 'ata', attributes: [
    smart(1, { value: 0, worst: 0, fail: '-' }),
    smart(5, { value: 105, threshold: 97, fail: '-' }),
    smart(10, { value: 20, threshold: 51, fail: 'NOW' }),
    smart(184, { value: 90, worst: 40, threshold: 51, fail: 'Past' }),
    smart(190, { value: 40, threshold: 45 }),
  ] };
  const user = await openNode(/^Disks/);
  expect(await row('/dev/sda')).toHaveTextContent('Passed');
  expect(await row('/dev/sdb')).toHaveTextContent('Passed');
  expect(await row('/dev/sdc')).toHaveTextContent('Failed');
  expect(await row('/dev/sdd')).toHaveTextContent('Unknown');
  await user.click(screen.getByText('/dev/sda'));
  const verdict = async (name: string) => within(await row(name)).getAllByRole('cell').slice(-1)[0];
  expect(await verdict('Attribute_1')).toHaveTextContent('Passed');
  expect(await verdict('Attribute_5')).toHaveTextContent('Passed');
  expect(await verdict('Attribute_10')).toHaveTextContent('Failing now');
  expect(await verdict('Attribute_184')).toHaveTextContent('Failed in the past');
  expect(await verdict('Attribute_190')).toHaveTextContent('Failing now');
});

it('a node that is off has no figures: the zeros the server fills in are not shown as measured', async () => {
  const none = { cpu_count: 0, cpu_percent: 0, memory_total: 0, memory_used: 0, memory_percent: 0, storage_total: 0, storage_used: 0, storage_percent: 0, uptime: 0 };
  state.answers[NODE.replace('/pve1', '')] = [node('pve1', { ...none, status: 'offline' })];
  await openNode(/^Overview/);
  expect(screen.getByText('Offline')).toBeInTheDocument();
  for (const text of [/0 cores/, /0\.0\s?%/, /^0 B/, /\(0%\)/]) expect(screen.queryAllByText(text)).toHaveLength(0);
});

it('the sensors read as numbers of this language, not as Proxmox writes them ("2400.000")', async () => {
  state.answers[`${NODE}/sensors`] = { cpu_temp: 45.678, cpu_temps: [], loadavg: ['6.1', '5.72', '5.41'], cpuinfo: { mhz: '2400.000', cpus: 32 } };
  await openNode(/^Sensors/);
  expect(await screen.findByText(/MHz$/)).toHaveTextContent('2,400 MHz');
  expect(screen.getByText('45.7 °C')).toBeInTheDocument();
  expect(screen.getByText('6.10')).toBeInTheDocument();
});
