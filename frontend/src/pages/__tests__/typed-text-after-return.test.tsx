// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * When the server was away and is back, all that is on screen is read again. A form that fills itself from what was read
 * then put the new answer over what somebody was typing, whenever a colleague had changed something meanwhile.
 */
import { act, fireEvent, screen, waitFor } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import HolidaySchedulePanel from '@/components/cameras/HolidaySchedulePanel';
import PTZToursPanel from '@/components/cameras/PTZToursPanel';
import type { HypervisorVM } from '@/lib/api';
import NVRDetailPage from '@/pages/cameras/NVRDetailPage';
import { settle, signIn, stubApi } from '@/pages/cameras/__tests__/camerasApiStub';
import { MikroTikSnmpTab } from '@/pages/firewall/mikrotik-tabs/MikroTikSnmpTab';
import { GuestDetailDrawer } from '@/pages/hypervisor/components/GuestDetailDrawer';
import { PluginSettingsForm } from '@/pages/settings/PluginSettingsForm';
import { renderWithProviders } from '@/test-utils';

const NVR = '3c4d5e6f-1111-4222-8333-444455556666';
const CAMERA = '0f6c1a52-6d1e-4a4b-9b55-1d2f3c4b5a69';
const CONTROLLER = '5b1f3f0e-2222-4333-8444-555566667777';
const vm = { id: null, vmid: 104, name: 'db-01', node: 'pve1', vm_type: 'qemu', status: 'running', tags: [], template: false } as unknown as HypervisorVM;
const plugin = { settings_schema: { properties: { note: { type: 'string', title: 'Note' } } } };

/** What the server says: `who` changed it last. */
let who: string;
const holidays = () => ({ holidays: ['Holiday', 'Second day'].map((name, n) => ({ id: n + 1, enabled: true, name: `${name} ${who}`, mode: 'date', start_month: 1, start_day: 1, end_month: 1, end_day: 1 })) });
let stub: ReturnType<typeof stubApi>;

beforeEach(() => {
  signIn();
  who = 'before';
  stub = stubApi({
    [`/cameras/nvrs/${NVR}`]: { id: NVR, name: 'Main NVR', status: 'online', vendor: 'hikvision', ip_address: '198.51.100.40', port: 80 },
    [`/cameras/nvrs/${NVR}/channels`]: { items: [] },
    [`/cameras/nvrs/${NVR}/holidays`]: holidays,
    [`/cameras/${CAMERA}/holiday-schedule`]: { enabled: false, days: [] },
    [`/cameras/${CAMERA}/ptz/tours`]: () => [{ id: 1, name: `Round ${who}`, enabled: who === 'before', actions: [{ id: 1, preset_id: 1, dwell: who === 'before' ? 5 : 9, speed: 30 }] }],
    [`/cameras/${CAMERA}/ptz/presets`]: { items: [] },
    [`/gateway-mikrotik-security/${CONTROLLER}/snmp/trap-targets`]: [],
    [`/gateway-mikrotik-security/${CONTROLLER}/snmp/v3-users`]: [],
    [`/gateway-mikrotik-security/${CONTROLLER}/snmp/settings`]: () => ({ item: { enabled: 'true', contact: `Contact ${who}`, location: '' } }),
    '/plugins/notes/settings': () => ({ settings: { note: `Note ${who}` } }),
    [`/hypervisor/controllers/${CONTROLLER}/nodes/pve1/qemu/104/cloudinit`]: () => ({ ciuser: `user-${who}`, nameserver: '', searchdomain: '' }),
  });
});

const press = async (role: 'button' | 'tab', name: RegExp) => { fireEvent.mouseDown(await screen.findByRole(role, { name }), { button: 0 }); fireEvent.click(screen.getByRole(role, { name })); };

interface Place { show: () => ReturnType<typeof renderWithProviders>; open?: () => Promise<void>; was: string; save?: RegExp }
const places: Record<string, Place> = {
  'the holidays on the recorder page': {
    show: () => renderWithProviders(<NVRDetailPage />, { initialPath: `/cameras/nvrs/${NVR}/holidays`, routePath: '/cameras/nvrs/:id/:tab' }),
    was: 'Holiday before', save: /^Save holidays$/,
  },
  'the holidays on the camera page': { show: () => renderWithProviders(<HolidaySchedulePanel cameraId={CAMERA} nvrId={NVR} />), was: 'Holiday before', save: /^Save holidays$/ },
  'a camera tour': { show: () => renderWithProviders(<PTZToursPanel cameraId={CAMERA} isOnline />), open: () => press('button', /^Edit/), was: 'Round before' },
  'the SNMP settings of a router': {
    show: () => renderWithProviders(<MikroTikSnmpTab controllerId={CONTROLLER} isActive />), open: () => press('button', /^Edit settings/), was: 'Contact before',
  },
  'the cloud-init of a machine': {
    show: () => renderWithProviders(<GuestDetailDrawer vm={vm} controllerId={CONTROLLER} isOpen onClose={() => {}} onAction={vi.fn()} />),
    open: () => press('tab', /cloud-init/i), was: 'user-before', save: /^Save$/,
  },
  'the settings of a plugin': { show: () => renderWithProviders(<PluginSettingsForm pluginId="notes" manifest={plugin} />), was: 'Note before', save: /^Save/ },
};

const readAgain = async (queryClient: ReturnType<typeof renderWithProviders>['queryClient'], by: string) => {
  who = by;
  await act(async () => { await queryClient.invalidateQueries(); });
  await settle(20);
};

// The whole list goes out with a save. What a colleague had changed beside the edited part was put back.
it.each([
  ['the holidays on the recorder page', { holidays: [{ name: 'typed-just-now' }, { name: 'Second day meanwhile' }] }],
  ['the holidays on the camera page', { holidays: [{ name: 'typed-just-now' }, { name: 'Second day meanwhile' }] }],
  ['a camera tour', { name: 'typed-just-now', enabled: false, actions: [{ dwell: 9 }] }],
])('%s: a save takes the changes of a colleague along', async (name, body) => {
  const { show, open, was, save = /^Save tour$/ } = places[name];
  const { queryClient } = show();
  await open?.();
  fireEvent.change(await screen.findByDisplayValue(was), { target: { value: 'typed-just-now' } });
  await readAgain(queryClient, 'meanwhile');
  fireEvent.click(screen.getByRole('button', { name: save }));
  await waitFor(() => expect(stub.writes()).toHaveLength(1));
  expect(stub.writes()[0].body).toMatchObject(body);
});

describe.each(Object.entries(places))('%s', (_name, { show, open, was, save }) => {

  it('keeps what somebody is typing', async () => {
    const { queryClient } = show();
    await open?.();
    const field = await screen.findByDisplayValue(was);
    fireEvent.change(field, { target: { value: 'typed-just-now' } });
    await readAgain(queryClient, 'meanwhile');
    expect(screen.getByDisplayValue('typed-just-now')).toBeInTheDocument();
  });

  // A dialog and a tour stand as they were opened.
  it.runIf(save)('follows the server while nobody types, and again after a save', async () => {
    const { queryClient } = show();
    await open?.();
    const field = await screen.findByDisplayValue(was);
    await readAgain(queryClient, 'meanwhile');
    expect(await screen.findByDisplayValue(was.replace('before', 'meanwhile'))).toBe(field);
    fireEvent.change(field, { target: { value: 'typed-just-now' } });
    fireEvent.click(screen.getByRole('button', { name: save }));
    await waitFor(() => expect(stub.writes()).toHaveLength(1));
    await settle(20);
    await readAgain(queryClient, 'afterwards');
    expect(await screen.findByDisplayValue(was.replace('before', 'afterwards'))).toBeInTheDocument();
  });
});
