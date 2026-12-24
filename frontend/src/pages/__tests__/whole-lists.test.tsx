// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Lists the server answers page by page. Pages that sent no page size showed the first 20 rows as if there were no
 * more: the 21st user could not be given access to a camera, the 21st firmware file could not be installed, a Proxmox
 * host after the 25th controller did not exist, and the 101st site could not be chosen anywhere. The switch and access
 * point pages stopped at 200 rows, VLANs, WiFi, phones and devices at 500, and counted those as the total.
 */
import { screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { CameraAccessPanel } from '@/components/cameras/CameraAccessPanel';
import { demoAxiosAdapter } from '@/demo/mockApi';
import { alertRulesApi, cameraAccessApi, controllersApi, firmwareApi, networkApi, sitePickerQuery, sitesApi, sitesApiV2, switchesApi, voipApi, vpnApi } from '@/lib/api';
import { api } from '@/lib/api/client';
import { everyController, everySite, everyTunnel } from '@/lib/api/everyRow';
import { renderWithProviders } from '@/test-utils';
import AlertRulesPage from '../enterprise/alert-rules/AlertRulesPage';
import FirmwarePage from '../firmware/FirmwarePage';
import HypervisorPage from '../hypervisor/HypervisorPage';
import VlansPage from '../network/VlansPage';
import SwitchesPage from '../switches/SwitchesPage';
import VoicemailPage from '../voip/VoicemailPage';
import { everyPhoneTemplate, pbxListQuery } from '../voip/voipQueries';
import VPNPage from '../vpn/VPNPage';

/** Answers as the server does: a page of at most `max` rows, 20 when nothing is asked for. */
const paged = <T,>(rows: T[], max: number) => async (params?: { page?: number; per_page?: number; page_size?: number }) => {
  const size = Math.min(params?.per_page ?? params?.page_size ?? 20, max);
  const page = params?.page ?? 1;
  return { data: { items: rows.slice((page - 1) * size, page * size), total: rows.length, page } } as never;
};
const many = <T,>(count: number, row: (n: number) => T) => Array.from({ length: count }, (_, i) => row(i + 1));

const oldAdapter = api.defaults.adapter;

beforeEach(() => {
  api.defaults.adapter = demoAxiosAdapter;
});

afterEach(() => {
  api.defaults.adapter = oldAdapter;
  vi.restoreAllMocks();
});

it('offers every user when giving access to a camera', async () => {
  const user = userEvent.setup();
  vi.spyOn(cameraAccessApi, 'listPeople').mockImplementation(paged(many(230, (n) => ({ id: `u-${n}`, name: `Person ${n}`, role: 'viewer' })), 200) as never);
  renderWithProviders(<CameraAccessPanel cameraId="cam-1" cameraName="Lobby" />);
  await user.click((await screen.findAllByRole('button', { name: /Grant access|Add/ }))[0]);
  await user.click(await screen.findByRole('combobox', { name: 'User' }));
  expect(await screen.findByRole('option', { name: 'Person 230 (Viewer)' })).toBeInTheDocument();
}, 30_000);

it('reads every site for the choosers', async () => {
  vi.spyOn(sitesApi, 'getAll').mockImplementation(paged(many(130, (n) => ({ id: `s-${n}`, name: `Site ${n}` })), 100) as never);
  const { items, total } = await sitePickerQuery.queryFn();
  expect(total).toBe(130);
  expect(items[items.length - 1]?.name).toBe('Site 130');
});

it('lists every firmware file, and says when older jobs are left out', async () => {
  const user = userEvent.setup();
  const file = (await firmwareApi.listFirmwares()).data.items[0];
  const job = (await firmwareApi.listJobs()).data.items[0];
  vi.spyOn(firmwareApi, 'listFirmwares').mockImplementation(paged(many(23, (n) => ({ ...file, id: `f-${n}`, version: `9.0.${n}` })), 100) as never);
  vi.spyOn(firmwareApi, 'listJobs').mockImplementation(paged(many(130, (n) => ({ ...job, id: `j-${n}`, status: 'completed' })), 100) as never);
  renderWithProviders(<FirmwarePage />, { initialPath: '/firmware/repository', routePath: '/firmware/:tab?' });
  expect((await screen.findAllByText(/9\.0\.23/, undefined, { timeout: 10_000 })).length).toBeGreaterThan(0);
  await user.click(screen.getByRole('tab', { name: /jobs/i }));
  expect(await screen.findByText('Jobs shown: the newest 100 of 130')).toBeInTheDocument();
}, 30_000);

it('finds the Proxmox hosts behind many other controllers', async () => {
  const rows = many(130, (n) => ({ id: `c-${n}`, name: `Controller ${n}`, controller_type: n > 128 ? 'proxmox' : 'omada', site_id: 's-1' }));
  const ask = paged(rows, 100);
  vi.spyOn(controllersApi, 'getAll').mockImplementation(((_site?: string, per_page?: number, _type?: string, page?: number) =>
    ask({ page, per_page: per_page ?? 25 })) as never);
  expect((await everyController()).total).toBe(130);
  renderWithProviders(<HypervisorPage />, { initialPath: '/hypervisor', routePath: '/hypervisor' });
  expect((await screen.findAllByText(/Controller 129/, undefined, { timeout: 10_000 })).length).toBeGreaterThan(0);
}, 30_000);

it('reads every site for the menu, and every tunnel', async () => {
  vi.spyOn(sitesApiV2, 'list').mockImplementation(paged(many(130, (n) => ({ id: `s-${n}`, name: `Site ${n}` })), 100) as never);
  expect((await everySite()).items).toHaveLength(130);
  const rows = many(230, (n) => ({ id: `t-${n}` }));
  vi.spyOn(vpnApi.orchestration, 'listTunnels').mockImplementation((async (_status?: string, limit = 50, offset = 0) => (
    { data: { tunnels: rows.slice(offset, offset + limit), total: rows.length } })) as never);
  expect((await everyTunnel()).tunnels).toHaveLength(230);
});

/** The same for the lists that are asked by offset. */
const byOffset = <T,>(rows: T[], max: number) => async (params?: { limit?: number; offset?: number; skip?: number }) => {
  const from = params?.offset ?? params?.skip ?? 0;
  return { data: { items: rows.slice(from, from + Math.min(params?.limit ?? 50, max)), total: rows.length } } as never;
};

it('opens the switch after the 200th by its address', async () => {
  const one = (await switchesApi.listSwitches()).data.items[0];
  const list = vi.spyOn(switchesApi, 'listSwitches')
    .mockImplementation(paged(many(230, (n) => ({ ...one, id: `sw-${n}`, name: `Switch ${n}` })), 200) as never);
  renderWithProviders(<SwitchesPage />, { initialPath: '/switches/sw-229', routePath: '/switches/:deviceId?' });
  expect((await screen.findAllByText('Switch 229', undefined, { timeout: 10_000 })).length).toBeGreaterThan(0);
  expect(list.mock.calls.map(([p]) => p?.page)).toEqual([1, 2]);
}, 30_000);

it('counts every VLAN', async () => {
  const one = (await networkApi.vlans.list()).data.items[0];
  vi.spyOn(networkApi.vlans, 'list').mockImplementation(byOffset(many(620, (n) => ({ ...one, id: `v-${n}`, vlan_id: n, name: `Net ${n}` })), 1000) as never);
  renderWithProviders(<VlansPage />, { initialPath: '/network/vlans', routePath: '/network/vlans' });
  const card = (await screen.findByText('Total VLANs', undefined, { timeout: 10_000 })).parentElement!;
  await waitFor(() => expect(card).toHaveTextContent('620'), { timeout: 10_000 });
}, 30_000);

it('reads every PBX and every phone template', async () => {
  vi.spyOn(voipApi, 'getPBXSystems').mockImplementation(byOffset(many(130, (n) => ({ id: `p-${n}` })), 100) as never);
  vi.spyOn(voipApi, 'getTemplates').mockImplementation(byOffset(many(620, (n) => ({ id: `t-${n}` })), 500) as never);
  expect((await pbxListQuery(null).queryFn()).data.total).toBe(130);
  expect((await everyPhoneTemplate()).data.items).toHaveLength(620);
});

it('says that older voicemail is left out', async () => {
  const one = (await voipApi.getVoicemails()).data.items[0];
  vi.spyOn(voipApi, 'getVoicemails').mockImplementation(byOffset(many(620, (n) => ({ ...one, id: `m-${n}` })), 500) as never);
  renderWithProviders(<VoicemailPage />, { initialPath: '/voip/voicemail', routePath: '/voip/voicemail' });
  expect(await screen.findByText(/Showing 500 of 620/, undefined, { timeout: 10_000 })).toBeInTheDocument();
}, 30_000);

it('says that older alerts are left out, and counts them on the tab', async () => {
  const user = userEvent.setup();
  const one = (await alertRulesApi.listAlerts()).data.alerts[0];
  vi.spyOn(alertRulesApi, 'listAlerts').mockResolvedValue({ data: { alerts: many(200, (n) => ({ ...one, id: `a-${n}` })), total: 730 } } as never);
  renderWithProviders(<AlertRulesPage />, { initialPath: '/alert-rules', routePath: '/alert-rules/:tab?' });
  const tab = await screen.findByRole('tab', { name: /Alerts.*730/ }, { timeout: 10_000 });
  await user.click(tab);
  expect(await screen.findByText(/Showing 200 of 730/, undefined, { timeout: 10_000 })).toBeInTheDocument();
}, 30_000);

it('says that older VPN events are left out', async () => {
  const one = (await vpnApi.events.list()).data.events[0];
  vi.spyOn(vpnApi.events, 'list').mockResolvedValue({ data: { events: many(200, (n) => ({ ...one, id: `e-${n}` })), total: 415 } } as never);
  renderWithProviders(<VPNPage />, { initialPath: '/vpn/events', routePath: '/vpn/:tab' });
  expect(await screen.findByText(/Showing 200 of 415/, undefined, { timeout: 10_000 })).toBeInTheDocument();
}, 30_000);
