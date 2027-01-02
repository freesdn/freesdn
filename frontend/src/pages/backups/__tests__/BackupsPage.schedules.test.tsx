// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Schedules said wrong times ("Next run: Just now" for a time in the future, "Daily at *:00" for the page's own
 * hourly preset), covered one site without showing it, and offered storage types that cannot work.
 */
import { configure, fireEvent, screen, waitFor, within } from '@testing-library/react';
import { beforeEach, expect, it } from 'vitest';
import { renderWithProviders } from '@/test-utils';
import { formatDateTime } from '@/lib/formatLocale';
import BackupsPage from '../BackupsPage';
import { identity, installPageFixture } from './vaultPageFixture';
import { useAuthStore } from '@/stores/authStore';

configure({ asyncUtilTimeout: 10_000 });
const { state, reply } = installPageFixture();
const SITE = '88888888-8888-4888-8888-888888888888';
const LOC = '99999999-9999-4999-8999-999999999999';
const NEXT = '2099-03-04T02:00:00Z';
const schedule = (over: Record<string, unknown> = {}) => ({ id: 's1', name: 'Nightly core', description: null, cron_expression: '0 * * * *', timezone: 'Europe/Paris',
  backup_type: 'full', storage_type: 'local', storage_location_id: null, site_id: null, device_ids: [], include_devices: true, include_vlans: true, include_ssids: true,
  include_users: true, include_automation: true, is_encrypted: true, is_enabled: true, retention_days: 30, max_backups: 10, next_run_at: NEXT, last_run_at: null, ...over });
let schedules = [schedule()];
let saved: Record<string, unknown>;

beforeEach(() => {
  schedules = [schedule()]; saved = {};
  state.customAnswer = (config) => {
    const path = config.url ?? '';
    if (path.startsWith('/backups/schedules') && config.method === 'get') return reply(config, schedules);
    if (path.startsWith('/backups/schedules')) return reply(config, { ...schedules[0], ...JSON.parse(config.data as string), ...saved });
    if (path === '/sites' || path === '/sites/') return reply(config, { items: [{ id: SITE, name: 'Main office' }], total: 1 });
    if (path === '/backups/storage-locations') return reply(config, [
      { id: 'other', name: 'Old disk', storage_type: 'local', is_active: true, is_default: false },
      { id: LOC, name: 'Office NAS', storage_type: 'sftp', is_active: true, is_default: true },
    ]);
    return undefined;
  };
});
const mount = () => renderWithProviders(<BackupsPage />, { initialPath: '/backups/schedules', routePath: '/backups/:tab?' });
const card = async () => (await screen.findByRole('heading', { name: 'Nightly core' })).closest('.rounded-lg') as HTMLElement;
const writes = () => state.requests.filter((c) => (c.method === 'post' || c.method === 'put') && c.url?.startsWith('/backups/schedules')).map((c) => JSON.parse(c.data as string));
async function edit() {
  fireEvent.pointerDown(within(await card()).getByRole('button', { name: 'Actions for Nightly core' }), { button: 0, ctrlKey: false });
  fireEvent.click(await screen.findByRole('menuitem', { name: 'Edit schedule' }));
  return screen.findByRole('dialog', { name: 'Edit backup schedule' });
}
const choose = async (dialog: HTMLElement, box: string, option: string | RegExp) => {
  const trigger = within(dialog).getByRole('combobox', { name: box });
  fireEvent.pointerDown(trigger, { button: 0, ctrlKey: false, pointerType: 'mouse' });
  fireEvent.click(await screen.findByRole('option', { name: option }));
};

it('the card says when the schedule runs next, how often, in which time zone and for which sites', async () => {
  mount();
  const shown = await card();
  expect(shown).toHaveTextContent(formatDateTime(new Date(NEXT)));
  expect(shown).not.toHaveTextContent('Just now');
  expect(shown).toHaveTextContent('Every hour');
  expect(shown).toHaveTextContent('Europe/Paris');
  expect(shown).toHaveTextContent('All sites');
});

it('a schedule for one site names the site, and a paused one promises no next run', async () => {
  schedules = [schedule({ site_id: SITE, is_enabled: false })];
  mount();
  const shown = await card();
  await waitFor(() => expect(shown).toHaveTextContent('Main office'));
  expect(shown).not.toHaveTextContent('Next run');
});

it('a new schedule starts on the default location, shows its site, and offers only storage that can work', async () => {
  mount();
  await card();
  fireEvent.click(screen.getByRole('button', { name: 'Create schedule' }));
  const dialog = await screen.findByRole('dialog', { name: 'Create backup schedule' });
  expect(within(dialog).getByRole('combobox', { name: 'Site' })).toHaveTextContent('All sites');
  expect(within(dialog).queryByRole('combobox', { name: 'Backup type' })).not.toBeInTheDocument();
  const storage = within(dialog).getByRole('combobox', { name: 'Storage location' });
  await waitFor(() => expect(storage).toHaveTextContent('Office NAS'));
  fireEvent.pointerDown(storage, { button: 0, ctrlKey: false, pointerType: 'mouse' });
  expect((await screen.findAllByRole('option')).map((o) => o.textContent)).toEqual(['Local storage', 'Old disk', 'Office NASDefault']);
  fireEvent.click(screen.getByRole('option', { name: /Office NAS/ }));

  await choose(dialog, 'Site', 'Main office');
  fireEvent.change(within(dialog).getByLabelText('Schedule name'), { target: { value: 'Weekly' } });
  fireEvent.click(within(dialog).getByRole('button', { name: 'Create schedule' }));
  await waitFor(() => expect(writes()).toHaveLength(1));
  expect(writes()[0]).toMatchObject({ backup_type: 'full', site_id: SITE, storage_type: 'sftp', storage_location_id: LOC });
});

it('an old schedule with a bare storage type still shows it when it is edited', async () => {
  schedules = [schedule({ storage_type: 's3' })];
  mount();
  const dialog = await edit();
  expect(within(dialog).getByRole('combobox', { name: 'Storage location' })).toHaveTextContent('Amazon S3 (no location set)');
});

it('says so when the server keeps the site and the location that were cleared', async () => {
  schedules = [schedule({ site_id: SITE, storage_type: 'sftp', storage_location_id: LOC })];
  saved = { site_id: SITE, storage_location_id: LOC };
  mount();
  const dialog = await edit();
  await choose(dialog, 'Site', 'All sites');
  await choose(dialog, 'Storage location', 'Local storage');
  fireEvent.click(within(dialog).getByRole('button', { name: 'Update schedule' }));
  expect(await screen.findByText(/The server kept Main office, Office NAS/)).toBeInTheDocument();
});

it('offers an operator no schedule change the server refuses', async () => {
  useAuthStore.setState({ user: identity('site_admin') });
  mount();
  fireEvent.pointerDown(within(await card()).getByRole('button', { name: 'Actions for Nightly core' }), { button: 0, ctrlKey: false });
  for (const item of await screen.findAllByRole('menuitem')) expect(item).toHaveAttribute('aria-disabled', 'true');
  expect(screen.getByRole('button', { name: 'Create schedule', hidden: true })).toBeDisabled();
});

it('a schedule keeps a time zone outside the short list, and every region has one to choose', async () => {
  // Nine zones were offered: the field of any other schedule was empty.
  schedules = [schedule({ timezone: 'Asia/Kathmandu' })];
  mount();
  const dialog = await edit();
  expect(within(dialog).getByRole('combobox', { name: 'Timezone' })).toHaveTextContent('Asia/Kathmandu');
  await choose(dialog, 'Timezone', 'Asia/Jerusalem');
  fireEvent.click(within(dialog).getByRole('button', { name: /save|update/i }));
  await waitFor(() => expect(writes()[0]).toMatchObject({ timezone: 'Asia/Jerusalem' }));
});

it('keeps backups for up to ten years and up to 1000 of them, as the server allows', async () => {
  schedules = [schedule({ retention_days: 730, max_backups: 400 })];
  mount();
  const dialog = await edit();
  const days = within(dialog).getByRole('spinbutton', { name: /retention days|keep for|days/i });
  fireEvent.change(days, { target: { value: '3650' } });
  fireEvent.change(within(dialog).getByRole('spinbutton', { name: /backups/i }), { target: { value: '1000' } });
  fireEvent.click(within(dialog).getByRole('button', { name: /save|update/i }));
  await waitFor(() => expect(writes()[0]).toMatchObject({ retention_days: 3650, max_backups: 1000 }));
});

it("starts a new schedule in the reader's own time zone, as the PoE and report schedules do", async () => {
  // It started in UTC: "Daily at 02:00" ran at 07:45 in the morning for an office in Kathmandu.
  const tz = process.env.TZ;
  process.env.TZ = 'Asia/Kathmandu';
  try {
    mount();
    await card();
    fireEvent.click(screen.getByRole('button', { name: 'Create schedule' }));
    const dialog = await screen.findByRole('dialog', { name: /create backup schedule/i });
    expect(within(dialog).getByRole('combobox', { name: 'Timezone' })).toHaveTextContent('Asia/Kathmandu');
  } finally {
    if (tz === undefined) delete process.env.TZ; else process.env.TZ = tz;
  }
});
