// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The backup, restore and import dialogs promised things the server does not do: VLANs and SSIDs in a backup, a type
 * that changes nothing, automation rules that stay out of a restore, an import that overwrites, a backup "queued"
 * that had already ended.
 */
import { configure, fireEvent, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { CanceledError } from 'axios';
import { beforeEach, expect, it, vi } from 'vitest';
import { api } from '@/lib/api/client';
import { renderWithProviders } from '@/test-utils';
import { formatDateTime } from '@/lib/formatLocale';
import { useAuthStore } from '@/stores/authStore';
import BackupsPage from '../BackupsPage';
import { backupId, identity, installPageFixture, openRowMenu, row } from './vaultPageFixture';

configure({ asyncUtilTimeout: 10_000 });
const { state, reply } = installPageFixture();
const manifest = { backup_id: backupId, artifact_integrity: 'verified', format_version: '2', contributors: [
  { id: 'core', schema_version: '1.0', restorable: true, counts: { sites: 1, users: 4 } }] };
let extra: (path: string, method?: string) => unknown;

beforeEach(() => {
  extra = () => undefined;
  state.customAnswer = (config) => {
    const data = extra(config.url ?? '', config.method);
    if (data !== undefined) return reply(config, data);
    return config.url?.includes('/manifest') ? reply(config, manifest) : undefined;
  };
});
const mount = (path = '/backups') => renderWithProviders(<BackupsPage />, { initialPath: path, routePath: '/backups/:tab?' });
const posts = (url: RegExp) => state.requests.filter((c) => c.method === 'post' && url.test(c.url ?? ''));
async function newBackup() {
  mount();
  fireEvent.click(await screen.findByRole('button', { name: 'New backup' }));
  const dialog = await screen.findByRole('dialog', { name: 'Create new backup' });
  fireEvent.change(within(dialog).getByLabelText('Backup name'), { target: { value: 'Before the move' } });
  return dialog;
}
async function restore() {
  mount();
  fireEvent.click(within(await openRowMenu()).getByRole('menuitem', { name: 'Restore' }));
  const dialog = await screen.findByRole('dialog');
  await within(dialog).findByText('Sites, devices and users');
  return dialog;
}

it('New backup offers only what a backup holds, and sends a full one', async () => {
  const dialog = await newBackup();
  for (const name of ['VLANs', 'SSIDs']) expect(within(dialog).queryByRole('switch', { name })).not.toBeInTheDocument();
  expect(within(dialog).queryByRole('combobox', { name: 'Backup type' })).not.toBeInTheDocument();
  fireEvent.pointerDown(within(dialog).getByRole('combobox', { name: 'Storage location' }), { button: 0, ctrlKey: false, pointerType: 'mouse' });
  expect((await screen.findAllByRole('option')).map((o) => o.textContent)).toEqual(['Local storage']);
  fireEvent.click(screen.getByRole('option', { name: 'Local storage' }));
  fireEvent.click(within(dialog).getByRole('button', { name: 'Create backup' }));
  await waitFor(() => expect(posts(/^\/backups\/?$/)).toHaveLength(1));
  expect(JSON.parse(posts(/^\/backups\/?$/)[0].data as string)).toMatchObject({ backup_type: 'full', storage_type: 'local', storage_location_id: null });
});

it.each([
  [{ status: 'completed', error_message: null }, 'Backup complete'],
  [{ status: 'completed', error_message: 'The cameras section could not be read' }, 'Backup is incomplete'],
  [{ status: 'failed', error_message: 'Disk full' }, 'Backup failed'],
  [{ status: 'pending', error_message: null }, 'Backup started'],
])('after a create that answers %o it says "%s"', async (answer, title) => {
  extra = (path, method) => (method === 'post' && /^\/backups\/?$/.test(path) ? { id: backupId, ...answer } : undefined);
  const dialog = await newBackup();
  fireEvent.click(within(dialog).getByRole('button', { name: 'Create backup' }));
  expect(await screen.findByText(title)).toBeInTheDocument();
  if (answer.error_message) expect(screen.getByText(answer.error_message)).toBeInTheDocument();
});

it('Restore of a snapshot says that rules come back and users and secrets do not', async () => {
  const dialog = await restore();
  for (const name of ['VLANs', 'SSIDs']) expect(within(dialog).queryByRole('switch', { name })).not.toBeInTheDocument();
  expect(within(dialog).getByRole('switch', { name: 'Automation' })).toBeChecked();
  expect(dialog).toHaveTextContent('Automation rules in the backup come back');
  expect(dialog).toHaveTextContent('User accounts are not restored');
  expect(dialog).toHaveTextContent('Secrets are not included.');
});

it('Restore names the modules and what they hold in words', async () => {
  extra = (path) => (path.includes('/manifest') ? { ...manifest, contributors: [
    { id: 'core', schema_version: '2.0.0', counts: { sites: 3, user_site_access: 9 }, restorable: true, incompatibility_reason: null },
    { id: 'vpn', schema_version: '1.0.0', counts: { vpn_connections: 2 }, restorable: true, incompatibility_reason: null },
    { id: 'my_plugin', schema_version: '1.0.0', counts: { ip_ranges: 1 }, restorable: true, incompatibility_reason: null },
  ] } : undefined);
  const dialog = await restore();
  expect(await within(dialog).findByRole('checkbox', { name: 'Restore Sites, devices and users module' })).toBeChecked();
  for (const text of ['(Sites 3, Site access 9)', 'VPN', '(VPN connections 2)', 'My plugin', '(IP ranges 1)']) expect(dialog).toHaveTextContent(text);
  expect(dialog).not.toHaveTextContent('user_site_access');
});

/** A server's answer to a restore or its preview. `rules` is what the core section says about automation rules. */
const job = (dryRun: boolean, rules: number) => {
  const report = { contributors: [{ contributor_id: 'core', status: dryRun ? 'dry_run_ok' : 'ok', created: { sites: 1, ...(rules ? { automation_rules: rules } : {}) }, updated: {}, skipped: {}, errors: [], warnings: [] }],
    summary: { total_created: 1 + rules, total_updated: 0, total_skipped: 0, total_errors: 0, contributors_ok: 1, contributors_failed: 0 } };
  return { id: 'job', backup_id: backupId, status: 'completed', progress: 100, dry_run: dryRun, error_message: null, dry_run_report: dryRun ? report : null, restore_log: dryRun ? null : report };
};
const restores = () => posts(/^\/backups\/restore$/).map((c) => JSON.parse(c.data as string));
async function restoreWithoutRules(rules: number) {
  extra = (path) => (path === '/backups/restore' ? job(restores().slice(-1)[0].dry_run, rules) : undefined);
  const dialog = await restore();
  fireEvent.click(within(dialog).getByRole('switch', { name: 'Automation' }));
  expect(dialog).toHaveTextContent('Your current automation rules stay as they are.');
  fireEvent.change(within(dialog).getByPlaceholderText('Type to confirm destructive restore'), { target: { value: 'RESTORE' } });
  fireEvent.click(within(dialog).getByRole('button', { name: 'Restore now' }));
  return dialog;
}

it('Restore leaves the automation rules out when they are switched off', async () => {
  await restoreWithoutRules(0);
  expect((await screen.findAllByText('Restore completed')).length).toBeGreaterThan(0);
  expect(restores()).toMatchObject([{ dry_run: true, restore_automation: false }, { dry_run: false, restore_automation: false }]);
});

it('Restore stops before it writes on a server that restores the rules anyway', async () => {
  const dialog = await restoreWithoutRules(2);
  expect(await screen.findByText('Nothing was restored')).toBeInTheDocument();
  expect(dialog).toHaveTextContent('this server restores them anyway');
  expect(restores()).toMatchObject([{ dry_run: true, restore_automation: false }]);
  expect(screen.queryByText('Restore completed')).toBeNull();
});

it('Restore of a vault says that it brings credentials and accounts', async () => {
  state.backups = [row(true)];
  extra = (path) => (path.includes('/manifest') ? { ...manifest, contributors: [], requires_passphrase: true } : undefined);
  mount();
  fireEvent.click(within(await openRowMenu()).getByRole('menuitem', { name: 'Restore' }));
  const dialog = await screen.findByRole('dialog');
  expect(dialog).toHaveTextContent('restores the credentials and user accounts it holds');
  expect(dialog).not.toHaveTextContent('Secrets are not included.');
  expect(dialog).not.toHaveTextContent('User accounts are not restored');
});

it('Restore with no module selected cannot start, and says why', async () => {
  const dialog = await restore();
  fireEvent.click(within(dialog).getByRole('checkbox', { name: /Sites, devices and users/ }));
  expect(within(dialog).getByRole('button', { name: 'Preview changes' })).toBeDisabled();
  expect(dialog).toHaveTextContent('Select at least one module.');
});

const counts = (created: number, skipped: number) => ({ created, updated: 0, skipped, rejected_cross_org: 0 });
/** Opens the file dialog, picks a file and waits for the preview. */
async function importFile(summary: object, chosen: string | File, message = 'Import completed successfully') {
  extra = (path) => (path.startsWith('/backups/import')
    ? { success: true, message, metadata: { created_at: '2026-09-01T00:00:00Z', product_version: '27.01' }, would_import: summary, imported: summary } : undefined);
  let picker: HTMLInputElement | undefined;
  const click = HTMLInputElement.prototype.click;
  HTMLInputElement.prototype.click = function open() { picker = this as HTMLInputElement; };
  try {
    mount();
    fireEvent.click(await screen.findByRole('button', { name: 'Import config' }));
  } finally { HTMLInputElement.prototype.click = click; }
  await userEvent.upload(picker!, typeof chosen === 'string' ? new File(['{}'], chosen) : chosen);
  return screen.findByRole('dialog', { name: 'Import configuration' });
}

it('Import takes a snapshot, keeps existing items and says how many it skipped', async () => {
  const dialog = await importFile({ sites: counts(1, 2), devices: counts(3, 4) }, 'site.fsdn');
  expect(dialog).toHaveTextContent('Existing items are kept');
  expect(dialog).not.toHaveTextContent('may be overwritten');
  expect(dialog).toHaveTextContent('Devices3 new, 4 kept');
  expect(dialog).toHaveTextContent(formatDateTime(new Date('2026-09-01T00:00:00Z')));
  fireEvent.click(within(dialog).getByRole('button', { name: 'Import now' }));
  expect(await screen.findByText('4 items added. 6 existing items kept.')).toBeInTheDocument();
});

it('Import takes the file of Export too, and does not call what it leaves out kept', async () => {
  const devices = { ...counts(3, 4), rejected_deleted: 1, rejected_parent: 2, credentials_missing: 1 };
  const message = 'Dry run complete. Left out, because the record was deleted here: device sw-7.';
  const dialog = await importFile({ sites: counts(1, 2), devices }, 'freesdn_config.json', message);
  expect(dialog).toHaveTextContent('Devices3 new, 1 kept');
  expect(dialog).toHaveTextContent('3 items are left out: they, or the site or controller they belong to, were deleted here.');
  expect(dialog).toHaveTextContent(message);
  fireEvent.click(within(dialog).getByRole('button', { name: 'Import now' }));
  // The server's names are there after the import too.
  expect(await screen.findByText(/^4 items added\. 3 existing items kept\. 3 items are left out/)).toHaveTextContent(message);
});

it('a configuration over 50 MB goes out packed, and is not read into the page', async () => {
  const large = Object.defineProperty(new File(['{"a": 1}'], 'freesdn_config.json'), 'size', { value: 60_000_000 });
  const whole = vi.spyOn(large, 'arrayBuffer');
  const dialog = await importFile({ sites: counts(1, 2) }, large);
  expect(dialog).toHaveTextContent('freesdn_config.json.gz');
  expect(whole).not.toHaveBeenCalled();
});

it('the window of an import that gets no answer can be closed, and says what may have happened', async () => {
  const dialog = await importFile({ sites: counts(1, 2) }, 'site.fsdn');
  let left: { signal?: { aborted?: boolean } } | undefined;
  const answers = api.defaults.adapter as (config: object) => Promise<unknown>;
  api.defaults.adapter = ((config: { url?: string; signal?: AbortSignal }) => (config.url === '/backups/import'
    ? new Promise((_, reject) => { left = config; config.signal?.addEventListener('abort', () => reject(new CanceledError())); })
    : answers(config))) as never;
  fireEvent.click(within(dialog).getByRole('button', { name: 'Import now' }));
  await waitFor(() => expect(left).toBeDefined());
  expect(within(dialog).getByRole('button', { name: 'Importing…' })).toBeDisabled();
  fireEvent.click(within(dialog).getByRole('button', { name: 'Cancel' }));
  await waitFor(() => expect(screen.queryByRole('dialog', { name: 'Import configuration' })).toBeNull());
  expect(left!.signal!.aborted).toBe(true);
  expect(await screen.findByText(/the import may be done or not\. You can import the file again/)).toBeInTheDocument();
  // And another file can be chosen.
  await waitFor(() => expect(screen.getByRole('button', { name: 'Import config' })).toBeEnabled());
});

it('Import names the devices that come in without their controller', async () => {
  const message = 'Dry run complete. Without its controller, which does not serve the site here: device sw-9.';
  const dialog = await importFile({ devices: { ...counts(3, 0), controllers_missing: 1 } }, 'freesdn_config.json', message);
  expect(dialog).toHaveTextContent(message);
  expect(dialog).not.toHaveTextContent('left out');
});

it('Import says that a new account cannot sign in, and what to do', async () => {
  const dialog = await importFile({ users: counts(1, 0) }, 'site.fsdn');
  fireEvent.click(within(dialog).getByRole('button', { name: 'Import now' }));
  expect(await screen.findByText(/1 new account cannot sign in: it is disabled and has no password\. Delete it and create the user again\./)).toBeInTheDocument();
});

it('the page promises no move between installations', async () => {
  mount();
  await screen.findByRole('button', { name: 'Export config' });
  expect(document.body).not.toHaveTextContent('migrating config between instances');
  expect(document.body).toHaveTextContent('Import reads a configuration file of this organization');
});

it('pages through more backups than one answer holds, and History does not follow the filter', async () => {
  extra = (path) => {
    if (!path.startsWith('/backups?')) return undefined;
    const query = new URLSearchParams(path.split('?')[1]);
    if (query.get('status')) return { items: [], total: 0, pages: 0 };
    const page = Number(query.get('page') ?? 1);
    return { items: [{ ...row(false, `p${page}`), status: 'failed' }], total: 73, pages: 2 };
  };
  mount();
  await waitFor(() => expect(screen.getByRole('tab', { name: /Backups/ })).toHaveTextContent('73'));
  expect(screen.getByText('Page 1 of 2')).toBeInTheDocument();
  fireEvent.click(screen.getByRole('button', { name: 'Next' }));
  expect(await screen.findByRole('checkbox', { name: 'Select Owned archive p2' })).toBeInTheDocument();
});

it('comes back to the page it was on, and steps back when that page is gone', async () => {
  let pages = 2;
  extra = (path) => {
    if (!path.startsWith('/backups?')) return undefined;
    const page = Number(new URLSearchParams(path.split('?')[1]).get('page') ?? 1);
    return { items: page <= pages ? [{ ...row(false, `p${page}`), status: 'failed' }] : [], total: pages * 50, pages };
  };
  const first = mount();
  fireEvent.click(await screen.findByRole('button', { name: 'Next' }));
  await screen.findByRole('checkbox', { name: 'Select Owned archive p2' });
  first.unmount();
  const again = mount();
  expect(await screen.findByRole('checkbox', { name: 'Select Owned archive p2' })).toBeInTheDocument();
  again.unmount();
  // The backups of the second page were deleted: an empty page without a way back.
  pages = 1;
  mount();
  expect(await screen.findByRole('checkbox', { name: 'Select Owned archive p1' })).toBeInTheDocument();
});

it('History lists failed backups too', async () => {
  state.backups = [{ ...row(false), status: 'failed' }];
  mount('/backups/history');
  expect(await screen.findByText('Owned archive ' + backupId)).toBeInTheDocument();
  expect(screen.queryByText('No backup history')).not.toBeInTheDocument();
});

it('offers an organization administrator no restore or import, and a site administrator no change at all', async () => {
  useAuthStore.setState({ user: identity('org_admin') });
  const first = mount();
  const items = await openRowMenu();
  expect(within(items).getByRole('menuitem', { name: 'Restore' })).toHaveAttribute('aria-disabled', 'true');
  expect(within(items).getByRole('menuitem', { name: 'Delete' })).not.toHaveAttribute('aria-disabled', 'true');
  expect(screen.getByRole('button', { name: 'Import config', hidden: true })).toBeDisabled();
  expect(screen.getByRole('button', { name: 'Export config', hidden: true })).toBeEnabled();
  first.unmount();
  useAuthStore.setState({ user: identity('site_admin') });
  mount();
  expect(within(await openRowMenu()).getByRole('menuitem', { name: 'Delete' })).toHaveAttribute('aria-disabled', 'true');
  expect(screen.getByRole('button', { name: 'Export config', hidden: true })).toBeDisabled();
});

it('follows a backup that a schedule is making, with its numbers, until it has ended', async () => {
  const lists = () => state.requests.filter((c) => c.url?.startsWith('/backups?')).length;
  const stats = () => state.requests.filter((c) => c.url?.startsWith('/backups/stats?')).length;
  state.backups = [{ ...row(false), status: 'in_progress' }];
  mount();
  expect(await screen.findByText('In progress')).toBeInTheDocument();
  const before = stats();
  state.backups = [row(false)];
  await waitFor(() => expect(screen.queryByText('In progress')).not.toBeInTheDocument(), { timeout: 9_000 });
  await waitFor(() => expect(stats()).toBe(before + 1));
  const ended = lists();
  await new Promise((done) => { setTimeout(done, 5_500); });
  expect(lists()).toBe(ended);
}, 30_000);
