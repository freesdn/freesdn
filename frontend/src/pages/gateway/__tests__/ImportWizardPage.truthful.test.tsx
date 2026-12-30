// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The import wizard says what the session says (UI review 27.01, group gateway):
 *
 * - A session that imported nothing answers `verified` with `imported: []`; the page said "All canonical VLANs have
 *   been successfully distributed and verified".
 * - A session that could not be loaded left an empty page.
 * - A device the scan could not read was listed as "scan_error · VLAN undefined", beside "No VLANs discovered".
 * - Only choices that do what they say are offered, and one brain.
 */
import { AxiosError, type AxiosResponse, type InternalAxiosRequestConfig } from 'axios';
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { demoAxiosAdapter } from '@/demo/mockApi';
import { demoIds } from '@/demo/identity';
import { api } from '@/lib/api/client';
import { useAuthStore } from '@/stores/authStore';
import { renderWithProviders } from '@/test-utils';
import { signInAs } from '@/pages/voip/__tests__/viewOnly';
import ImportWizardPage from '../ImportWizardPage';

const SESSION = '99999999-1111-4111-8111-111111111111';
const FW = 'aaaaaaaa-1111-4111-8111-111111111111';
const AP = 'bbbbbbbb-1111-4111-8111-111111111111';
const device = (name: string) => ({ name, vendor: 'openwrt', host: '10.0.0.1', detected_version: '24.10', is_online: true });
const base = {
  id: SESSION, organization_id: demoIds.org, site_id: demoIds.hq, status: 'in_progress', current_step: 2,
  discovered_devices: { [FW]: device('HQ-EDGE-FW-01'), [AP]: device('HQ-ANNEX-GW-01') },
  role_assignments: {}, scan_results: {}, conflicts: [], reconciliation_decisions: {}, distribution_ids: [],
  verification_report: {}, initiated_by: null, created_at: '2026-12-20T10:00:00Z',
};
const ROLES = { assignments: [{ gateway_id: FW, role: 'brain' }, { gateway_id: AP, role: 'limb' }] };
const VLAN30 = { tag: 30, description: 'Guest', subnet: '10.30.0.0/24', gateway_ip: '10.30.0.1' };

const oldAdapter = api.defaults.adapter;
let session: Record<string, unknown> | null = null;
let posted: Array<{ path: string; body: { payload?: Record<string, unknown> } }> = [];
let cancelFails = false;
/** What the session is once this request has been answered; a string refuses the request (400) with it. */
let then: Record<string, { session: Record<string, unknown>; refused?: string }> = {};

beforeEach(() => {
  session = null;
  posted = [];
  cancelFails = false;
  then = {};
  api.defaults.adapter = async (config: InternalAxiosRequestConfig) => {
    const path = String(config.url);
    if (!/firewall\/import\//.test(path)) return (await demoAxiosAdapter(config)) as AxiosResponse;
    const fail = (status: number, detail: string) => {
      const response = { config, status, statusText: '', headers: {}, data: { detail } } as AxiosResponse;
      return new AxiosError('Request failed', 'ERR', config, null, response);
    };
    if (config.method === 'post') {
      posted.push({ path, body: config.data ? JSON.parse(String(config.data)) : {} });
      if (cancelFails && path.endsWith('/cancel')) throw fail(500, 'The session could not be saved');
      const next = then[path.split('/').pop() ?? ''];
      if (next) session = next.session;
      if (next?.refused) throw fail(400, next.refused);
    }
    if (!session) throw fail(404, 'Import session not found');
    return { config, status: 200, statusText: 'OK', headers: {}, data: session } as AxiosResponse;
  };
});
afterEach(() => {
  api.defaults.adapter = oldAdapter;
});

const open = (value: Record<string, unknown> | null) => {
  session = value;
  return renderWithProviders(<ImportWizardPage />, {
    initialPath: `/firewall/orchestration/import/${SESSION}`,
    routePath: '/firewall/orchestration/import/:sessionId',
  });
};
const finished = (report: Record<string, unknown>, more: Record<string, unknown> = {}) => ({
  ...base, current_step: 6, status: 'completed', role_assignments: ROLES, verification_report: report, ...more,
});

describe('the last page', () => {
  it('says nothing was imported when nothing was', async () => {
    open(finished({ status: 'verified', imported: [], mismatches: [] }));
    expect(await screen.findByText('Nothing was imported')).toBeInTheDocument();
    expect(screen.queryByText('Import verified')).not.toBeInTheDocument();
    expect(screen.queryByText(/successfully distributed/)).not.toBeInTheDocument();
  });

  it('takes "nothing to verify" as nothing imported, not as a mismatch', async () => {
    open(finished({ status: 'nothing_to_verify', mismatches: [] }, { distribution_ids: ['a'] }));
    expect(await screen.findByText('Nothing was imported')).toBeInTheDocument();
    expect(screen.queryByText('Import complete with mismatches')).not.toBeInTheDocument();
  });

  it('names the VLANs of a verified import, and the runs that already ran', async () => {
    open(finished({ status: 'verified', imported: [30, 40], mismatches: [] }, { distribution_ids: ['a', 'b'] }));
    expect(await screen.findByText('Import verified')).toBeInTheDocument();
    expect(screen.getByText(/VLAN 30, 40/)).toBeInTheDocument();
    expect(screen.getByText(/2 distributions ran/)).toBeInTheDocument();
    expect(screen.queryByText(/queued/)).not.toBeInTheDocument();
  });

  it('says the brain could not be read back, not "VLAN"', async () => {
    open(finished({
      status: 'mismatches_found', imported: [30],
      mismatches: [{ vlan_tag: null, type: 'verify_failed', issue: "The brain's VLANs could not be read back." }],
    }));
    expect(await screen.findByText('Import complete with mismatches')).toBeInTheDocument();
    expect(screen.getByText('Brain not read back')).toBeInTheDocument();
    expect(screen.queryByText('VLAN', { exact: true })).not.toBeInTheDocument();
  });

  // The report of an import that an error stopped (E1543): its row has no VLAN either, and was called "Brain not read back".
  it('says that the import stopped half way, which VLANs it did import and which it left', async () => {
    open(finished({
      status: 'mismatches_found', imported: [30],
      mismatches: [
        { vlan_tag: null, type: 'stopped', issue: 'The import stopped after VLAN 30 (TimeoutError). Whether that one reached every device is on the VLAN page.' },
        { vlan_tag: 40, type: 'not_applied', issue: 'Not applied: the import stopped before that. Start a new one for it.' },
      ],
    }, { distribution_ids: ['a'] }));
    expect(await screen.findByText('The import stopped half way')).toBeInTheDocument();
    expect(screen.getByText(/What was imported before that stays: VLAN 30$/)).toBeInTheDocument();
    expect(screen.queryByText('Import complete with mismatches')).not.toBeInTheDocument();
    expect(screen.queryByText('Brain not read back')).not.toBeInTheDocument();
    expect(screen.getByText('Import stopped')).toBeInTheDocument();
    expect(screen.getByText('VLAN 40')).toBeInTheDocument();
  });
});

it('names the device whose DHCP could not be checked, in words of its own', async () => {
  open({
    ...base, current_step: 4, role_assignments: ROLES, scan_results: { brain_vlans: [VLAN30] },
    conflicts: [{ type: 'dhcp_not_checked', vlan_id: 30, vlan_tag: 30, limb: AP, message: 'Could not check whether HQ-ANNEX-GW-01 hands out DHCP on VLAN 30 as well as the brain: timeout. Look there before you import it' }],
  });
  expect(await screen.findByText('VLAN 30: DHCP on HQ-ANNEX-GW-01 was not checked')).toBeInTheDocument();
});

describe('a session that cannot be loaded', () => {
  it('says why, with a retry and a way back', async () => {
    const user = userEvent.setup();
    open(null);
    expect(await screen.findByText('Import session not found')).toBeInTheDocument();
    expect(screen.getByRole('link', { name: /Back to gateway/i })).toHaveAttribute('href', '/firewall/orchestration');
    session = finished({ status: 'verified', imported: [30], mismatches: [] });
    await user.click(screen.getByRole('button', { name: /Try again|Retry/ }));
    expect(await screen.findByText('Import verified')).toBeInTheDocument();
  });
});

describe('the reconcile step', () => {
  const reconcile = (more: Record<string, unknown>) => ({ ...base, current_step: 4, role_assignments: ROLES, ...more });

  it('names the device the scan could not read', async () => {
    open(reconcile({
      scan_results: { brain_vlans: [VLAN30] },
      conflicts: [
        { type: 'scan_error', device_id: AP, error: 'VLANs could not be read' },
        { type: 'double_dhcp', vlan_id: 30, vlan_tag: 30, brain: 'brain', limb: AP, message: 'VLAN 30 has DHCP on both brain and limb' },
      ],
    }));
    expect(await screen.findByText('HQ-ANNEX-GW-01 was not read completely')).toBeInTheDocument();
    expect(screen.getByText('VLANs could not be read')).toBeInTheDocument();
    expect(screen.getByText(/VLAN 30 may have two DHCP servers/)).toBeInTheDocument();
    expect(screen.queryByText(/scan_error|double_dhcp/)).not.toBeInTheDocument();
  });

  it('says which of two VLANs with one tag it takes', async () => {
    open(reconcile({
      scan_results: { brain_vlans: [VLAN30] },
      conflicts: [{
        type: 'duplicate_tag', vlan_id: 30, vlan_tag: 30, device_id: FW,
        message: 'VLAN 30 is on the brain more than once: FreeSDN takes the one on igb1.30, not the one on igb2.30',
      }],
    }));
    expect(await screen.findByText('VLAN 30 is on the brain more than once')).toBeInTheDocument();
    expect(screen.getByText('FreeSDN takes the one on igb1.30, not the one on igb2.30')).toBeInTheDocument();
  });

  it('does not say the brain has no VLANs when it could not be read', async () => {
    open(reconcile({
      scan_results: { brain_vlans: [] },
      conflicts: [{ type: 'scan_error', device_id: FW, error: 'Device scan failed (ConnectTimeout)' }],
    }));
    expect(await screen.findByText('HQ-EDGE-FW-01 was not read completely')).toBeInTheDocument();
    expect(screen.queryByText('No VLANs discovered on the brain device.')).not.toBeInTheDocument();
    expect(screen.getByText(/The VLANs of HQ-EDGE-FW-01 could not be read/)).toBeInTheDocument();
  });

  it('still says so when the brain was read and has none', async () => {
    open(reconcile({
      scan_results: { brain_vlans: [] },
      conflicts: [{ type: 'scan_error', device_id: FW, error: 'DHCP leases could not be read' }],
    }));
    expect(await screen.findByText('No VLANs discovered on the brain device.')).toBeInTheDocument();
  });

  it('offers Import and Ignore, the two choices that do what they say', async () => {
    const user = userEvent.setup();
    open(reconcile({ scan_results: { brain_vlans: [VLAN30] } }));
    await user.click(await screen.findByRole('combobox', { name: /decision/i }));
    const options = (await screen.findAllByRole('option')).map((o) => o.textContent);
    expect(options).toEqual(['Import', 'Ignore']);
    await user.click(screen.getByRole('option', { name: 'Ignore' }));
    await user.click(screen.getByRole('button', { name: /Apply & verify/ }));
    await waitFor(() => expect(posted).toHaveLength(1));
    expect(posted[0].body.payload).toEqual({ decisions: { 'vlan:30': 'ignore' } });
  });
});

describe('the roles step', () => {
  it('takes one brain, not two', async () => {
    const user = userEvent.setup();
    open(base);
    const pickers = await screen.findAllByRole('combobox', { name: /role/i });
    const scan = screen.getByRole('button', { name: /Scan devices/ });
    expect(scan).toBeEnabled();
    await user.click(pickers[1]);
    await user.click(await screen.findByRole('option', { name: 'Brain' }));
    expect(scan).toBeDisabled();
    expect(screen.getByText('Only one device can be the brain. Set the others to limb.')).toBeInTheDocument();
  });
});

describe('a cancelled session', () => {
  it('says the roles stay saved when they were', async () => {
    open({ ...base, status: 'cancelled', current_step: 4, role_assignments: ROLES });
    expect(await screen.findByText('Import cancelled')).toBeInTheDocument();
    expect(screen.getByText(/device roles you assigned stay saved/)).toBeInTheDocument();
    expect(screen.queryByText(/No changes were made/)).not.toBeInTheDocument();
  });

  it('says nothing was saved before the roles step', async () => {
    open({ ...base, status: 'cancelled' });
    expect(await screen.findByText(/No changes were made/)).toBeInTheDocument();
    expect(screen.queryByText(/stay saved/)).not.toBeInTheDocument();
  });

  // The server ends a run that was cancelled with what it did until then (import_service.submit_reconciliation).
  const STOPPED = {
    ...base, status: 'cancelled', current_step: 5, role_assignments: ROLES, distribution_ids: ['a'],
    reconciliation_decisions: { 'vlan:30': 'import', 'vlan:40': 'import' },
    verification_report: {
      status: 'mismatches_found', imported: [30],
      mismatches: [{ vlan_tag: 40, type: 'not_applied', issue: 'Not applied: the import was cancelled before that.' }],
    },
  };

  it('names what a run had imported before it was cancelled', async () => {
    open(STOPPED);
    expect(await screen.findByText('Import cancelled')).toBeInTheDocument();
    expect(screen.getByText(/What was imported before that stays: VLAN 30/)).toBeInTheDocument();
    expect(screen.getByText('Not applied: the import was cancelled before that.')).toBeInTheDocument();
    expect(screen.getByText(/1 distribution ran/)).toBeInTheDocument();
    expect(screen.queryByText(/Nothing was imported/)).not.toBeInTheDocument();
  });

  it('does not say nothing was imported while the cancelled run has no report', async () => {
    open({ ...STOPPED, distribution_ids: [], verification_report: {} });
    expect(await screen.findByText('Import cancelled')).toBeInTheDocument();
    expect(screen.getByText(/VLANs imported or sent before that stay/)).toBeInTheDocument();
    expect(screen.queryByText(/Nothing was imported/)).not.toBeInTheDocument();
  });

  it('stays to show it when the run is cancelled here', async () => {
    then = { cancel: { session: STOPPED } };
    const user = userEvent.setup();
    open({ ...STOPPED, status: 'in_progress', distribution_ids: [], verification_report: {} });
    await user.click((await screen.findAllByRole('button', { name: /Cancel/ }))[0]);
    await user.click(within(await screen.findByRole('dialog')).getByRole('button', { name: 'Cancel import' }));
    expect(await screen.findByText(/What was imported before that stays: VLAN 30/)).toBeInTheDocument();
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
  });

  it('is shown as such when a step is refused because of it', async () => {
    then = { step: { session: { ...base, status: 'cancelled' }, refused: 'This import is cancelled: start a new one' } };
    const user = userEvent.setup();
    open(base);
    await user.click(await screen.findByRole('button', { name: /Scan devices/ }));
    expect(await screen.findByText('This import is cancelled: start a new one')).toBeInTheDocument();
    expect(await screen.findByText('Import cancelled')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /Scan devices/ })).not.toBeInTheDocument();
  });

  it('is not offered any more once the import is over', async () => {
    then = { cancel: { session: finished({ status: 'verified', imported: [30], mismatches: [] }), refused: 'This import is completed: there is nothing to cancel' } };
    const user = userEvent.setup();
    open(base);
    await user.click((await screen.findAllByRole('button', { name: /Cancel/ }))[0]);
    await user.click(within(await screen.findByRole('dialog')).getByRole('button', { name: 'Cancel import' }));
    expect(await screen.findByText('Import verified')).toBeInTheDocument();
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
  });

  it('says a cancel that failed did not happen', async () => {
    cancelFails = true;
    const user = userEvent.setup();
    open(base);
    await user.click((await screen.findAllByRole('button', { name: /Cancel/ }))[0]);
    await user.click(within(await screen.findByRole('dialog')).getByRole('button', { name: 'Cancel import' }));
    expect(await screen.findByText('The session could not be saved')).toBeInTheDocument();
  });
});

describe('importing a VLAN', () => {
  const oldAuth = useAuthStore.getState();
  afterEach(() => useAuthStore.setState(oldAuth));
  const NOTE = /takes the permission to distribute VLANs/;
  const stepFour = () => open({
    ...base, current_step: 4, role_assignments: ROLES, scan_results: { brain_vlans: [VLAN30] }, reconciliation_decisions: {},
  });

  // The server refuses the step before anything is stored; the button led to that refusal.
  it('takes the permission to distribute, and says so; ignoring every VLAN does not', async () => {
    signInAs('site_admin', ['gateway.view', 'gateway.import']);
    const user = userEvent.setup();
    stepFour();
    expect(await screen.findByText(NOTE)).toBeInTheDocument();
    const apply = screen.getByRole('button', { name: /apply/i });
    expect(apply).toBeDisabled();
    await user.click(screen.getByRole('combobox', { name: /decision/i }));
    await user.click(await screen.findByRole('option', { name: 'Ignore' }));
    expect(screen.queryByText(NOTE)).not.toBeInTheDocument();
    expect(apply).toBeEnabled();
  });

  it('is open to who may distribute', async () => {
    signInAs('org_admin', ['gateway.view', 'gateway.import', 'gateway.distribute']);
    stepFour();
    expect(await screen.findByRole('button', { name: /apply/i })).toBeEnabled();
    expect(screen.queryByText(NOTE)).not.toBeInTheDocument();
  });
});
