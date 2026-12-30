// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The call history, template, PBX, voicemail and VoIP tables, until 2026-12-21: a read that failed showed "0 calls"
 * and an empty table ("No call records yet", "Create first template") under a general "could not be loaded" line. The
 * table now carries the server's reason with a retry, and the counts read "-".
 */
import { screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it } from 'vitest';
import { renderWithProviders } from '@/test-utils';
import CallLogsPage from '../CallLogsPage';
import FleetDashboardPage from '../FleetDashboardPage';
import PBXPage from '../PBXPage';
import PhonesListPage from '../PhonesListPage';
import TemplatesPage from '../TemplatesPage';
import VoicemailPage from '../VoicemailPage';
import { failWith, fakeApi } from './fakeApi';

const { sent } = fakeApi(({ path }) => {
  if (['/voip/call-logs', '/voip/templates', '/voip/pbx', '/voip/phones', '/voip/fleet/dashboard'].includes(path)) throw failWith(502, 'The database did not answer.');
  return undefined;
});
const reason = () => screen.findByText('The database did not answer.', undefined, { timeout: 8000 });

describe('a list whose read failed', () => {
  it.each([
    ['the call history', () => <CallLogsPage />, '/voip/calls', ['No call records found', /^0/]],
    ['the templates', () => <TemplatesPage />, '/voip/templates', ['Create first template', /^0/]],
    ['the PBX systems', () => <PBXPage />, '/voip/pbx', ['No PBX systems connected', 'Needs attention', /^0/]],
    ['the phones', () => <PhonesListPage />, '/voip/phones', ['No phones found', /^0/]],
    ['the phone fleet', () => <FleetDashboardPage />, '/voip', [/^0/]],
    ['the mailboxes', () => <VoicemailPage />, '/voip/voicemail', [/^No (mailboxes|PBX)/, /^0/]],
  ] as const)('%s shows the reason with a retry, not an empty list or 0', async (_name, page, path, wrong) => {
    const user = userEvent.setup();
    renderWithProviders(page(), { initialPath: path });
    expect(await reason()).toBeInTheDocument();
    for (const text of wrong) expect(screen.queryByText(text)).not.toBeInTheDocument();
    const before = sent.length;
    await user.click(screen.getAllByRole('button', { name: /Try again|Retry/ })[0]);
    await waitFor(() => expect(sent.length).toBeGreaterThan(before));
  }, 15000);
});
