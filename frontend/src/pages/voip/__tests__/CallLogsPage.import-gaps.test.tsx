// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** An empty call history read the same for a PBX nobody called and for one whose calls are never imported. */
import { beforeEach, describe, expect, it } from 'vitest';
import { screen } from '@testing-library/react';
import { renderWithProviders } from '@/test-utils';
import CallLogsPage from '../CallLogsPage';
import { fakeApi } from './fakeApi';

let systems: unknown[] = [];
fakeApi(({ path }) => (path === '/voip/pbx' ? { items: systems, total: systems.length } : undefined));
beforeEach(() => { systems = []; });

const pbx = (name: string, cdr_sync?: unknown, is_active = true) => ({ id: name, name, pbx_type: 'freepbx', is_active, settings: cdr_sync === undefined ? {} : { cdr_sync } });
const notes = async () => (await screen.findAllByRole('note')).map((n) => n.textContent);

describe('the call history says what its imports left out', () => {
  it('names a PBX that gives no call records, one that failed and a day that was cut', async () => {
    systems = [
      pbx('Lobby', { status: 'unsupported', error: 'connected with a web session' }),
      pbx('Annex', { status: 'unsupported' }),
      pbx('HQ', { status: 'error', error: 'CDR sync failed (timeout)', read_through: '2026-12-20' }),
      pbx('Depot', { status: 'error', error: 'refused', read_through: null }),
      pbx('Call center', { status: 'partial', error: 'More than 25000 calls', truncated_days: ['2026-12-18', '2026-12-19'] }),
    ];
    renderWithProviders(<CallLogsPage />, { initialPath: '/voip/calls' });
    expect(await notes()).toEqual([
      'The calls on HQ are complete only up to Dec 20, 2026. The last import failed: CDR sync failed (timeout)',
      'No call records could be read from Depot: refused',
      'Call center had more calls than an import takes on Dec 18, 2026 and Dec 19, 2026. Some of them are missing here.',
      'Calls on Lobby and Annex are not in this list: the connection has no FreePBX Admin API (OAuth2) application, which gives the call records.',
    ]);
  });

  it('says nothing for a PBX whose import went well, that is switched off, or that was not imported yet', async () => {
    systems = [pbx('HQ', { status: 'ok', truncated_days: [] }), pbx('Old', { status: 'error', error: 'x' }, false), pbx('New')];
    renderWithProviders(<CallLogsPage />, { initialPath: '/voip/calls' });
    expect(await screen.findByText(/No call records stored/)).toBeInTheDocument();
    expect(screen.queryByRole('note')).toBeNull();
  });
});
