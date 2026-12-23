// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * SORT E99: a PBX sync section whose read failed replaced its list with [] and the error was lost. The backend now
 * keeps the last good list and reports `section_errors` on GET /voip/pbx/{id}/config; the config tab names each
 * section and its error.
 */
import { screen, within } from '@testing-library/react';
import { expect, it } from 'vitest';
import { renderWithProviders } from '@/test-utils';
import { PBXConfigTab } from '../pbx-tabs/PBXConfigTab';

const base = { extensions: [{ id: 'e1' }], trunks: [{ id: 't1' }, { id: 't2' }], synced_at: '2026-12-21T10:00:00Z' };

it('names each section whose last read failed and keeps its list', () => {
  renderWithProviders(
    <PBXConfigTab
      fullConfig={{ ...base, section_errors: { trunks: 'GraphQL request timed out', time_conditions: 'HTTP 502' } }}
      configLoading={false}
      isSyncing={false}
      onSync={() => undefined}
    />,
  );
  const notice = screen.getByRole('region', { name: '2 sections could not be read on the last sync' });
  expect(notice).toHaveTextContent('Each keeps the list from its last good read.');
  expect(within(notice).getByText('Trunks')).toBeInTheDocument();
  expect(within(notice).getByText('GraphQL request timed out')).toBeInTheDocument();
  expect(within(notice).getByText('Time conditions')).toBeInTheDocument();
  expect(within(notice).getByText('HTTP 502')).toBeInTheDocument();
  expect(screen.getByText('2')).toBeInTheDocument();
});

it('shows nothing when every section read, or the reply has no section_errors', () => {
  const { unmount } = renderWithProviders(
    <PBXConfigTab fullConfig={{ ...base, section_errors: {} }} configLoading={false} isSyncing={false} onSync={() => undefined} />,
  );
  expect(screen.queryByRole('region', { name: /could not be read/ })).toBeNull();
  unmount();
  renderWithProviders(<PBXConfigTab fullConfig={base} configLoading={false} isSyncing={false} onSync={() => undefined} />);
  expect(screen.queryByRole('region', { name: /could not be read/ })).toBeNull();
});

it('says 0 only for a list that a sync read and found empty', () => {
  const props = { configLoading: false, isSyncing: false, onSync: () => undefined };
  const lists = { ...base, contacts: [], time_conditions: [] };
  const tile = (label: string) => screen.getAllByText(label).map((el) => el.previousElementSibling?.textContent).find(Boolean);
  const { unmount } = renderWithProviders(<PBXConfigTab {...props} fullConfig={{ ...lists, section_errors: { time_conditions: 'HTTP 502' } }} />);
  expect(tile('Contacts')).toBe('0');
  expect(tile('Trunks')).toBe('2');
  expect(tile('Time conditions')).toBe('-');
  expect(tile('Modules')).toBe('-');
  unmount();
  renderWithProviders(<PBXConfigTab {...props} fullConfig={{ ...lists, synced_at: null }} />);
  expect(tile('Contacts')).toBe('-');
});
