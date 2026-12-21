// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The aliases table reads each vendor's entries. OpenWrt sends an address set's `entries` and `family` and no
 * type: the table showed it with an empty Content and a column of "-" for Type. Addresses are documentation ranges.
 */
import { describe, expect, it, vi } from 'vitest';
import { screen, within } from '@testing-library/react';

import { GatewayAliasesTab } from '../GatewayAliasesTab';
import { aliasEntries, aliasFamilyLabel } from '../aliasEntries';
import { renderWithProviders } from '@/test-utils';

function renderTab(aliases: Record<string, unknown>[], vendor?: string) {
  return renderWithProviders(
    <GatewayAliasesTab aliases={aliases} aliasesLoading={false} vendor={vendor}
      onAddAlias={vi.fn()} onEditAlias={vi.fn()} onDeleteAlias={vi.fn()} />,
  );
}

describe('GatewayAliasesTab', () => {
  it('shows an OpenWrt set by its entries and family, without an empty Type column', () => {
    renderTab([
      { id: 'cfg01', name: 'lab_hosts', family: 'ipv4', entries: ['192.0.2.10', '192.0.2.11'], enabled: true },
      { id: 'cfg02', name: 'lab_v6', family: 'ipv6', entries: ['2001:db8::/64'], enabled: true },
    ], 'openwrt');
    const row = screen.getByText('lab_hosts').closest('tr') as HTMLElement;
    expect(within(row).getByText('192.0.2.10, 192.0.2.11')).toBeInTheDocument();
    expect(within(row).getByText('IPv4')).toBeInTheDocument();
    expect(within(screen.getByText('lab_v6').closest('tr') as HTMLElement).getByText('IPv6')).toBeInTheDocument();
    expect(screen.queryByRole('columnheader', { name: 'Type' })).not.toBeInTheDocument();
    expect(screen.getByText(/address sets/)).toBeInTheDocument();
  });

  it('keeps the OPNsense type and leaves out Family', () => {
    renderTab([{ uuid: 'a-1', name: 'lab_nets', alias_type: 'network', content: ['192.0.2.0/24'], enabled: '1' }]);
    // Named in words since every OPNsense type has a label (aliasTypes.ts).
    expect(screen.getByText('Network(s)')).toBeInTheDocument();
    expect(screen.getByText('192.0.2.0/24')).toBeInTheDocument();
    expect(screen.queryByRole('columnheader', { name: 'Family' })).not.toBeInTheDocument();
  });
});

describe('aliasEntries', () => {
  it('reads content, entries or members, as a list or a comma-separated string', () => {
    expect(aliasEntries({ content: '192.0.2.1, 192.0.2.2' })).toEqual(['192.0.2.1', '192.0.2.2']);
    expect(aliasEntries({ entries: ['198.51.100.0/24'] })).toEqual(['198.51.100.0/24']);
    expect(aliasEntries({ members: ['10.0.0.1', ''] })).toEqual(['10.0.0.1']);
    expect(aliasEntries(null)).toEqual([]);
  });

  it('names the family', () => {
    expect(aliasFamilyLabel('ipv4')).toBe('IPv4');
    expect(aliasFamilyLabel('ipv6')).toBe('IPv6');
    expect(aliasFamilyLabel('')).toBeNull();
  });
});
