// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * OPNsense's firmware changelogs (`changelog` of core/firmware/info, 419459b89) show on its System tab: version and
 * date by name, any other key as the firewall names it. The list is empty until the firewall has fetched its
 * changelogs, and the card says that. Other vendors have no such read and no card.
 */
import { describe, expect, it, vi } from 'vitest';
import { screen } from '@testing-library/react';

import { GatewaySystemTab, type GatewaySystemTabProps } from '../GatewaySystemTab';
import { renderWithProviders } from '@/test-utils';

function renderSystem(extra: Partial<GatewaySystemTabProps>) {
  const props: GatewaySystemTabProps = {
    gatewayId: 'gw-1', packagesData: null, packagesLoading: false, pluginsData: null, cronData: null, cronLoading: false,
    trustData: null, trustLoading: false, trustError: false, onRetryTrust: vi.fn(),
    acmeData: null, acmeLoading: false, acmeError: false, onRetryAcme: vi.fn(), syslogData: null, syslogLoading: false,
    haStatusData: null, haStatusLoading: false, certExpiryData: null, certExpiryLoading: false, certExpiryError: false,
    onRetryCertificateExpiry: vi.fn(), onCheckUpdates: vi.fn(), onDownloadConfig: vi.fn(), onHaltGateway: vi.fn(),
    ...extra,
  };
  return renderWithProviders(<GatewaySystemTab {...props} />);
}

describe('GatewaySystemTab firmware changelogs', () => {
  it('lists the versions the firewall has fetched', () => {
    renderSystem({
      showChangelog: true,
      changelogData: { data: { gateway_id: 'gw-1', vendor: 'opnsense', changelog: { changelog: [{ version: '24.7.8', date: '2024-11-06', series: '24.7' }] } } },
    });
    expect(screen.getByText('Firmware changelogs')).toBeInTheDocument();
    expect(screen.getAllByRole('columnheader').map((h) => h.textContent)).toEqual(['Version', 'Date', 'series']);
    expect(screen.getByText('24.7.8')).toBeInTheDocument();
  });

  it('says none were downloaded yet when the list is empty', () => {
    renderSystem({ showChangelog: true, changelogData: { data: { changelog: { changelog: [] } } } });
    expect(screen.getByText(/None downloaded yet/)).toBeInTheDocument();
  });

  it('has no card for a gateway without the read', () => {
    renderSystem({});
    expect(screen.queryByText('Firmware changelogs')).not.toBeInTheDocument();
  });
});
