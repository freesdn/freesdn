// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The trust tables read what the adapters send: key_type / key_size, in_use as OPNsense's string, a CA by caref; a
 * column no row reports (pfSense certificates carry no key or in-use) is left out instead of filled with "-".
 */
import { describe, expect, it, vi } from 'vitest';
import { screen, within } from '@testing-library/react';

import { GatewaySystemTab, type GatewaySystemTabProps } from '../GatewaySystemTab';
import { renderWithProviders } from '@/test-utils';

function renderTrust(trust: Record<string, unknown[]>) {
  const props: GatewaySystemTabProps = {
    gatewayId: 'gw-1', packagesData: null, packagesLoading: false, pluginsData: null, cronData: null, cronLoading: false,
    trustData: { data: { gateway_id: 'gw-1', trust: { ...trust, cert_count: trust.certificates.length, ca_count: trust.certificate_authorities.length, crl_count: 0, crls: [] } } },
    trustLoading: false, trustError: false, onRetryTrust: vi.fn(),
    acmeData: null, acmeLoading: false, acmeError: false, onRetryAcme: vi.fn(), syslogData: null, syslogLoading: false,
    haStatusData: null, haStatusLoading: false, certExpiryData: null, certExpiryLoading: false, certExpiryError: false,
    onRetryCertificateExpiry: vi.fn(), onCheckUpdates: vi.fn(), onDownloadConfig: vi.fn(), onHaltGateway: vi.fn(),
  };
  return renderWithProviders(<GatewaySystemTab {...props} />);
}

describe('GatewaySystemTab trust tables', () => {
  it('shows OPNsense keys, in-use strings and the CA by name', () => {
    renderTrust({
      certificates: [
        { uuid: 'c1', refid: 'r1', descr: 'gui.example.test', type: 'server', caref: 'ca1', key_type: 'RSA', key_size: 2048, in_use: '1' },
        { uuid: 'c2', refid: 'r2', descr: 'old.example.test', type: 'server', caref: 'ca1', key_type: 'ECDSA', key_size: 256, in_use: '0' },
      ],
      certificate_authorities: [{ uuid: 'a1', refid: 'ca1', descr: 'Lab CA', dn_commonname: 'Lab CA', key_type: 'RSA', key_size: 4096, in_use: '1' }],
    });
    const gui = screen.getByText('gui.example.test').closest('tr') as HTMLElement;
    expect(within(gui).getByText('Lab CA')).toBeInTheDocument();
    expect(within(gui).getByText('RSA 2048')).toBeInTheDocument();
    expect(within(gui).getByText('Yes')).toBeInTheDocument();
    const old = screen.getByText('old.example.test').closest('tr') as HTMLElement;
    expect(within(old).getByText('No')).toBeInTheDocument();
    expect(screen.getByText('RSA 4096')).toBeInTheDocument();
  });

  it('shows the end of an OPNsense certificate as a date: it comes as epoch seconds', () => {
    const cert = { type: 'server', caref: '', key_type: 'RSA', key_size: 2048, in_use: '0' };
    renderTrust({
      certificates: [
        { ...cert, uuid: 'c1', refid: 'r1', descr: 'text.example.test', valid_to: '1830736076' },
        { ...cert, uuid: 'c2', refid: 'r2', descr: 'number.example.test', valid_to: 1830736076 },
        { ...cert, uuid: 'c3', refid: 'r3', descr: 'words.example.test', valid_to: 'unlimited' },
      ],
      certificate_authorities: [],
    });
    const row = (name: string) => screen.getByText(name).closest('tr') as HTMLElement;
    for (const name of ['text.example.test', 'number.example.test']) {
      expect(row(name).textContent).toContain('2028');
      expect(row(name).textContent).not.toContain('1830736076');
    }
    expect(within(row('words.example.test')).getByText('unlimited')).toBeInTheDocument();
  });

  it('leaves out the key and in-use columns where pfSense reports neither', () => {
    renderTrust({
      certificates: [{ uuid: 'p1', refid: 'p1', descr: 'webConfigurator default', type: 'server', caref: '', valid_from: '2026-01-15 10:22:04', valid_to: '2027-02-17 10:22:04' }],
      certificate_authorities: [],
    });
    const table = screen.getByText('webConfigurator default').closest('table') as HTMLElement;
    expect(within(table).queryByText('Key')).not.toBeInTheDocument();
    expect(within(table).queryByText('In use')).not.toBeInTheDocument();
    expect(within(table).getByText('Expires')).toBeInTheDocument();
  });
});
