// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * RouterOS IP services read as RouterOS sends them: "true" / "false" disabled, a comma-separated address list or
 * none (any address), certificate "none" without TLS. Read only.
 */
import { describe, expect, it } from 'vitest';
import { screen, within } from '@testing-library/react';
import { MikroTikServicesCard } from '../MikroTikServicesCard';
import { renderWithProviders } from '@/test-utils';

const rows = [
  { '.id': '*0', name: 'telnet', port: '23', address: '', disabled: 'true' },
  { '.id': '*4', name: 'www-ssl', port: '443', address: '10.20.99.0/24,10.10.0.0/16', certificate: 'dc-edge-https', disabled: 'false' },
];

describe('MikroTikServicesCard', () => {
  it('shows state, allowed addresses and the certificate, with no controls', () => {
    renderWithProviders(<MikroTikServicesCard services={rows} loading={false} error={false} />);
    const telnet = screen.getByText('telnet').closest('tr') as HTMLElement;
    expect(within(telnet).getByText('Disabled')).toBeInTheDocument();
    expect(within(telnet).getByText('Any address')).toBeInTheDocument();
    const https = screen.getByText('www-ssl').closest('tr') as HTMLElement;
    expect(within(https).getByText('Enabled')).toBeInTheDocument();
    expect(within(https).getByText('10.20.99.0/24, 10.10.0.0/16')).toBeInTheDocument();
    expect(within(https).getByText('dc-edge-https')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /restart|stop|start/i })).not.toBeInTheDocument();
  });

  it('leaves out Certificate where no service has one', () => {
    renderWithProviders(<MikroTikServicesCard services={[{ name: 'ssh', port: '22', certificate: 'none', disabled: 'false' }]} loading={false} error={false} />);
    expect(screen.queryByText('Certificate')).not.toBeInTheDocument();
  });

  it('says the read failed instead of showing an empty list', () => {
    renderWithProviders(<MikroTikServicesCard services={[]} loading={false} error />);
    expect(screen.getByText('IP services are unavailable.')).toBeInTheDocument();
  });
});
