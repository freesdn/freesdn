// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * A sweep of adapter rows against the gateway tabs' columns found columns that read keys no adapter sends, so they
 * showed "-" on every real row: IDS alert source, destination and signature (OPNsense sends NormalizedIDSAlert's
 * source_ip / destination_ip / alert_msg; the demo used Suricata's names, which hid it), bridge description
 * (OPNsense: `description`), bridge id and link-local (sent by no adapter), the pfSense port forward target port
 * (`local_port`), the pfSense IPsec phase 2 proposal (not sent yet) and the pfSense DNS override FQDN (`host`).
 */
import { render, screen, within } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { GatewayIdsTab, type GatewayIdsTabProps } from '../GatewayIdsTab';
import { GatewayNatTab, type GatewayNatTabProps } from '../GatewayNatTab';

vi.mock('react-i18next', () => ({ useTranslation: () => ({ t: (key: string) => key }) }));
vi.mock('../useGatewayNotSupported', () => ({
  useGatewayNotSupported: () => () => undefined,
  useGatewayReadNotice: () => () => undefined,
  useGatewayTableEmpty: () => () => <p>none</p>,
}));

const row = (text: string) => within(screen.getByText(text).closest('tr')!);

describe('gateway columns read the keys the adapters send', () => {
  it('IDS alerts: NormalizedIDSAlert source, destination and message', () => {
    render(
      <GatewayIdsTab
        {...({ idsStatusData: null, idsSettings: {}, idsAlertsLoading: false, idsRulesetsData: undefined, idsRulesData: undefined,
          idsRulesLoading: false, crowdsecData: null, crowdsecLoading: false } as unknown as GatewayIdsTabProps)}
        idsAlerts={[
          { uuid: 'a', timestamp: '', severity: 'critical', alert_msg: 'ET SCAN Potential SSH Scan', source_ip: '198.51.100.41', source_port: 40122, destination_ip: '203.0.113.10', destination_port: 22, action: 'allowed' },
          { uuid: 'b', timestamp: '', severity: 'low', alert_msg: 'ICMP sweep', source_ip: '198.51.100.9', source_port: null, destination_ip: '203.0.113.10', destination_port: null, action: 'blocked' },
        ]}
      />,
    );
    const ssh = row('ET SCAN Potential SSH Scan');
    expect(ssh.getByText('198.51.100.41:40122')).toBeInTheDocument();
    expect(ssh.getByText('203.0.113.10:22')).toBeInTheDocument();
    const icmp = row('ICMP sweep');
    expect(icmp.getByText('198.51.100.9')).toBeInTheDocument();
    expect(icmp.getByText('203.0.113.10')).toBeInTheDocument();
  });

  it('port forwards: the pfSense target port is local_port, and no port leaves no colon', () => {
    render(
      <GatewayNatTab
        {...({ natRules: [], natLoading: false, portFwdLoading: false, oneToOneNatData: undefined, oneToOneNatLoading: false,
          onAddPortForward: vi.fn(), onEditPortForward: vi.fn(), onDeletePortForward: vi.fn() } as unknown as GatewayNatTabProps)}
        portForwards={[
          { interface: 'wan', protocol: 'tcp', destination_port: '8443', target: '10.10.0.41', local_port: '443', descr: 'pf web', description: 'pf web' },
          { interface: 'wan', protocol: 'tcp', destination_port: '25', target: '10.10.0.25', description: 'pf mail' },
        ]}
      />,
    );
    expect(row('pf web').getByText('10.10.0.41:443')).toBeInTheDocument();
    expect(row('pf mail').getByText('10.10.0.25')).toBeInTheDocument();
  });
});
