import { render, screen } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { GatewayDiagnosticsTab } from '../GatewayDiagnosticsTab';

vi.mock('react-i18next', () => ({
  useTranslation: () => ({
    t: (key: string, opts?: Record<string, unknown>) =>
      opts && 'shown' in opts ? `${key}:${String(opts.shown)}/${String(opts.total)}` : opts && 'total' in opts ? `${key}:${String(opts.total)}` : opts && 'address' in opts ? `${key}:${String(opts.address)}` : key,
  }),
}));
vi.mock('../useGatewayNotSupported', () => ({ useGatewayReadNotice: () => () => undefined, useGatewayTableEmpty: () => () => 'returned none' }));

const idle = { isPending: false, mutate: vi.fn() };
const row = { protocol: 'tcp', source: '10.20.0.31:51544', destination: '198.51.100.40:443', state: 'ESTABLISHED', direction: 'out', bytes: 1 };
function show(data: Record<string, unknown>) {
  return render(
    <GatewayDiagnosticsTab ping={idle} traceroute={idle} dnsLookup={idle} connectionsData={{ data }} connectionsLoading={false} />,
  );
}

describe('gateway diagnostics state table', () => {
  it('says the list was cut when the read stopped at its row limit', () => {
    show({ connections: [row, row], count: 51234, truncated: true });
    expect(screen.getByRole('status')).toHaveTextContent('GatewayDiagnosticsTab.connections.truncated:2/51,234');
  });

  it.each([false, undefined, 'true'])('shows no cut note when truncated is %s', (truncated) => {
    show({ connections: [row], count: 1, truncated });
    expect(screen.queryByText(/connections\.truncated/)).not.toBeInTheDocument();
  });

  // An OpenWrt login without the right to read the list still gets the number (live_reads.connections).
  it('does not call the list empty when the gateway gave only the number of connections', () => {
    show({ connections: [], count: 1812, truncated: true });
    expect(screen.getByText('GatewayDiagnosticsTab.connections.notListed:1,812')).toBeInTheDocument();
    expect(screen.queryByText(/connections\.truncated/)).toBeNull();
    expect(screen.queryByText('returned none')).toBeNull();
  });

  it('says the gateway returned none when there are none', () => {
    show({ connections: [], count: 0, truncated: false });
    expect(screen.getByText('returned none')).toBeInTheDocument();
  });
});

// 419459b89: OPNsense 26.x reads its states through query_states, with NAT, the rule and an age beside pfSense's fields.
describe('gateway diagnostics state columns', () => {
  const headers = () => screen.getAllByRole('columnheader').map((h) => h.textContent);
  it("shows OPNsense's NAT under the source, its rule, and the byte count as a size", () => {
    show({ connections: [{ ...row, interface: 'wan', nat: '203.0.113.10:50412', rule: 'Default allow LAN to any', bytes: 1_204_331 }], count: 1 });
    expect(headers()).toEqual(expect.arrayContaining([
      'GatewayDiagnosticsTab.connections.columns.interface', 'GatewayDiagnosticsTab.connections.columns.rule',
    ]));
    expect(screen.getByText('GatewayDiagnosticsTab.connections.natAs:203.0.113.10:50412')).toBeInTheDocument();
    expect(screen.getByText('1.1 MB')).toBeInTheDocument();
  });

  it("shows a state's age and time to expiry where the firewall sends them", () => {
    show({ connections: [{ ...row, age: '00:21:07', expires_in: '23:59:57' }], count: 1 });
    expect(headers()).toEqual(expect.arrayContaining([
      'GatewayDiagnosticsTab.connections.columns.age', 'GatewayDiagnosticsTab.connections.columns.expiresIn',
    ]));
    expect(screen.getByText('00:21:07')).toBeInTheDocument();
  });

  it('leaves out columns no row fills, and shows a missing byte count as "-"', () => {
    show({ connections: [{ ...row, bytes: null }], count: 1 });
    expect(headers()).not.toContain('GatewayDiagnosticsTab.connections.columns.rule');
    expect(screen.getByText('-')).toBeInTheDocument();
  });
});

describe('gateway diagnostics without a connection table', () => {
  it('shows only the probes where the adapter has no connection read (MikroTik)', () => {
    render(<GatewayDiagnosticsTab ping={idle} traceroute={idle} dnsLookup={idle} showConnections={false} />);
    expect(screen.getByText('GatewayDiagnosticsTab.diagnostics.title')).toBeInTheDocument();
    expect(screen.queryByText('GatewayDiagnosticsTab.connections.title')).not.toBeInTheDocument();
  });
});
