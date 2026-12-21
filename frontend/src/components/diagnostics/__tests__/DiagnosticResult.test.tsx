// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Ping, traceroute and DNS lookup results read as figures, one shape per vendor, instead of raw JSON (the tab
 * printed `{"error": "..."}` or a JSON object for every vendor but a plain-text reply).
 */
import { render, screen, within } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { DiagnosticResult } from '../DiagnosticResult';

vi.mock('react-i18next', () => ({
  useTranslation: () => ({
    t: (key: string, opts?: Record<string, unknown>) =>
      opts ? `${key.replace('diagnosticResult.', '')}(${Object.values(opts).join(',')})` : key.replace('diagnosticResult.', ''),
  }),
}));

describe('DiagnosticResult', () => {
  it('reads an OPNsense ping as sent, received, loss and round trip times', () => {
    const { container } = render(<DiagnosticResult value={{
      target: '192.0.2.1', packets_sent: 3, packets_received: 2, loss_pct: 33.3,
      min_ms: 0.4, avg_ms: 0.6, max_ms: 0.9, stddev_ms: 0.2, error: null,
    }} />);
    const pairs = [...container.querySelectorAll('dt')].map((dt) => `${dt.textContent}=${dt.nextElementSibling?.textContent}`);
    expect(pairs).toEqual(['sent=3', 'received=2', 'loss=33.3%', 'min=ms(0.4)', 'avg=ms(0.6)', 'max=ms(0.9)', 'stddev=ms(0.2)']);
    expect(container.textContent).not.toContain('{');
  });

  it('says why a gateway could not run it', () => {
    render(<DiagnosticResult value={{ error: 'Ping to nohost.example.test failed: cannot resolve' }} />);
    expect(screen.getByRole('alert')).toHaveTextContent('failed(Ping to nohost.example.test failed: cannot resolve)');
  });

  it('lists traceroute hops in order, with the notice', () => {
    render(<DiagnosticResult value={{
      target: '198.51.100.7', notice: 'traceroute to 198.51.100.7, 30 hops max',
      hops: [
        { hop: 1, address: '10.0.0.1', host: 'gw.example.test', as: null, probes: '0.5 ms' },
        { hop: 2, address: '198.51.100.7', host: null, as: 'AS64500', probes: '3.1 ms' },
      ],
    }} />);
    const rows = screen.getAllByRole('row').slice(1).map((r) => within(r).getAllByRole('cell').map((c) => c.textContent));
    expect(rows).toEqual([['1', '10.0.0.1', 'gw.example.test', '-', '0.5 ms'], ['2', '198.51.100.7', '-', 'AS64500', '3.1 ms']]);
    expect(screen.getByText('traceroute to 198.51.100.7, 30 hops max')).toBeInTheDocument();
  });

  it('shows OpenWrt command output and its errors apart', () => {
    render(<DiagnosticResult value={{ target: 'example.test', exit_code: 1, output: 'PING example.test\n', errors: 'bad address' }} />);
    expect(screen.getByText('PING example.test')).toBeInTheDocument();
    expect(screen.getByLabelText('errors')).toHaveTextContent('bad address');
  });

  it('tables RouterOS rows and unwraps the service and pfSense result', () => {
    render(<DiagnosticResult value={{ gateway_id: 'g', vendor: 'mikrotik', result: { target: '192.0.2.1', results: [{ seq: '0', host: '192.0.2.1', time: '1ms' }] } }} />);
    expect(screen.getAllByRole('columnheader').map((h) => h.textContent)).toEqual(['seq', 'host', 'time']);
    render(<DiagnosticResult value={{ result: 'PING 192.0.2.1: 1 packets received', target: '192.0.2.1' }} />);
    expect(screen.getByText('PING 192.0.2.1: 1 packets received')).toBeInTheDocument();
  });

  it('reads an OPNsense DNS answer as named records with its server and query time', () => {
    render(<DiagnosticResult value={{ gateway_id: 'g', vendor: 'opnsense', result: {
      hostname: 'example.test',
      results: [{ type: 'A', name: 'example.test.', ttl: '300', value: '192.0.2.80' }],
      server: '127.0.0.1', query_time: '1 msec',
    } }} />);
    expect(screen.getAllByRole('columnheader').map((h) => h.textContent)).toEqual(['dns.type', 'dns.name', 'dns.ttl', 'dns.value']);
    expect(screen.getByText('192.0.2.80')).toBeInTheDocument();
    expect(screen.getByText('dns.server')).toBeInTheDocument();
    expect(screen.getByText('1 msec')).toBeInTheDocument();
  });

  it('says a DNS lookup found no records, naming the host', () => {
    render(<DiagnosticResult value={{ gateway_id: 'g', vendor: 'opnsense', result: { hostname: '192.0.2.9', results: [] } }} />);
    expect(screen.getByText('dns.noRecords(192.0.2.9)')).toBeInTheDocument();
    expect(screen.queryByRole('table')).not.toBeInTheDocument();
  });

  it('lists an unknown flat reply as keys and values', () => {
    const { container } = render(<DiagnosticResult value={{ '192.0.2.1': 'gw.example.test' }} />);
    expect(container.querySelector('dt')).toHaveTextContent('192.0.2.1');
    expect(container.querySelector('dd')).toHaveTextContent('gw.example.test');
  });
});

describe('DiagnosticResult with the switch envelope', () => {
  it('reads the reply in data and the refusal in message', () => {
    render(<DiagnosticResult value={{ success: true, message: 'Traceroute completed', data: { hops: [{ hop: 1, address: '10.0.0.1' }] } }} />);
    expect(screen.getAllByRole('row')).toHaveLength(2);
    render(<DiagnosticResult value={{ success: false, message: 'Device is offline', data: null }} />);
    expect(screen.getByRole('alert')).toHaveTextContent('failed(Device is offline)');
  });
});
