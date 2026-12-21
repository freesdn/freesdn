// SPDX-License-Identifier: AGPL-3.0-only
import { describe, expect, it } from 'vitest';
import { firstOf, shaperLabel, shaperOptions, splitEndpoint, splitPort, withPort, wireGuardServerOptions } from '../gatewayWriteFields';

describe('gateway write fields', () => {
  it('takes the first entry of a list-valued vendor field', () => {
    expect(firstOf(['192.0.2.1', '192.0.2.2'])).toBe('192.0.2.1');
    expect(firstOf('192.0.2.1')).toBe('192.0.2.1');
    expect(firstOf(undefined)).toBe('');
    expect(firstOf([])).toBe('');
  });

  it('writes and reads a DNS server port the Unbound way', () => {
    expect(withPort('192.0.2.53', 53)).toBe('192.0.2.53');
    expect(withPort('192.0.2.53', 5353)).toBe('192.0.2.53@5353');
    expect(splitPort('192.0.2.53@5353')).toEqual({ server: '192.0.2.53', port: 5353 });
    expect(splitPort('192.0.2.53')).toEqual({ server: '192.0.2.53', port: 53 });
    expect(splitPort('2001:db8::53@853')).toEqual({ server: '2001:db8::53', port: 853 });
    expect(splitPort('a@b')).toEqual({ server: 'a@b', port: 53 });
  });

  it('splits a WireGuard endpoint', () => {
    expect(splitEndpoint('vpn.example.org:51820')).toEqual({ endpoint_address: 'vpn.example.org', endpoint_port: 51820 });
    expect(splitEndpoint('[2001:db8::1]:51820')).toEqual({ endpoint_address: '2001:db8::1', endpoint_port: 51820 });
    expect(splitEndpoint('2001:db8::1')).toEqual({ endpoint_address: '2001:db8::1', endpoint_port: null });
    expect(splitEndpoint(' 192.0.2.1 ')).toEqual({ endpoint_address: '192.0.2.1', endpoint_port: null });
    expect(splitEndpoint('')).toEqual({ endpoint_address: null, endpoint_port: null });
  });

  it('offers each WireGuard server by the id the VPN tab uses', () => {
    expect(
      wireGuardServerOptions([
        { uuid: 'u-1', name: 'wg-office' },
        { id: 'id-2', name: 'wg1' },
        { name: 'wg2' },
        { name: '' },
        null,
      ]),
    ).toEqual([
      { value: 'u-1', label: 'wg-office' },
      { value: 'id-2', label: 'wg1' },
      { value: 'wg2', label: 'wg2' },
    ]);
    expect(wireGuardServerOptions(undefined)).toEqual([]);
  });

  it('offers shaper pipes and queues by uuid with their description', () => {
    const pipes = [{ uuid: 'p-1', description: 'wan down' }, { id: 's-2', descr: 'sqm' }, { uuid: 'p-3' }, {}, null];
    expect(shaperOptions(pipes)).toEqual([
      { value: 'p-1', label: 'wan down' },
      { value: 's-2', label: 'sqm' },
      { value: 'p-3', label: 'p-3' },
    ]);
    expect(shaperOptions('nope')).toEqual([]);
    expect(shaperLabel(pipes, 'p-1')).toBe('wan down');
    expect(shaperLabel(pipes, 'gone')).toBe('gone');
    expect(shaperLabel(pipes, '')).toBe('-');
  });
});
