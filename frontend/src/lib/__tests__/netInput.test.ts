// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { describe, expect, it } from 'vitest';
import { netProblem } from '../netInput';

describe('netProblem', () => {
  it('flags a plainly malformed address or network', () => {
    for (const v of ['192.168.1', '300.1.1.1', '10.0.0.0/33', '10.0.0.0/8/8', '1.2.3.4.5', 'fe80::1::2', '2001:db8::/129', '00:11:22:33:44:55']) {
      expect(netProblem('address', v), v).toBe(true);
    }
  });

  it('passes addresses, networks and the vendor words the same fields take', () => {
    for (const v of ['', 'any', '192.0.2.10', '!10.20.99.0/24', '0.0.0.0/0', '2001:db8::1', '2001:db8::/48', '::ffff:192.0.2.1',
      'LAN_NET', 'WAN_DHCP', 'lan:ip', '(self)', '10.0.0.1-10.0.0.9', 'vpn.example.com', 'fe80::1%em0']) {
      expect(netProblem('address', v), v).toBe(false);
    }
  });

  it('checks every entry of a list', () => {
    expect(netProblem('addressList', '10.10.10.2/32, 2001:db8::2/128')).toBe(false);
    expect(netProblem('addressList', '10.10.10.2/32, 10.10.10.300/32')).toBe(true);
  });

  it('checks ports, lists and ranges, and leaves service names to the device', () => {
    for (const v of ['', 'any', '443', '8728,8291,443', '8000-8080', '8000:8080', 'https', 'HTTP_PORTS']) {
      expect(netProblem('port', v), v).toBe(false);
    }
    for (const v of ['0', '65536', '8080-80', '1-70000']) expect(netProblem('port', v), v).toBe(true);
  });

  // A PBX trunk or gateway connection port takes one number; until 2026-12-08 a trunk port of "abc" went to the PBX.
  it('checks a single port strictly', () => {
    for (const ok of ['', '5060', ' 443 ', '65535']) expect(netProblem('singlePort', ok)).toBe(false);
    for (const bad of ['abc', '0', '65536', '5060-5070', 'sip', '50 60']) expect(netProblem('singlePort', bad)).toBe(true);
    expect(netProblem('singlePort', 5061)).toBe(false);
  });

  it('takes one address and nothing else where FreeSDN keeps an address of its own', () => {
    for (const ok of ['', '192.0.2.1', ' 192.0.2.1 ', '2001:db8::1', 'fe80::1%eth0']) expect(netProblem('hostAddress', ok), ok).toBe(false);
    for (const bad of ['192.0.2.1/24', '192.0.2', 'LAN_GW', 'any', '192.0.2.300', 'fe80::1%', 'fe80::1%a%b', '192.0.2.1%eth0']) expect(netProblem('hostAddress', bad), bad).toBe(true);
  });

  it('takes a netmask or a prefix length, and no wildcard', () => {
    for (const ok of ['', '255.255.255.0', '0.0.0.0', '255.255.255.255', '24', '/24', '64']) expect(netProblem('netmask', ok), ok).toBe(false);
    for (const bad of ['0.0.0.255', '255.0.255.0', '255.255.255', '129', 'abc']) expect(netProblem('netmask', bad), bad).toBe(true);
  });

  it('takes a list of networks or addresses with commas', () => {
    for (const ok of ['', '192.0.2.0/24', '192.0.2.5/24, 2001:db8::/32', '0.0.0.0/0,::/0', '192.0.2.9', '192.0.2.0/255.255.255.0', '192.0.2.0/0.0.0.255', 'fe80::1%eth0/64']) {
      expect(netProblem('networkList', ok), ok).toBe(false);
    }
    for (const bad of ['192.0.2.0/33', '5', 'office', '192.0.2.0/24 198.51.100.0/24', '192.0.2.0/', '2001:db8::/129', '10.0.0.0/1.2.3.4', '10.0.0.0/255.0.255.0']) {
      expect(netProblem('networkList', bad), bad).toBe(true);
    }
  });

  it('checks a MAC address', () => {
    expect(netProblem('mac', '02:00:00:aa:bb:cc')).toBe(false);
    expect(netProblem('mac', '02-00-00-AA-BB-CC')).toBe(false);
    expect(netProblem('mac', '')).toBe(false);
    for (const v of ['02:00:00:aa:bb', '02:00:00:aa:bb:cg', '02:00-00:aa:bb:cc']) expect(netProblem('mac', v), v).toBe(true);
  });
});
