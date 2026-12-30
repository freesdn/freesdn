// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Until 2026-12-08 the "open web UI" buttons (PBX, discovery, hypervisor console) wrote `https://${host}:${port}`: an
 * IPv6 host gave `https://2001:db8::5:443`, which the browser reads as host 2001:db8::5 port... nothing valid, and a
 * PBX without an API port gave `:null`. The same join shown as text (gateway, NVR and controller host, NAT target, VPN
 * endpoint) left an IPv6 address and its port run together: `2001:db8::5:443`.
 */
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { deviceHostValid, hostPort, hostUrl, isBareIpv6 } from '../hostUrl';

it('brackets a bare IPv6 address', () => {
  expect(hostUrl('https', '2001:db8::5', 8443)).toBe('https://[2001:db8::5]:8443');
  expect(hostUrl('http', '2001:db8::5')).toBe('http://[2001:db8::5]');
});

it('leaves IPv4, names and already bracketed hosts alone', () => {
  expect(hostUrl('https', '198.51.100.30', 443)).toBe('https://198.51.100.30:443');
  expect(hostUrl('https', 'pbx.example.test')).toBe('https://pbx.example.test');
  expect(hostUrl('https', '[2001:db8::5]', 8006)).toBe('https://[2001:db8::5]:8006');
});

it('leaves out a missing port and refuses a missing host', () => {
  expect(hostUrl('https', '198.51.100.30', null)).toBe('https://198.51.100.30');
  expect(hostUrl('https', '', 443)).toBeNull();
  expect(hostUrl('https', undefined)).toBeNull();
});

it('shows host and port as one readable address', () => {
  expect(hostPort('2001:db8::5', 443)).toBe('[2001:db8::5]:443');
  expect(hostPort('2001:db8::5')).toBe('2001:db8::5');
  expect(hostPort('198.51.100.30', '8443')).toBe('198.51.100.30:8443');
  expect(hostPort('nvr.example.test', null)).toBe('nvr.example.test');
  expect(hostPort('', 443)).toBe('');
});

// Device host fields (gateway, camera) take a bare IPv6 address since the backend brackets it (41207d39d); a
// bracketed address or a zone id stays refused, the HTTP clients disagree on encoding a zone id.
it('recognises a bare IPv6 device host', () => {
  for (const ok of ['2001:db8::1', '::1', 'fd00::10', '::ffff:198.51.100.7']) expect(isBareIpv6(ok)).toBe(true);
  for (const bad of ['[2001:db8::1]', 'fe80::1%eth0', '2001:db8::zz', '198.51.100.7', 'nvr.example.test', ':::']) {
    expect(isBareIpv6(bad)).toBe(false);
  }
});

it('no page joins a host and port by hand again', () => {
  const root = join(__dirname, '..', '..');
  const hits: string[] = [];
  const walk = (dir: string) => {
    for (const name of readdirSync(dir)) {
      const p = join(dir, name);
      if (statSync(p).isDirectory()) {
        if (name !== '__tests__' && name !== 'demo') walk(p);
      } else if (/\.tsx?$/.test(name)) {
        const src = readFileSync(p, 'utf8');
        const url = /`(https?|\$\{proto\}):\/\/\$\{|`http\$\{/;
        const text = /\$\{[\w.?]*(ip|host|ip_address|address)\}:\$\{[\w.?]*port|\{[\w.?]*(ip|host|ip_address)\}:\{[\w.?]*port\}/;
        if (url.test(src) || text.test(src)) hits.push(p.slice(root.length));
      }
    }
  };
  walk(root);
  expect(hits).toEqual([]);
});

describe('an address that cannot be one', () => {
  it.each(['10.10.40.300', '10.10.40', '10.10.40.30.1', '10.10.40.', '1234'])('refuses %s', (host) => expect(deviceHostValid(host)).toBe(false));
  it.each(['10.10.40.30', '0.0.0.0', '10gbe.example.test', '198.51.100.7.example.test'])('takes %s', (host) => expect(deviceHostValid(host)).toBe(true));
});
