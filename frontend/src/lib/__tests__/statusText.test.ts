// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { readdirSync, readFileSync } from 'node:fs';
import { join, relative } from 'node:path';
import { describe, expect, it } from 'vitest';

import i18n from 'i18next';
import { asClause, auditActionText, fieldLabel, keyLabel, resourceTypeText } from '../statusText';

describe('names as a device writes them', () => {
  it('reads a name written in one word like one with underscores', () => {
    expect(keyLabel('channelWidth')).toBe('Channel width');
    expect(keyLabel('macAddress')).toBe('MAC address');
    expect(keyLabel('WireGuard')).toBe('WireGuard');
    expect(keyLabel('wan_DHCP')).toBe('WAN DHCP');
  });

  it('looks a known field up in the reader language and falls back to its name', () => {
    const t = ((key: string, o?: { defaultValue?: string }) => (key === 'common:fieldLabels.channel_width' ? 'Ancho de canal' : o?.defaultValue ?? key)) as never;
    expect(fieldLabel(t, 'channelWidth')).toBe('Ancho de canal');
    expect(fieldLabel(t, 'channel_width')).toBe('Ancho de canal');
    expect(fieldLabel(t, 'num_queries')).toBe('Num queries');
  });
});

describe('keyLabel', () => {
  it('reads a field name in sentence case', () => {
    expect(keyLabel('last_seen_at')).toBe('Last seen at');
    expect(keyLabel('reachable')).toBe('Reachable');
    expect(keyLabel('point_to_point')).toBe('Point to point');
  });

  it('keeps acronyms whole wherever they fall', () => {
    expect(keyLabel('ip_address')).toBe('IP address');
    expect(keyLabel('wan_mac')).toBe('WAN MAC');
    expect(keyLabel('dhcp-server-id')).toBe('DHCP server ID');
  });

  it('leaves an empty key as it is', () => {
    expect(keyLabel('')).toBe('');
    expect(keyLabel('__')).toBe('__');
  });
});

// The audit log showed "Mfa disable" and "Call hangup", and English words in Spanish and Chinese.
describe('words of the audit log', () => {
  const t = i18n.t.bind(i18n) as unknown as Parameters<typeof auditActionText>[0];
  it.each([
    ['user.mfa_reset', 'Reset MFA'], ['mfa_disable', 'Turn off MFA'], ['logout_all', 'Sign out everywhere'],
    ['call_hangup', 'Hang up call'], ['uninstall', 'Uninstall'], ['credential.delete', 'Delete'],
    ['wlan_mfa_swap', 'Wlan MFA swap'],
  ])('%s is shown as %s', (action, words) => {
    expect(auditActionText(t, action)).toBe(words);
  });
  it('names the kind of thing', () => {
    expect(resourceTypeText(t, 'camera_group')).toBe('Camera group');
    expect(resourceTypeText(t, 'sso_provider')).toBe('SSO provider');
    expect(resourceTypeText(t, 'voip.phone')).toBe('Phone');
    expect(resourceTypeText(t, 'sip_trunk')).toBe('SIP trunk');
  });
});

const SRC = join(__dirname, '..', '..');
const files = (dir: string): string[] =>
  readdirSync(dir, { withFileTypes: true }).flatMap((e) => {
    const p = join(dir, e.name);
    if (e.isDirectory()) return e.name === '__tests__' ? [] : files(p);
    return /\.tsx$/.test(e.name) && !/\.test\.tsx$/.test(e.name) ? [p] : [];
  });

describe('raw keys as labels', () => {
  it('no source file title-cases a raw key with CSS capitalize', () => {
    // capitalize + replace(/_/g, ' ') made "ip_address" read "Ip Address": title case and a broken acronym.
    const offenders = files(SRC)
      .filter((p) => /capitalize[^"]*">\{[\w.]+\.replace\(\/_\/g, ' '\)\}/.test(readFileSync(p, 'utf8')))
      .map((p) => relative(SRC, p).replace(/\\/g, '/'));
    expect(offenders).toEqual([]);
  });
});

describe('asClause', () => {
  it('drops the final stop of a message set inside a sentence', () => {
    expect(asClause("Recorded video playback isn't available for this device.")).toBe("Recorded video playback isn't available for this device");
    expect(asClause('无法连接。 ')).toBe('无法连接');
    expect(asClause('timeout of 10000ms exceeded')).toBe('timeout of 10000ms exceeded');
    expect(asClause('v1.2.3 build 4')).toBe('v1.2.3 build 4');
  });
});
