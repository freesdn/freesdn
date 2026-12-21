// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** The OpenWrt rule and forward dialogs offer fw4's own values and stage no empty options. */
import { describe, expect, it } from 'vitest';
import { FORWARD_PROTOCOLS, knownZones, protocolTakesPort, withoutEmpty } from '../ruleOptions';

describe('OpenWrt rule options', () => {
  it('takes a port only for TCP and UDP', () => {
    expect(protocolTakesPort('tcp')).toBe(true);
    expect(protocolTakesPort('tcp udp')).toBe(true);
    expect(protocolTakesPort('icmp')).toBe(false);
    expect(protocolTakesPort('all')).toBe(false);
  });

  it('offers forwards only protocols with ports', () => {
    expect(FORWARD_PROTOCOLS.map((p) => p.value)).toEqual(['tcp udp', 'tcp', 'udp']);
  });

  it('suggests the zones the router already uses', () => {
    expect(knownZones([{ src: 'guest', dest: 'lan' }, { src: 'iot', dest: '' }], [{ src: '*' }], undefined))
      .toEqual(['guest', 'iot', 'lan', 'wan']);
  });

  it('drops the fields left empty', () => {
    expect(withoutEmpty({ name: 'Allow-SSH', dest: '', dest_port: ' ', src: 'wan' })).toEqual({ name: 'Allow-SSH', src: 'wan' });
  });
});
