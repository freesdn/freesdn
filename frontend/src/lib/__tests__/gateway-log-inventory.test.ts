// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { describe, expect, it } from 'vitest';
import { parseGatewayLogInventory } from '../gateway-log-inventory';

const ID = '12345678-1234-4123-8123-123456789abc';

describe('parseGatewayLogInventory', () => {
  it('reads RouterOS rows ({time, topics, message}) instead of showing "-" for time and process', () => {
    const rows = parseGatewayLogInventory(
      { gateway_id: ID, vendor: 'mikrotik', logs: [{ time: 'dec/06 10:14:02', topics: 'system,info,account', message: 'user api logged in from 10.10.99.5 via rest' }] },
      ID, 'mikrotik',
    );
    expect(rows).toEqual([{ timestamp: 'dec/06 10:14:02', process: 'system,info,account', message: 'user api logged in from 10.10.99.5 via rest' }]);
  });

  it('keeps the OPNsense and pfSense spellings', () => {
    const rows = parseGatewayLogInventory(
      { gateway_id: ID, vendor: 'opnsense', logs: [{ timestamp: '2026-12-06T10:00:00Z', process_name: 'filterlog', line: 'pass in on igc2' }] },
      ID, 'opnsense',
    );
    expect(rows).toEqual([{ timestamp: '2026-12-06T10:00:00Z', process: 'filterlog', message: 'pass in on igc2' }]);
  });

  it('refuses an answer for another gateway or a non-text field', () => {
    expect(parseGatewayLogInventory({ gateway_id: 'other', vendor: 'mikrotik', logs: [] }, ID, 'mikrotik')).toBeNull();
    expect(parseGatewayLogInventory({ gateway_id: ID, vendor: 'mikrotik', logs: [{ time: { at: 1 } }] }, ID, 'mikrotik')).toBeNull();
  });
});

describe('parseGatewayLogInventory on pfSense', () => {
  it('reads time, process and message out of the syslog line pfREST sends as {id, text}', () => {
    const rows = parseGatewayLogInventory(
      { gateway_id: ID, vendor: 'pfsense', logs: [
        { id: 0, text: 'Dec  6 22:19:31 br-fw-01 filterlog[71566]: 5,,,1000000103,igc0,match,block,in,4' },
        { id: 1, text: 'Dec  6 22:19:30 br-fw-01 check_reload_status: Syncing firewall' },
        { id: 2, text: 'a line in no syslog format' },
      ] },
      ID, 'pfsense',
    );
    expect(rows).toEqual([
      { timestamp: 'Dec 6 22:19:31', process: 'filterlog', message: '5,,,1000000103,igc0,match,block,in,4' },
      { timestamp: 'Dec 6 22:19:30', process: 'check_reload_status', message: 'Syncing firewall' },
      { timestamp: '-', process: '-', message: 'a line in no syslog format' },
    ]);
  });
});
