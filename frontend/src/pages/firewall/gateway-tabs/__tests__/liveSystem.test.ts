// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { describe, expect, it } from 'vitest';
import { liveStatusRest, liveSystemRows } from '../liveSystem';

describe('liveSystemRows', () => {
  it('reads pfSense /status/system as labelled rows', () => {
    const rows = liveSystemRows({
      platform: 'pfSense', cpu_model: 'Intel(R) Celeron(R) N5105 @ 2.00GHz', cpu_count: 4, cpu_usage: 7,
      cpu_load_avg: [0.21, 0.18, 0.16], mem_usage: 28, swap_usage: 0, disk_usage: 19, mbuf_usage: 2, temp_c: 46,
      uptime: '46 Days 11 Hours', kernel_pti: false, mds_mitigation: 'inactive',
    }, 'Yes', 'No');
    expect(Object.fromEntries(rows.map((r) => [r.key, r.value]))).toEqual({
      platform: 'pfSense', cpu: 'Intel(R) Celeron(R) N5105 @ 2.00GHz × 4', cpuUsage: '7%', loadAverage: '0.21 / 0.18 / 0.16',
      memory: '28%', swap: '0%', disk: '19%', mbuf: '2%', temperature: '46 °C', uptime: '46 Days 11 Hours',
      kernelPti: 'No', mdsMitigation: 'inactive',
    });
  });

  it('reads the OPNsense system status message', () => {
    const system = { metadata: { system: { status: 2, message: 'No pending messages', title: 'System' }, subsystems: [] } };
    expect(liveSystemRows(system, 'Yes', 'No')).toEqual([{ key: 'messages', value: 'No pending messages' }]);
  });

  it('leaves out what was not sent or has the wrong type', () => {
    expect(liveSystemRows({ cpu_usage: '7', mem_usage: 140, temp_c: null }, 'Yes', 'No')).toEqual([]);
    expect(liveSystemRows(undefined, 'Yes', 'No')).toEqual([]);
    expect(liveSystemRows([1, 2], 'Yes', 'No')).toEqual([]);
  });
});

describe('liveStatusRest', () => {
  it('drops what the page header already shows, and system once it is shown as rows', () => {
    const status = { gateway_id: 'g', vendor: 'pfsense', is_online: true, system: { cpu_usage: 1 }, interfaces: [], gateways: [], other: 1 };
    expect(liveStatusRest(status, true)).toEqual({ other: 1 });
    expect(liveStatusRest(status, false)).toEqual({ system: { cpu_usage: 1 }, other: 1 });
  });
});
