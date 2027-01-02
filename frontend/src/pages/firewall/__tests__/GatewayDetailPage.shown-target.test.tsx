// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** Each window writes to the gateway that was shown when it was opened: with the lists in another order, and without the gateway. */
import { demoIds } from '@/demo/identity';
import { windowsKeepTheirTarget, type Press } from '@/test-utils/shownTarget';
import GatewayDetailPage from '../GatewayDetailPage';

const PFSENSE = 'cccccccc-cccc-4ccc-8ccc-cccccccccccc';
const PANEL = /^Open pending changes panel/;

const windows: [gateway: string, tabs: Record<string, Press[][]>][] = [
  [demoIds.opnsense, {
    aliases: [
      [PANEL, 'Apply opnsense.interfaces.vlan', 'Apply'],
      [PANEL, 'Discard opnsense.interfaces.vlan', 'Discard'],
      ['Reboot', 'Reboot now'],
      ['Edit RFC1918_ALL_SITES', 'Update'],
    ],
    backups: [['Revert: config-1.xml', 'Revert']],
    dhcp: [['Add mapping', 'Create']],
    dns: [['Edit branch.example.test', 'Update']],
    ids: [['Edit', 'Update']],
    interfaces: [['Flush ARP', 'Flush ARP']],
    nat: [['Edit HQ outbound NAT to the primary WAN', 'Update']],
    routing: [['Delete 10.20.0.0/16', 'Delete']],
    rules: [['Push rule', 'Push rule'], ['Delete Drop bogon and reserved source networks', 'Delete']],
    services: [['Stop: unbound', 'Stop']],
    shaper: [['Add pipe', 'Create']],
    system: [['Halt', 'Halt gateway']],
    vpn: [['Peer', 'Create'], ['Delete wg-hq', 'Delete']],
  }],
  [PFSENSE, {
    aliases: [
      [PANEL, /^Mark as resolved/, 'Mark as resolved'],
      ['Reboot', 'Reboot now'],
    ],
    nat: [['Add forward', 'Create']],
    rules: [['Edit Branch users to Internet and HQ', 'Update']],
    system: [['Halt', 'Halt gateway']],
    vpn: [['Delete Branch remote access', 'Delete']],
  }],
];

for (const [gateway, tabs] of windows) {
  for (const [tab, presses] of Object.entries(tabs)) {
    windowsKeepTheirTarget({ path: `/firewall/gateways/${gateway}/${tab}`, route: '/firewall/gateways/:id/:tab?', page: <GatewayDetailPage /> }, [gateway], presses);
  }
}
