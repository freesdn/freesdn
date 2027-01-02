// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** The same for a MikroTik and an OpenWrt router: each window writes to the router that was shown when it was opened. */
import { windowsKeepTheirTarget, type Press } from '@/test-utils/shownTarget';
import GatewayDetailPage from '../GatewayDetailPage';

const MIKROTIK = 'dddddddd-dddd-4ddd-8ddd-dddddddddddd';
const OPENWRT = 'e0000009-0000-4000-8000-000000000001';

const windows: [router: string, tabs: Record<string, Press[][]>][] = [
  [MIKROTIK, {
    '/dhcp': [['Make static: 10.20.10.101', 'Stage mapping']],
    '/dns': [['Add entry', 'Stage create']],
    '/firewall': [['Edit firewall rule Datacenter egress', 'Stage update'], ['Delete NAT rule Datacenter outbound NAT', 'Stage delete']],
    '/hotspot': [['Add server', 'Stage create']],
    '/interfaces': [['Disable: bridge-dc', 'Stage disable']],
    '/ip': [['Add route', 'Stage create']],
    '/mtk-backup': [['Create binary backup', 'Stage create']],
    '/mtk-firmware': [['Uninstall: routeros', 'Stage uninstall']],
    '/mtk-snmp': [['Edit settings', 'Stage update']],
    '/mtk-vpn': [['Edit settings: L2TP server', 'Stage update']],
    '/queues': [['Delete simple queue offsite-backup', 'Stage delete']],
    '/system': [['Edit name', 'Stage change']],
  }],
  [OPENWRT, {
    '?sub=aliases': [['Edit annex_admins', 'Update']],
    '?sub=dhcp-static': [['New reservation', 'Stage reservation']],
    '?sub=firewall': [['Delete: Allow-DHCP-Renew', 'Stage delete']],
    '?sub=port-forwards': [['New forward', 'Stage forward']],
    '?sub=routes': [['Delete: Lab segment via core switch', 'Delete']],
  }],
];

for (const [router, tabs] of windows) {
  for (const [tab, presses] of Object.entries(tabs)) {
    windowsKeepTheirTarget({ path: `/firewall/gateways/${router}${tab}`, route: '/firewall/gateways/:id/:tab?', page: <GatewayDetailPage /> }, [router], presses);
  }
}
