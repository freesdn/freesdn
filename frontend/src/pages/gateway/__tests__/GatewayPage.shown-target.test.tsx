// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** Each window writes to the target that was shown when it was opened: with the lists in another order, and without the target. */
import { demoIds } from '@/demo/identity';
import { windowsKeepTheirTarget, type Press } from '@/test-utils/shownTarget';
import GatewayPage from '../GatewayPage';

const windows: Record<string, Press[][]> = {
  vlans: [
    ['Create VLAN', 'Create VLAN'],
    ['Actions for 10 Corporate', 'Edit', 'Enable DHCP', /^(Save|Update)/],
    ['Actions for 10 Corporate', 'Delete', 'Delete VLAN'],
  ],
  templates: [
    ['Create template', 'Create template'],
    ['Actions for Standard corporate', 'Apply to a site', 'Create VLAN'],
    ['Actions for Standard corporate', 'Delete', 'Delete template'],
  ],
  distribution: [
    [/^Rollback 40 Cameras/, 'Rollback'],
  ],
};
for (const [tab, presses] of Object.entries(windows)) {
  windowsKeepTheirTarget({ path: `/firewall/orchestration/${tab}`, route: '/firewall/orchestration/:tab', page: <GatewayPage />, site: demoIds.hq }, [demoIds.hq], presses);
}
