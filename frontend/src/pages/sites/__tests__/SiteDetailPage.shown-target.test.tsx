// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** Each window writes to the target that was shown when it was opened: with the lists in another order, and without the target. */
import { demoIds } from '@/demo/identity';
import { windowsKeepTheirTarget, type Press } from '@/test-utils/shownTarget';
import SiteDetailPage from '../SiteDetailPage';

const windows: Record<string, Press[][]> = {
  agent: [['New schedule', 'Create'], ['Delete HQ Network Scan', 'Delete schedule'], ['More actions', 'Delete site', 'Delete site']],
  network: [['Remove subnet: 10.10.0.0/16', 'Remove subnet']],
  vpn: [['Remove configuration: Tailscale · hq-fw-01.tailnet.example.test', 'Remove configuration']],
};
for (const [tab, presses] of Object.entries(windows)) {
  windowsKeepTheirTarget({ path: `/sites/${demoIds.hq}/${tab}`, route: '/sites/:siteId/:tab', page: <SiteDetailPage /> }, [demoIds.hq], presses);
}
