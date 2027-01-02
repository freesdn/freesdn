// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** Each window writes to the target that was shown when it was opened: with the lists in another order, and without the target. */
import { demoIds } from '@/demo/identity';
import { windowsKeepTheirTarget, type Press } from '@/test-utils/shownTarget';
import PBXDetailPage from '../PBXDetailPage';

const windows: Record<string, Press[][]> = {
  'active-calls': [['Hang up: Marcus Ellery / Northline Supply', 'Hang up']],
  dids: [['New inbound route', 'Stage change'], ['Delete +15550100', 'Stage delete']],
  extensions: [['Create extension', 'Create'], ['Delete 101', 'Stage delete']],
  'ring-groups': [['New ring group', 'Stage change']],
  settings: [['Delete PBX', 'Delete PBX']],
};
for (const [tab, presses] of Object.entries(windows)) {
  windowsKeepTheirTarget({ path: `/voip/pbx/${demoIds.freepbx}/${tab}`, route: '/voip/pbx/:id/:tab', page: <PBXDetailPage /> }, [demoIds.freepbx], presses);
}
