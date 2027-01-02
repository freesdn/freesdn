// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** Each window writes to the target that was shown when it was opened: with the lists in another order, and without the target. */
import { demoIds } from '@/demo/identity';
import { windowsKeepTheirTarget, type Press } from '@/test-utils/shownTarget';
import BackupsPage from '../BackupsPage';

const windows: Record<string, Press[][]> = {
  '/backups': [
    ['New backup', 'Create backup'],
    ['Schedule: HQ-ANNEX-GW-01', 'Scheduled backups', 'Save schedule'],
    [/^Actions for Nightly config snapshot/, 'Delete', 'Delete backup'],
  ],
  '/backups/schedules': [
    ['Create schedule', 'Create schedule'],
    ['Actions for Nightly config snapshot', 'Edit schedule', 'Update schedule'],
    ['Actions for Nightly config snapshot', 'Delete schedule', 'Delete schedule'],
  ],
  '/backups/history': [[/^Restore: Nightly config snapshot/, 'Preview changes']],
};
for (const [path, presses] of Object.entries(windows)) {
  windowsKeepTheirTarget({ path, route: '/backups/:tab?', page: <BackupsPage />, site: demoIds.hq }, [demoIds.hq], presses);
}
