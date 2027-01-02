// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** Each window writes to the target that was shown when it was opened: with the lists in another order, and without the target. */
import { demoIds } from '@/demo/identity';
import { windowsKeepTheirTarget, type Press } from '@/test-utils/shownTarget';
import FirmwarePage from '../FirmwarePage';

const windows: Record<string, Press[][]> = {
  '/firmware': [['Actions for HQ-FW-01', 'Check for updates']],
  '/firmware/schedules': [
    ['Actions for Access points, Sunday night', 'Edit', 'Save'],
    ['Actions for Access points, Sunday night', 'Delete', 'Delete schedule'],
  ],
};
for (const [path, presses] of Object.entries(windows)) {
  windowsKeepTheirTarget({ path, route: '/firmware/:tab?', page: <FirmwarePage />, site: demoIds.hq }, [demoIds.hq], presses);
}
