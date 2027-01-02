// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** Each window writes to the target that was shown when it was opened: with the lists in another order, and without the target. */
import { windowsKeepTheirTarget, type Press } from '@/test-utils/shownTarget';
import CameraDetailPage from '../CameraDetailPage';

const CAMERA = 'fc884fe1-d96c-4df0-8e87-8aebdc4a9c2a';
const windows: Record<string, Press[][]> = {
  access: [['Revoke the access of Front Desk (shared)', 'Revoke access']],
  overview: [['Remove key', 'Remove key']],
  recordings: [[/^Release hold \(delete archive\)/, 'Release hold']],
};
for (const [tab, presses] of Object.entries(windows)) {
  windowsKeepTheirTarget({ path: `/cameras/${CAMERA}/${tab}`, route: '/cameras/:id/:tab', page: <CameraDetailPage /> }, [CAMERA], presses);
}
