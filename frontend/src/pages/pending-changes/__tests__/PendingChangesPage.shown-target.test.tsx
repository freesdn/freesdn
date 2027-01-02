// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** Each window writes to the target that was shown when it was opened: with the lists in another order, and without the target. */
import { demoIds } from '@/demo/identity';
import { windowsKeepTheirTarget } from '@/test-utils/shownTarget';
import PendingChangesPage from '../PendingChangesPage';

windowsKeepTheirTarget({ path: `/gateway/pending?controller=${demoIds.omada}&site=${demoIds.hq}`, page: <PendingChangesPage /> }, [demoIds.omada, demoIds.hq], [
  ['Apply firewall.urlfilter.rule', 'Apply'],
  ['Discard this change: firmware.upgrade 02:00:00:00:10:02', 'Discard'],
]);
