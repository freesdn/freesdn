// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** Each window writes to the target that was shown when it was opened: with the lists in another order, and without the target. */
import { demoIds } from '@/demo/identity';
import { windowsKeepTheirTarget } from '@/test-utils/shownTarget';
import DevicesPage from '../DevicesPage';

windowsKeepTheirTarget({ path: '/devices/list', page: <DevicesPage />, site: demoIds.hq }, [demoIds.hq], [
  ['Actions for HQ-FW-01', 'Reboot', 'Reboot'],
]);
