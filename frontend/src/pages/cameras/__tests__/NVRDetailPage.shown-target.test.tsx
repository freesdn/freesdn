// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** Each window writes to the target that was shown when it was opened: with the lists in another order, and without the target. */
import { demoIds } from '@/demo/identity';
import { windowsKeepTheirTarget } from '@/test-utils/shownTarget';
import NVRDetailPage from '../NVRDetailPage';

windowsKeepTheirTarget({ path: `/cameras/nvrs/${demoIds.hikvision}`, route: '/cameras/nvrs/:id', page: <NVRDetailPage /> }, [demoIds.hikvision], [
  ['Settings', 'Save'],
  ['Remove', 'Remove key'],
  ['More actions', 'Reboot NVR', 'Reboot'],
  ['More actions', 'Delete NVR', 'Delete'],
]);
