// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** Each window writes to the target that was shown when it was opened: with the lists in another order, and without the target. */
import { demoIds } from '@/demo/identity';
import { windowsKeepTheirTarget } from '@/test-utils/shownTarget';
import CamerasPage from '../CamerasPage';

windowsKeepTheirTarget({ path: '/cameras/list', page: <CamerasPage />, site: demoIds.hq }, [demoIds.hq], [
  ['New group', 'Create'],
  ['Edit group Perimeter', 'Update'],
  ['Actions for HQ Lobby PTZ', 'Live view', 'Home'],
  [{ tick: /^Select (?!all)/ }, 'Delete', /^Delete/],
  [{ tick: /^Select (?!all)/ }, 'Assign group', 'Perimeter'],
]);
