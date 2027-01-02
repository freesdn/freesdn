// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** Each window writes to the target that was shown when it was opened: with the lists in another order, and without the target. */
import { demoIds } from '@/demo/identity';
import { windowsKeepTheirTarget } from '@/test-utils/shownTarget';
import PBXPage from '../PBXPage';

windowsKeepTheirTarget({ path: '/voip/pbx', page: <PBXPage />, site: demoIds.hq }, [demoIds.freepbx, demoIds.hq], [
  ['Add PBX', 'Add PBX'],
  ['Actions for FreePBX Voice', 'Delete', 'Delete PBX'],
  [{ tick: /^Select (?!all)/ }, 'Delete', /^Delete/],
]);
