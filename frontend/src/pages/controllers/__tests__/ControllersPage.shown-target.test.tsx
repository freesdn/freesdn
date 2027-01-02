// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** Each window writes to the target that was shown when it was opened: with the lists in another order, and without the target. */
import { demoIds } from '@/demo/identity';
import { windowsKeepTheirTarget } from '@/test-utils/shownTarget';
import ControllersPage from '../ControllersPage';

windowsKeepTheirTarget({ path: '/controllers', page: <ControllersPage />, site: demoIds.hq }, [demoIds.omada, demoIds.hq], [
  ['Add controller', 'Next'],
  ['Add controller', 'Test connection'],
  ['Actions for Omada OC300 - HQ', 'Delete', 'Delete controller'],
  ['Actions for Omada OC300 - HQ', 'Test connection'],
  ['Actions for Omada OC300 - HQ', 'Sync now'],
  ['Actions for Omada OC300 - HQ', 'Edit settings', 'Save changes'],
  [{ tick: /^Select (?!all)/ }, 'Delete', /^Delete/],
]);
