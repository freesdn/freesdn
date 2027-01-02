// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** Each window writes to the target that was shown when it was opened: with the lists in another order, and without the target. */
import { demoIds } from '@/demo/identity';
import { windowsKeepTheirTarget } from '@/test-utils/shownTarget';
import SitesPage from '../SitesPage';

windowsKeepTheirTarget({ path: '/sites', page: <SitesPage /> }, [demoIds.hq], [
  ['Add site', /^(Add|Create)/],
  ['Actions for HQ Campus', /^Edit/, /^(Save|Update)/],
  ['Actions for HQ Campus', /^Delete/, /^Delete/],
]);
