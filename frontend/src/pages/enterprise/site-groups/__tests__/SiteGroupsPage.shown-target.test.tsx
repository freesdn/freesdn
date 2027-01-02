// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** Each window writes to the target that was shown when it was opened: with the lists in another order, and without the target. */
import { demoIds } from '@/demo/identity';
import { windowsKeepTheirTarget } from '@/test-utils/shownTarget';
import SiteGroupsPage from '../SiteGroupsPage';

const at = (tab: string) => ({ path: `/groups/${tab}`, route: '/groups/:tab', page: <SiteGroupsPage />, site: demoIds.hq });
windowsKeepTheirTarget(at('site-groups'), [demoIds.hq], [
  ['New site group', 'Create'],
  ['Edit All offices', 'Save'],
  ['Sites in Branches', 'Add site'],
  ['Delete Branches', 'Delete site group'],
]);
windowsKeepTheirTarget(at('device-groups'), [demoIds.hq], [
  ['New device group', 'Create'],
  ['Edit HQ access points', 'Save'],
  ['Delete HQ access points', 'Delete device group'],
]);
