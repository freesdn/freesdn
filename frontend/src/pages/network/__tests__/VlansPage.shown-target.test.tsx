// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** Each window writes to the target that was shown when it was opened: with the lists in another order, and without the target. */
import { demoIds } from '@/demo/identity';
import { windowsKeepTheirTarget } from '@/test-utils/shownTarget';
import VlansPage from '../VlansPage';

windowsKeepTheirTarget({ path: '/network/vlans', page: <VlansPage />, site: demoIds.hq }, [demoIds.hq], [
  ['Actions for VLAN 10 Corporate', 'Delete', 'Delete'],
  ['Actions for VLAN 10 Corporate', 'Edit', 'Save changes'],
  ['Add VLAN', 'Create VLAN'],
  [{ tick: /^Select (?!all)/ }, 'Delete', /^Delete/],
]);
