// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** Each window writes to the target that was shown when it was opened: with the lists in another order, and without the target. */
import { demoIds } from '@/demo/identity';
import { windowsKeepTheirTarget } from '@/test-utils/shownTarget';
import NetworkClientsPage from '../NetworkClientsPage';

windowsKeepTheirTarget({ path: '/network/clients', page: <NetworkClientsPage />, site: demoIds.hq }, [demoIds.hq], [
  ['Actions for reception-ipad', 'Block', 'Block'],
  [{ tick: /^Select (?!all)/ }, 'Block', /^Block/],
]);
