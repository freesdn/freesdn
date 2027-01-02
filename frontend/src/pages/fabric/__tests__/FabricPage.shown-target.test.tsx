// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** Each window writes to the target that was shown when it was opened: with the lists in another order, and without the target. */
import { demoIds } from '@/demo/identity';
import { windowsKeepTheirTarget } from '@/test-utils/shownTarget';
import FabricPage from '../FabricPage';

windowsKeepTheirTarget({ path: '/fabric', page: <FabricPage />, site: demoIds.hq }, [demoIds.hq], [
  [/^Edit: Intrusion at the loading dock/, 'Save changes'],
  [/^Test: Intrusion at the loading dock/, 'Run the steps now'],
  [/^Delete Intrusion at the loading dock/, 'Delete'],
]);
