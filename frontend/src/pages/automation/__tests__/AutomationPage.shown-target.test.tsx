// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** Each window writes to the target that was shown when it was opened: with the lists in another order, and without the target. */
import { demoIds } from '@/demo/identity';
import { windowsKeepTheirTarget } from '@/test-utils/shownTarget';
import AutomationPage from '../AutomationPage';

windowsKeepTheirTarget({ path: '/automation', page: <AutomationPage />, site: demoIds.hq }, [demoIds.hq], [
  ['Create rule', 'Create rule'],
  [/^More actions for Camera offline/, 'Edit', 'Save'],
  [/^More actions for Camera offline/, 'Delete', 'Delete rule'],
]);
