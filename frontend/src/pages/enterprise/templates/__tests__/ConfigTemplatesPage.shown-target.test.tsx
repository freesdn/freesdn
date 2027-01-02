// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** Each window writes to the target that was shown when it was opened: with the lists in another order, and without the target. */
import { demoIds } from '@/demo/identity';
import { windowsKeepTheirTarget } from '@/test-utils/shownTarget';
import ConfigTemplatesPage from '../ConfigTemplatesPage';

windowsKeepTheirTarget({ path: '/templates', page: <ConfigTemplatesPage />, site: demoIds.hq }, [demoIds.hq], [
  ['New template', 'Create template'],
  ['Edit Org baseline', 'Save changes'],
  ['Delete Org baseline', 'Delete template'],
]);
